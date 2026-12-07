"""Bounded loopback multi-session lab, not an Internet gateway or OS sandbox."""
import hashlib
import json
import secrets
import threading
import time
import uuid
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .control_vault import EvidenceVault
from .control_evidence import public_hex,sign_report,unique_pairs
from .control_center import CLAIMS,source_identity
from .resource_observation import observe,SCENARIOS
from .ir import sha256
from datetime import datetime,timezone

class SessionError(Exception):
    def __init__(self,status,reason):
        self.status=status;self.reason=reason

class Tenant:
    def __init__(self,path,expires):
        self.key=Ed25519PrivateKey.generate()
        self.pub=public_hex(self.key.public_key())
        self.vault=EvidenceVault(path,create=True)
        self.expires=expires
        self.revoked=False
        self.used=0
        self.lock=threading.Lock()
        self.requests=set()

class SessionLab:
    """Trusted operator provisions sessions. Bearer possession is not real IAM."""
    def __init__(self,root,*,ttl=900,quota=16,capacity=8,clock=time.monotonic):
        if type(ttl) is not int or not 1<=ttl<=3600 or type(quota) is not int or not 1<=quota<=128 or type(capacity) is not int or not 1<=capacity<=32:
            raise ValueError("LIMIT_INVALID")
        self.root=Path(root).resolve()
        self.root.mkdir(mode=0o700,exist_ok=False)
        self.ttl=ttl;self.quota=quota;self.capacity=capacity;self.clock=clock
        self.lock=threading.Lock();self.sessions={}
        self.workers=threading.BoundedSemaphore(4)
    def provision(self):
        with self.lock:
            if len(self.sessions)>=self.capacity:raise SessionError(429,"SESSION_CAPACITY")
            token=secrets.token_hex(32)
            tenant=Tenant(self.root/(uuid.uuid4().hex+".db"),self.clock()+self.ttl)
            self.sessions[hashlib.sha256(token.encode()).digest()]=tenant
            return token
    def resolve(self,token):
        if type(token) is not str or len(token)!=64 or any(c not in "0123456789abcdef" for c in token):raise SessionError(401,"SESSION_DENIED")
        with self.lock:t=self.sessions.get(hashlib.sha256(token.encode()).digest())
        if t is None:raise SessionError(401,"SESSION_DENIED")
        return t
    def check(self,t):
        if t.revoked or self.clock()>=t.expires:raise SessionError(401,"SESSION_DENIED")
    def revoke(self,token):
        t=self.resolve(token)
        with t.lock:t.revoked=True
    def query(self,token,route):
        t=self.resolve(token)
        with t.lock:
            self.check(t)
            if route=="key":return {"public_key":t.pub}
            if route=="history":return t.vault.history()
            try:return t.vault.read(route)
            except (KeyError,ValueError):raise SessionError(404,"REPORT_NOT_FOUND")
    def run(self,token,scenario,request_id):
        if type(scenario) is not str or scenario not in SCENARIOS or type(request_id) is not str or len(request_id)!=32 or any(c not in "0123456789abcdef" for c in request_id):
            raise SessionError(400,"INVALID_REQUEST")
        t=self.resolve(token)
        if not t.lock.acquire(blocking=False):raise SessionError(429,"SESSION_BUSY")
        try:
            self.check(t)
            if request_id in t.requests:raise SessionError(409,"REPLAY")
            if t.used>=self.quota:raise SessionError(429,"QUOTA")
            if not self.workers.acquire(blocking=False):raise SessionError(429,"WORKER_CAPACITY")
            try:
                t.used+=1;t.requests.add(request_id)
                start=time.monotonic();started=datetime.now(timezone.utc).isoformat()
                obs=observe(scenario)
                self.check(t)
                log=json.dumps(obs,sort_keys=True,ensure_ascii=True)
                report={"schema":"rrca.control-center-report.v0.1","run_id":uuid.uuid4().hex,
                        "suite":"resource:"+scenario,"level":"MULTISESSION_LOOPBACK_LAB",
                        "started_at":started,"source":source_identity(),"status":"PASS" if obs["acceptance_pass"] else "FAIL",
                        "raw_log":log,"log_sha256":hashlib.sha256(log.encode()).hexdigest(),
                        "claims":dict(CLAIMS),"elapsed_ms":round((time.monotonic()-start)*1000),
                        "resource_observation":obs}
                obj=sign_report({"report":report,"sha256":sha256(report)},t.key)
                t.vault.append(obj,trusted_key=t.pub)
                return obj
            finally:self.workers.release()
        finally:t.lock.release()

def create_server(lab,port=0):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup();self.connection.settimeout(5)
        def log_message(self,*args):pass
        def reply(self,status,obj):
            raw=json.dumps(obj,ensure_ascii=True).encode()
            self.send_response(status);self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(raw)));self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff");self.end_headers()
            try:self.wfile.write(raw)
            except OSError:pass
        def auth(self):
            if self.headers.get("Host")!=f"127.0.0.1:{self.server.server_port}":raise SessionError(403,"HOST_DENIED")
            if self.headers.get("Origin") not in (None,f"http://127.0.0.1:{self.server.server_port}"):raise SessionError(403,"ORIGIN_DENIED")
            headers=self.headers.get_all("Authorization",[])
            if len(headers)!=1 or not headers[0].startswith("Bearer "):raise SessionError(401,"SESSION_DENIED")
            return headers[0][7:]
        def do_GET(self):
            try:
                token=self.auth()
                if self.path=="/api/key":route="key"
                elif self.path=="/api/history":route="history"
                elif self.path.startswith("/api/report/"):
                    route=self.path.removeprefix("/api/report/")
                    if len(route)!=32 or any(c not in "0123456789abcdef" for c in route):raise SessionError(404,"REPORT_NOT_FOUND")
                else:raise SessionError(404,"NO_ROUTE")
                self.reply(200,lab.query(token,route))
            except SessionError as e:self.reply(e.status,{"error":e.reason})
            except Exception:self.reply(500,{"error":"INTERNAL_ERROR"})
        def do_POST(self):
            try:
                token=self.auth()
                if self.path!="/api/run":raise SessionError(404,"NO_ROUTE")
                if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length",[]))!=1 or self.headers.get("Content-Type")!="application/json":raise SessionError(400,"INVALID_REQUEST")
                try:
                    n=int(self.headers["Content-Length"])
                    if not 0<n<=512:raise ValueError()
                    raw=self.rfile.read(n)
                    if len(raw)!=n:raise ValueError()
                    data=json.loads(raw,object_pairs_hook=unique_pairs)
                    if type(data) is not dict or set(data)!={"scenario","request_id"}:raise ValueError()
                except (ValueError,TypeError,OSError):raise SessionError(400,"INVALID_REQUEST")
                self.reply(200,lab.run(token,data["scenario"],data["request_id"]))
            except SessionError as e:self.reply(e.status,{"error":e.reason})
            except Exception:self.reply(500,{"error":"INTERNAL_ERROR"})
    return ThreadingHTTPServer(("127.0.0.1",port),Handler)
