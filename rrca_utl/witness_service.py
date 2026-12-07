"""Loopback witness with durable head and pinned writer. Local lab, not external trust."""
import argparse
import json
import os
import re
import secrets
import sqlite3
from .sqlite_lifecycle import configured_db
import urllib.request
from contextlib import closing
from pathlib import Path
from http.server import HTTPServer,BaseHTTPRequestHandler
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from .control_evidence import public_hex,verify_report,unique_pairs
from .control_witness import DOMAIN,SCHEMA,verify_signature,inventory
from .control_vault import LIMIT
from .ir import canonical,sha256,token,digest

MAX=1048576

class WitnessStore:
    def __init__(self,path,*,key,archive_id,writer_key,create=False):
        self.path=Path(path).resolve();self.key=key
        self.archive_id=token(archive_id);self.writer_key=digest(writer_key)
        self.pub=public_hex(key.public_key())
        if create:
            with self.path.open("xb"):pass
            with closing(self.connect()) as db:
                db.execute("CREATE TABLE config(archive TEXT,writer TEXT,witness TEXT)")
                db.execute("CREATE TABLE heads(seq INTEGER PRIMARY KEY, payload BLOB NOT NULL)")
                db.execute("INSERT INTO config VALUES(?,?,?)",(self.archive_id,self.writer_key,self.pub))
                db.commit()
        with closing(self.connect()) as db:self.head(db)
    def connect(self):
        return configured_db(self.path.as_uri()+"?mode=rw",uri=True,timeout=5,pragmas=("PRAGMA synchronous=FULL",))
    def head(self,db):
        if db.execute("SELECT * FROM config").fetchall()!=[(self.archive_id,self.writer_key,self.pub)]:
            raise ValueError("CONFIG_MISMATCH")
        rows=db.execute("SELECT seq,payload FROM heads ORDER BY seq LIMIT ?",(LIMIT+1,)).fetchall()
        if len(rows)>LIMIT:raise ValueError("CAPACITY")
        previous=None
        for n,(seq,raw) in enumerate(rows,1):
            obj=json.loads(raw,object_pairs_hook=unique_pairs)
            if seq!=n or not verify_signature(obj,expected_key=self.pub,archive_id=self.archive_id):
                raise ValueError("HEAD_INVALID")
            b=obj["body"]
            if b["count"]!=n or b["parent_checkpoint"]!=(sha256(previous) if previous else None):
                raise ValueError("CHAIN_INVALID")
            if previous and b["items"][:-1]!=previous["body"]["items"]:raise ValueError("PREFIX_INVALID")
            previous=obj
        return previous
    def latest(self):
        with closing(self.connect()) as db:
            db.execute("BEGIN")
            return self.head(db)
    def append(self,envelope,expected_parent):
        if not verify_report(envelope,expected_public_key=self.writer_key):raise ValueError("WRITER_SIGNATURE_INVALID")
        rid=envelope["report"]["run_id"]
        if type(rid) is not str or not re.fullmatch(r"[0-9a-f]{32}",rid):raise ValueError("RUN_ID_INVALID")
        with closing(self.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            old=self.head(db)
            items=old["body"]["items"] if old else []
            d=sha256(envelope)
            # Identical retry at the head is safe, even after a lost response.
            if items and items[-1]["run_id"]==rid and items[-1]["envelope_digest"]==d:
                if expected_parent not in (old["body"]["parent_checkpoint"],sha256(old)):
                    raise ValueError("STALE_PARENT")
                return old
            if expected_parent!=(sha256(old) if old else None):raise ValueError("STALE_PARENT")
            if any(x["run_id"]==rid for x in items):raise ValueError("DUPLICATE_RUN")
            if len(items)>=LIMIT:raise ValueError("CAPACITY")
            items=items+[{"seq":len(items)+1,"run_id":rid,"envelope_digest":d}]
            body={"schema":SCHEMA,"archive_id":self.archive_id,"items":items,"count":len(items),
                  "parent_checkpoint":expected_parent,"witness_key":self.pub}
            obj={"body":body,"signature":self.key.sign(DOMAIN+canonical(body)).hex()}
            db.execute("INSERT INTO heads VALUES(?,?)",(len(items),canonical(obj)));db.commit()
            return obj

def create_server(store,secret,port=0):
    if not re.fullmatch(r"[0-9a-f]{64}",secret):raise ValueError("SECRET_INVALID")
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def setup(self):
            super().setup();self.connection.settimeout(5)
        def reply(self,status,obj):
            data=canonical(obj);self.send_response(status)
            self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(data)))
            self.send_header("Cache-Control","no-store");self.end_headers();self.wfile.write(data)
        def allowed(self):
            return self.headers.get("Host")==f"127.0.0.1:{self.server.server_port}" and secrets.compare_digest(self.headers.get("X-Witness-Token",""),secret)
        def do_GET(self):
            if not self.allowed():return self.reply(403,{"error":"DENIED"})
            if self.path!="/head":return self.reply(404,{"error":"NO_ROUTE"})
            try:return self.reply(200,{"checkpoint":store.latest()})
            except Exception:return self.reply(409,{"error":"HEAD_INVALID"})
        def do_POST(self):
            if not self.allowed():return self.reply(403,{"error":"DENIED"})
            if self.path!="/append":return self.reply(404,{"error":"NO_ROUTE"})
            try:
                if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length",[]))!=1 or self.headers.get("Content-Type")!="application/json":raise ValueError()
                n=int(self.headers["Content-Length"])
                if not 0<n<=MAX:raise ValueError()
                raw=self.rfile.read(n)
                if len(raw)!=n:raise ValueError()
                data=json.loads(raw,object_pairs_hook=unique_pairs)
                if type(data) is not dict or set(data)!={"envelope","expected_parent"}:raise ValueError()
                return self.reply(200,{"checkpoint":store.append(data["envelope"],data["expected_parent"])})
            except Exception:return self.reply(409,{"error":"APPEND_REJECTED"})
    return HTTPServer(("127.0.0.1",port),Handler)

class WitnessClient:
    def __init__(self,port,*,secret,expected_key,archive_id):
        if type(port) is not int or not 1<=port<=65535:raise ValueError("PORT_INVALID")
        self.url=f"http://127.0.0.1:{port}";self.secret=secret
        self.expected_key=digest(expected_key);self.archive_id=token(archive_id)
    def request(self,path,data=None):
        req=urllib.request.Request(self.url+path,data=None if data is None else canonical(data),
          headers={"X-Witness-Token":self.secret,"Content-Type":"application/json"})
        # No proxy and no redirects: credentials are loopback scoped.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args,**kwargs):return None
        with urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect()).open(req,timeout=5) as resp:
            raw=resp.read(MAX+1)
        if len(raw)>MAX:raise ValueError("RESPONSE_TOO_LARGE")
        obj=json.loads(raw,object_pairs_hook=unique_pairs)["checkpoint"]
        if obj is not None and not verify_signature(obj,expected_key=self.expected_key,archive_id=self.archive_id):raise ValueError("WITNESS_SIGNATURE_INVALID")
        return obj
    def latest(self):return self.request("/head")
    def append(self,envelope,expected_parent):
        obj=self.request("/append",{"envelope":envelope,"expected_parent":expected_parent})
        if obj is None or obj["body"]["items"][-1]["envelope_digest"]!=sha256(envelope):raise ValueError("RECEIPT_MISMATCH")
        return obj
    def status(self,vault):
        head=self.latest();items=inventory(vault)
        return {"matches":items==(head["body"]["items"] if head else []),
                "checkpoint":head,"scope":"LOCAL_WITNESS_LAB","external_witness":False,
                "trusted_timestamp":False,"production_approved":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db",type=Path,required=True);p.add_argument("--key",type=Path,required=True)
    p.add_argument("--archive",required=True);p.add_argument("--writer-key",required=True)
    p.add_argument("--port",type=int,default=8766);p.add_argument("--init",action="store_true")
    args=p.parse_args()
    if args.init:
        key=Ed25519PrivateKey.generate()
        fd=os.open(args.key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as f:f.write(key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()));f.flush();os.fsync(f.fileno())
    else:key=Ed25519PrivateKey.from_private_bytes(args.key.read_bytes())
    store=WitnessStore(args.db,key=key,archive_id=args.archive,writer_key=args.writer_key,create=args.init)
    with create_server(store,os.environ["RRCA_WITNESS_TOKEN"],args.port) as server:
        print(json.dumps({"port":server.server_port,"public_key":store.pub}),flush=True);server.serve_forever()
if __name__=="__main__":main()
