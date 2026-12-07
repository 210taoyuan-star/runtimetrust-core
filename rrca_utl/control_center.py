"""Local executable acceptance dashboard. Not a public web service."""
import hashlib
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from .ir import sha256
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .control_evidence import sign_report,public_hex
from .control_vault import EvidenceVault
from .witness_bridge import WitnessBridge,load_writer_key,create_writer_key
from .witness_service import WitnessClient

ROOT=Path(__file__).resolve().parent.parent
SUITES={
    "crash":("test_utl_crash_recovery_lab.CrashRecoveryTests",4,"PROCESS_CRASH_LAB"),
    "tamper":("test_utl_integrity_checkpoint.IntegrityCheckpointTests.test_payload_tamper",1,"DATABASE_TAMPER_LAB"),
    "signature":("test_utl_integrity_checkpoint.IntegrityCheckpointTests",10,"SIGNED_CHECKPOINT_LAB"),
    "http":("test_utl_virtual_bank_lab.VirtualBankTests",8,"LOOPBACK_HTTP_LAB"),
    "replay":("test_utl_virtual_bank_lab.VirtualBankTests.test_valid_grant_and_replay",1,"LOOPBACK_REPLAY_LAB"),
    "power":("test_utl_enterprise_sim.EnterpriseSimulationTests",8,"ABSTRACT_SIMULATION"),
    "bank":("test_utl_enterprise_sim.EnterpriseSimulationTests.test_bank_release_fail_closed",1,"ABSTRACT_SIMULATION"),
}
CLAIMS={"physical_power_loss_verified":False,"external_witness_integrated":False,
        "production_network_isolation_verified":False,"bank_production_approved":False,
        "public_release_approved":False,"evidence_signed":False}
MAX_LOG=131072

def source_identity():
    try:
        head=subprocess.run(["git","rev-parse","HEAD"],cwd=ROOT,capture_output=True,check=True,timeout=5).stdout.decode().strip()
        dirty=subprocess.run(["git","status","--porcelain"],cwd=ROOT,capture_output=True,check=True,timeout=5).stdout
        return {"commit":head if re.fullmatch(r"[0-9a-f]{40}",head) else None,"working_tree_clean":not bool(dirty)}
    except (OSError,subprocess.SubprocessError,UnicodeError):
        return {"commit":None,"working_tree_clean":None}

def run_suite(suite):
    if type(suite) is not str or suite not in SUITES:
        raise ValueError("UNKNOWN_SUITE")
    target,expected,level=SUITES[suite]
    start=time.monotonic()
    report={"schema":"rrca.control-center-report.v0.1","run_id":uuid.uuid4().hex,
            "suite":suite,"level":level,"started_at":datetime.now(timezone.utc).isoformat(),
            "source":source_identity(),"status":"ERROR","return_code":None,
            "expected_methods":expected,"claims":dict(CLAIMS),"test_methods":None}
    with tempfile.TemporaryDirectory(prefix="rrca-console-") as work:
        env={k:v for k,v in os.environ.items() if k in ("PATH","SYSTEMROOT","WINDIR","LANG","LC_ALL")}
        env.update(PYTHONPATH=os.pathsep.join((str(ROOT),str(ROOT/"tests"))),
                   PYTHONNOUSERSITE="1",PYTHONDONTWRITEBYTECODE="1",
                   TMPDIR=work,TEMP=work,TMP=work,HOME=work,NO_PROXY="127.0.0.1,localhost")
        with tempfile.TemporaryFile() as output:
            try:
                proc=subprocess.Popen([sys.executable,"-m","unittest",target,"-v"],cwd=work,env=env,
                                      stdout=output,stderr=subprocess.STDOUT,start_new_session=(os.name=="posix"))
                try:
                    report["return_code"]=proc.wait(timeout=90)
                except subprocess.TimeoutExpired:
                    report["status"]="TIMEOUT"
                    if os.name=="posix":
                        try:os.killpg(proc.pid,signal.SIGKILL)
                        except ProcessLookupError:pass
                    else:proc.kill()
                    proc.wait()
            except OSError:
                pass
            output.seek(0)
            raw=output.read(MAX_LOG+1)
    report["log_truncated"]=len(raw)>MAX_LOG
    log=raw[:MAX_LOG].decode("utf-8",errors="replace")
    report["raw_log"]=log
    report["log_sha256"]=hashlib.sha256(log.encode("utf-8")).hexdigest()
    matches=re.findall(r"^Ran (\d+) tests? in ",log,re.M)
    report["test_methods"]=int(matches[-1]) if matches else None
    if report["status"]!="TIMEOUT" and not report["log_truncated"]:
        if report["return_code"]==0 and report["test_methods"]==expected and re.search(r"^OK\s*$",log,re.M) and not re.search(r"\bskipped\b|expected failures|unexpected successes",log,re.I):
            report["status"]="PASS"
        elif report["return_code"]==0 and "skipped" in log.lower():
            report["status"]="NOT_TESTED"
        elif report["return_code"] is not None:
            report["status"]="FAIL"
    report["elapsed_ms"]=round((time.monotonic()-start)*1000)
    return {"report":report,"sha256":sha256(report)}

def create_server(port=0,*,vault=None,bridge=None):
    if bridge is not None and (vault is None or bridge.vault is not vault):raise ValueError('BRIDGE_VAULT_MISMATCH')
    token=secrets.token_hex(32)
    signing_key=bridge.writer_key if bridge is not None else Ed25519PrivateKey.generate()
    signing_public=public_hex(signing_key.public_key())
    page=Path(__file__).with_name("control_center.html").read_text(encoding="utf-8").replace("__SESSION_TOKEN__",token)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def setup(self):
            super().setup()
            self.connection.settimeout(5)
        def reply(self,status,data,kind="application/json"):
            if isinstance(data,dict):data=json.dumps(data,ensure_ascii=False).encode()
            elif isinstance(data,str):data=data.encode()
            self.send_response(status)
            self.send_header("Content-Type",kind)
            self.send_header("Content-Length",str(len(data)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Content-Security-Policy","default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(data)
        def host_ok(self):
            return self.headers.get("Host")==f"127.0.0.1:{self.server.server_port}"
        def do_GET(self):
            if not self.host_ok():return self.reply(403,{"error":"HOST_DENIED"})
            if self.path=="/":return self.reply(200,page,"text/html; charset=utf-8")
            if self.path=="/api/public-key":return self.reply(200,{"public_key":signing_public,"scope":"PINNED_LOCAL_WRITER" if bridge is not None else "EPHEMERAL_LOCAL_LAB"})
            if self.path=="/api/witness":
                if not secrets.compare_digest(self.headers.get("X-RRCA-Token",""),token):return self.reply(403,{"error":"TOKEN_DENIED"})
                if bridge is None:return self.reply(503,{"error":"WITNESS_DISABLED"})
                return self.reply(200,bridge.reconcile())
            if self.path=="/api/history" or self.path.startswith("/api/report/"):
                if not secrets.compare_digest(self.headers.get("X-RRCA-Token",""),token):
                    return self.reply(403,{"error":"TOKEN_DENIED"})
                if vault is None:return self.reply(503,{"error":"VAULT_DISABLED"})
                try:
                    if self.path=="/api/history":return self.reply(200,vault.history())
                    return self.reply(200,vault.read(self.path.removeprefix("/api/report/")))
                except KeyError:return self.reply(404,{"error":"REPORT_NOT_FOUND"})
                except Exception:return self.reply(409,{"error":"VAULT_INTEGRITY_OR_READ_FAILURE"})
            return self.reply(404,{"error":"NO_ROUTE"})
        def do_POST(self):
            if not self.host_ok() or self.headers.get("Origin")!=f"http://127.0.0.1:{self.server.server_port}" or not secrets.compare_digest(self.headers.get("X-RRCA-Token",""),token):
                return self.reply(403,{"error":"ORIGIN_OR_TOKEN_DENIED"})
            if self.path=="/api/witness/reconcile":
                if bridge is None:return self.reply(503,{"error":"WITNESS_DISABLED"})
                return self.reply(200,bridge.reconcile(advance=True))
            if self.path!="/api/run":return self.reply(404,{"error":"NO_ROUTE"})
            try:
                if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length",[]))!=1 or self.headers.get("Content-Type")!="application/json":
                    raise ValueError()
                n=int(self.headers["Content-Length"])
                if not 0<n<=256:raise ValueError()
                data=json.loads(self.rfile.read(n))
                if type(data) is not dict or set(data)!={"suite"} or type(data["suite"]) is not str or data["suite"] not in SUITES:raise ValueError()
            except (ValueError,TypeError,OSError):return self.reply(400,{"error":"INVALID_REQUEST"})
            try:
                if bridge is not None:
                    before=bridge.reconcile(advance=True)
                    if before["status"]!="MATCHED":return self.reply(503,{"error":"WITNESS_NOT_READY","witness":before})
                result=sign_report(run_suite(data["suite"]),signing_key)
                if vault is not None:vault.append(result,trusted_key=signing_public)
                if bridge is not None:
                    status=bridge.reconcile(advance=True)
                    if status["status"]!="MATCHED":
                        return self.reply(503,{"error":"REPORT_SAVED_WITNESS_UNCONFIRMED","run_id":result["report"]["run_id"],"witness":status})
                return self.reply(200,result)
            except Exception:return self.reply(500,{"error":"RUNNER_ERROR"})
    return HTTPServer(("127.0.0.1",port),Handler)

def main():
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--vault",type=Path,help="Trusted local archive path; explicitly opt in")
    p.add_argument("--init-writer-key",type=Path)
    p.add_argument("--writer-key",type=Path)
    p.add_argument("--witness-port",type=int)
    p.add_argument("--witness-public-key")
    p.add_argument("--archive-id")
    args=p.parse_args()
    if args.init_writer_key:
        print(create_writer_key(args.init_writer_key));return
    vault=EvidenceVault(args.vault,create=True) if args.vault else None
    bridge=None
    config=(args.writer_key,args.witness_port,args.witness_public_key,args.archive_id)
    if any(x is not None for x in config):
        if vault is None or not all(x is not None for x in config):p.error("all witness options and vault required")
        client=WitnessClient(args.witness_port,secret=os.environ["RRCA_WITNESS_TOKEN"],expected_key=args.witness_public_key,archive_id=args.archive_id)
        bridge=WitnessBridge(vault,client,writer_key=load_writer_key(args.writer_key))
    with create_server(8765,vault=vault,bridge=bridge) as server:
        print("Open http://127.0.0.1:8765 — local synthetic lab only",flush=True)
        server.serve_forever()

if __name__=="__main__":main()
