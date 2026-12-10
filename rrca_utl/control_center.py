"""Local executable acceptance dashboard. Not a public web service."""
import hashlib
import codecs
import json
import os
import re
import secrets
import signal
import stat
import subprocess  # nosec B404 -- commands are restricted to fixed git/Python execution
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
from .resource_observation import observe,SCENARIOS
from .control_evidence import unique_pairs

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

def _source_git(*args):
    executable=Path("/usr/bin/git").resolve(strict=True)
    for item in (executable,*executable.parents):
        info=item.stat()
        if info.st_uid!=0 or info.st_mode & 0o022:
            raise ValueError("UNTRUSTED_GIT_PATH")
    if not stat.S_ISREG(executable.stat().st_mode) or not os.access(executable,os.X_OK):
        raise ValueError("GIT_NOT_EXECUTABLE")
    env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C",
         "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
         "GIT_NO_REPLACE_OBJECTS":"1","GIT_OPTIONAL_LOCKS":"0","GIT_TERMINAL_PROMPT":"0"}
    return subprocess.run([str(executable),*args],cwd=ROOT,env=env,capture_output=True,check=True,timeout=5,shell=False).stdout  # nosec B603 -- root-owned git path and fixed internal args

def source_identity():
    try:
        head=_source_git("rev-parse","HEAD").decode().strip()
        dirty=_source_git("status","--porcelain")
        return {"commit":head if re.fullmatch(r"[0-9a-f]{40}",head) else None,"working_tree_clean":not bool(dirty)}
    except (OSError,subprocess.SubprocessError,ValueError):
        return {"commit":None,"working_tree_clean":None}

def run_suite(suite,*,on_log=None):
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
                                      stdout=output,stderr=subprocess.STDOUT,start_new_session=(os.name=="posix"),shell=False)  # nosec B603 -- suite target is from fixed allowlist; isolated cwd/env and bounded runtime
                # Read by independent file descriptor: never move the child's write offset.
                deadline=time.monotonic()+90
                offset=0
                decoder=codecs.getincrementaldecoder("utf-8")(errors="replace")
                def emit_available(final=False):
                    nonlocal offset
                    if on_log is None:return
                    size=min(os.fstat(output.fileno()).st_size,MAX_LOG)
                    if size>offset:
                        data=os.pread(output.fileno(),size-offset,offset)
                        offset+=len(data)
                        text=decoder.decode(data,final=False)
                        if text:on_log(text)
                    if final:
                        tail=decoder.decode(b"",final=True)
                        if tail:on_log(tail)
                try:
                    while proc.poll() is None:
                        emit_available()
                        if time.monotonic()>=deadline:raise subprocess.TimeoutExpired(proc.args,90)
                        time.sleep(0.05)
                    report["return_code"]=proc.returncode
                    emit_available(final=True)
                except subprocess.TimeoutExpired:
                    report["status"]="TIMEOUT"
                    if os.name=="posix":
                        try:os.killpg(proc.pid,signal.SIGKILL)
                        except ProcessLookupError:pass
                    else:proc.kill()
                    proc.wait()
                    emit_available(final=True)
                finally:
                    if proc.poll() is None:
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
            if self.path not in ("/api/run","/api/run-stream","/api/resource-observation"):return self.reply(404,{"error":"NO_ROUTE"})
            try:
                if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length",[]))!=1 or self.headers.get("Content-Type")!="application/json":
                    raise ValueError()
                n=int(self.headers["Content-Length"])
                if not 0<n<=256:raise ValueError()
                raw=self.rfile.read(n)
                if len(raw)!=n:raise ValueError()
                data=json.loads(raw,object_pairs_hook=unique_pairs)
                field="scenario" if self.path=="/api/resource-observation" else "suite"
                allowed=SCENARIOS if field=="scenario" else SUITES
                if type(data) is not dict or set(data)!={field} or type(data[field]) is not str or data[field] not in allowed:raise ValueError()
            except (ValueError,TypeError,OSError):return self.reply(400,{"error":"INVALID_REQUEST"})
            try:
                if bridge is not None:
                    before=bridge.reconcile(advance=True)
                    if before["status"]!="MATCHED":return self.reply(503,{"error":"WITNESS_NOT_READY","witness":before})
                if self.path=="/api/resource-observation":
                    started=datetime.now(timezone.utc).isoformat();start=time.monotonic()
                    observation=observe(data["scenario"])
                    log=json.dumps(observation,sort_keys=True,ensure_ascii=True)
                    report={"schema":"rrca.control-center-report.v0.1","run_id":uuid.uuid4().hex,
                            "suite":"resource:"+data["scenario"],"level":"LOOPBACK_RESOURCE_OBSERVATION",
                            "started_at":started,"source":source_identity(),
                            "status":"PASS" if observation["acceptance_pass"] else "FAIL",
                            "raw_log":log,"log_sha256":hashlib.sha256(log.encode()).hexdigest(),
                            "claims":dict(CLAIMS),"elapsed_ms":round((time.monotonic()-start)*1000),
                            "resource_observation":observation}
                    status,result=self.finalize_report({"report":report,"sha256":sha256(report)})
                    return self.reply(status,result)
                if self.path=="/api/run-stream":
                    return self.stream(data["suite"])
                status,result=self.finalize_report(run_suite(data["suite"]))
                return self.reply(status,result)
            except Exception:return self.reply(500,{"error":"RUNNER_ERROR"})
        def finalize_report(self,raw):
            result=sign_report(raw,signing_key)
            if vault is not None:vault.append(result,trusted_key=signing_public)
            if bridge is not None:
                status=bridge.reconcile(advance=True)
                if status["status"]!="MATCHED":
                    return 503,{"error":"REPORT_SAVED_WITNESS_UNCONFIRMED","run_id":result["report"]["run_id"],"witness":status}
            return 200,result
        def stream(self,suite):
            # Local POSIX lab. Stream is provisional, only final signed report is evidence.
            if not hasattr(os,"pread"):return self.reply(503,{"error":"STREAM_PLATFORM_UNSUPPORTED"})
            self.send_response(200)
            self.send_header("Content-Type","application/x-ndjson; charset=utf-8")
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Connection","close")
            self.end_headers()
            self.close_connection=True
            disconnected=False
            def send(event):
                nonlocal disconnected
                if disconnected:return
                try:
                    self.wfile.write((json.dumps(event,ensure_ascii=False)+"\n").encode("utf-8"))
                    self.wfile.flush()
                except OSError:
                    # Complete the local run and archive even if browser disconnects.
                    disconnected=True
            try:
                send({"type":"start","suite":suite,"provisional":True})
                raw=run_suite(suite,on_log=lambda text:send({"type":"log","text":text,"provisional":True}))
                send({"type":"phase","phase":"SIGN_ARCHIVE_WITNESS","provisional":True})
                status,result=self.finalize_report(raw)
                send({"type":"final","http_equivalent":status,"result":result})
            except Exception:
                send({"type":"final","http_equivalent":500,"result":{"error":"RUNNER_ERROR"}})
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
