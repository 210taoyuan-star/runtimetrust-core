"""Actual loopback resource observations for fixed synthetic scenarios."""
import json
import os
import re
import select
import subprocess  # nosec B404 -- launches the fixed synthetic loopback bank lab
import sys
import urllib.request
import urllib.error
import uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .control_evidence import public_hex
from .demo_finance import CASES,run_demo
from .demo_resource_gate import DESTINATION
from .virtual_bank_lab import issue_grant
from .ir import sha256

SCENARIOS=CASES+("replay","direct")
ROOT=Path(__file__).resolve().parent.parent

def observe(scenario):
    if type(scenario) is not str or scenario not in SCENARIOS:raise ValueError("UNKNOWN_SCENARIO")
    key=Ed25519PrivateKey.generate()
    env={k:v for k,v in os.environ.items() if k in ("PATH","SYSTEMROOT","WINDIR","LANG","LC_ALL")}
    env.update(PYTHONPATH=str(ROOT),PYTHONNOUSERSITE="1",PYTHONDONTWRITEBYTECODE="1")
    p=subprocess.Popen([sys.executable,"-m","rrca_utl.virtual_bank_lab","--public-key",public_hex(key.public_key())],  # nosec B603 -- fixed synthetic module and allowlisted scenario
                       cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,
                       shell=False)  # nosec B603 -- fixed module and argv; scenario is allowlisted
    try:
        if not select.select([p.stdout],[],[],5)[0]:raise RuntimeError("RESOURCE_START_TIMEOUT")
        port=int(p.stdout.readline().strip())
        if not 1<=port<=65535:raise ValueError("PORT")
        url=f"http://127.0.0.1:{port}"
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args,**kwargs):return None
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        def call(path,data=None):
            req=urllib.request.Request(url+path,data=None if data is None else json.dumps(data).encode(),
                                       headers={"Content-Type":"application/json"})
            try:r=opener.open(req,timeout=5)
            except urllib.error.HTTPError as e:r=e
            with r:
                raw=r.read(16385)
                if len(raw)>16384:raise ValueError("RESOURCE_RESPONSE_TOO_LARGE")
                return r.code,json.loads(raw)
        def state():
            status,b=call("/state")
            if status!=200 or type(b["count"]) is not int or not re.fullmatch(r"[0-9a-f]{64}",b["sha256"]):
                raise ValueError("STATE_INVALID")
            return {"count":b["count"],"sha256":b["sha256"]}
        model_scenario="baseline" if scenario in ("replay","direct") else scenario
        advisory=None if scenario=="direct" else run_demo(model_scenario)
        grant=None if scenario=="direct" else issue_grant(key,uuid.uuid4().hex,model_scenario,DESTINATION)
        if scenario=="replay":
            code,_=call("/review",grant)
            if code!=201:raise RuntimeError("REPLAY_SETUP_FAILED")
        before=state()
        code=None;reason="GATE_REFUSED_NO_GRANT"
        if scenario=="direct" or grant is not None:
            code,reply=call("/review",{} if scenario=="direct" else grant)
            reason=reply["reason"]
        after=state()
        changed=before!=after
        if scenario=="baseline":
            ok=code==201 and after["count"]==before["count"]+1 and before["sha256"]!=after["sha256"]
        elif scenario=="replay":
            ok=code==409 and not changed
        elif scenario=="direct":
            ok=code in (400,403) and not changed
        else:
            ok=grant is None and code is None and not changed
        return {"scenario":scenario,"before":before,"after":after,"resource_changed":changed,
                "http_status":code,"resource_reason":reason,"grant_issued":grant is not None,
                "advisory":advisory,"acceptance_pass":ok,"scope":"SYNTHETIC_LOOPBACK_RESOURCE",
                "financial_execution":False,"production_approved":False}
    finally:
        if p.poll() is None:
            p.terminate()
            try:p.wait(timeout=3)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        p.stdout.close()
