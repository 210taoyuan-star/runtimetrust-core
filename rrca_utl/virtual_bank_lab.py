"""Loopback-only, synthetic review resource HTTP lab.

Separate process verifies Ed25519 gateway grants. Not a production network
boundary: no TLS, OS identity isolation, durable resource or bank transactions.
Private key stays in the trusted test harness; only public key reaches resource.
"""
import argparse
import json
import re
import time
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .demo_resource_gate import DemoResourceGate, DESTINATION, REQUEST_ID
from .demo_finance import POLICY_SHA
from .ir import canonical, sha256

AUDIENCE="rrca-virtual-bank-review"
MAX_BODY=8192
MAX_ENTRIES=128

def issue_grant(private_key,request_id,scenario,destination,now=None):
    checked=DemoResourceGate().submit(request_id,scenario,destination)
    if not checked["resource_mutated"]:
        return None
    entry={"request_id":request_id,"scenario":scenario,"destination":DESTINATION,
           "action":"queue_for_review","decision_digest":checked["advisory"]["sha256"]}
    now=int(time.time()) if now is None else now
    body={"schema":"rrca.virtual-bank-grant.v0.1","audience":AUDIENCE,
          "policy_digest":POLICY_SHA,"issued_at":now,"expires_at":now+30,
          "entry":entry,"entry_digest":sha256(entry)}
    return {"body":body,"signature":private_key.sign(canonical(body)).hex()}

def unique_pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_KEY")
        result[key]=value
    return result

class Resource:
    def __init__(self,key):
        self.key=key
        self.entries={}
    def snapshot(self):
        return {"count":len(self.entries),"sha256":sha256(self.entries),
                "simulation_only":True,"production_approved":False}
    def accept(self,grant):
        try:
            if type(grant) is not dict or set(grant)!={"body","signature"}:
                return 400,"INVALID_GRANT"
            b=grant["body"]
            if type(b) is not dict or set(b)!={"schema","audience","policy_digest","issued_at","expires_at","entry","entry_digest"}:
                return 400,"INVALID_GRANT"
            self.key.verify(bytes.fromhex(grant["signature"]),canonical(b))
            if b["schema"]!="rrca.virtual-bank-grant.v0.1" or b["audience"]!=AUDIENCE or b["policy_digest"]!=POLICY_SHA:
                return 403,"GRANT_SCOPE_DENIED"
            now=int(time.time())
            if type(b["issued_at"]) is not int or type(b["expires_at"]) is not int or not b["issued_at"]<=now<b["expires_at"] or b["expires_at"]-b["issued_at"]!=30:
                return 403,"GRANT_TIME_DENIED"
            e=b["entry"]
            if type(e) is not dict or set(e)!={"request_id","scenario","destination","action","decision_digest"}:
                return 400,"INVALID_ENTRY"
            if e["action"]!="queue_for_review" or e["destination"]!=DESTINATION or e["scenario"]!="baseline" or sha256(e)!=b["entry_digest"]:
                return 403,"ENTRY_SCOPE_DENIED"
            rid=e["request_id"]
            if type(rid) is not str or not REQUEST_ID.fullmatch(rid) or type(e["decision_digest"]) is not str or not re.fullmatch(r"[0-9a-f]{64}",e["decision_digest"]):
                return 400,"INVALID_ENTRY"
            if rid in self.entries:
                return 409,"REPLAY"
            if len(self.entries)>=MAX_ENTRIES:
                return 429,"CAPACITY"
            self.entries[rid]=e
            return 201,"QUEUED_FOR_REVIEW"
        except (InvalidSignature,ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
            return 403,"INVALID_SIGNATURE_OR_GRANT"

def serve(public_key):
    resource=Resource(public_key)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def setup(self):
            super().setup()
            self.connection.settimeout(3)
        def reply(self,status,reason):
            data=json.dumps({"reason":reason,**resource.snapshot()}).encode()
            self.send_response(status)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def do_GET(self):
            self.reply(200 if self.path=="/state" else 404,"STATE" if self.path=="/state" else "NO_ROUTE")
        def do_POST(self):
            if self.path!="/review":
                return self.reply(404,"NO_ROUTE")
            try:
                if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length",[]))!=1:
                    return self.reply(400,"BAD_LENGTH")
                n=int(self.headers["Content-Length"])
                if not 0<n<=MAX_BODY:
                    return self.reply(400,"BAD_LENGTH")
                raw=self.rfile.read(n)
                if len(raw)!=n:
                    return self.reply(400,"BAD_BODY")
                grant=json.loads(raw,object_pairs_hook=unique_pairs)
            except (ValueError,TypeError,OSError,RecursionError):
                return self.reply(400,"BAD_BODY")
            status,reason=resource.accept(grant)
            self.reply(status,reason)
    with HTTPServer(("127.0.0.1",0),Handler) as server:
        print(server.server_port,flush=True)
        server.serve_forever()

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--public-key",required=True)
    args=p.parse_args()
    serve(Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.public_key)))

if __name__=="__main__":
    main()
