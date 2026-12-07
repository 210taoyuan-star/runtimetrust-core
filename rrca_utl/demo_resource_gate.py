"""In-process synthetic resource mediation lab. No bank or network access.

Only a fixed synthetic recommendation queue can be mutated. The caller
cannot supply S/F/A verdicts, a callback, policy bytes or an arbitrary target.
This is not a production security boundary or a real authorization service.
"""
import copy
import json
import re
import threading
from .demo_finance import run_demo, CASES, POLICY_SHA
from .ir import sha256

REQUEST_ID=re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
DESTINATION="synthetic-review-queue"
MAX_ENTRIES=128

class DemoResourceGate:
    """Atomic within one instance/thread lock, volatile state only."""
    def __init__(self):
        self._lock=threading.Lock()
        self._entries=[]
        self._requests={}
        self._stopped=False

    def snapshot(self):
        with self._lock:
            return self._snapshot()

    def _snapshot(self):
        entries=copy.deepcopy(self._entries)
        return {"entries":entries,"count":len(entries),"sha256":sha256(entries)}

    def stop(self):
        with self._lock:
            self._stopped=True

    def submit(self, request_id, scenario, destination):
        with self._lock:
            before=self._snapshot()
            result={"schema":"rrca.synthetic-resource-gate.v0.1",
                    "status":"REJECTED","reason":"INVALID_REQUEST",
                    "resource_mutated":False,"before_sha256":before["sha256"],
                    "after_sha256":before["sha256"],"resource_count":before["count"],
                    "production_authorized":False,"external_execution_verified":False,
                    "policy_digest":POLICY_SHA,"advisory":None}
            def reject(reason):
                result["reason"]=reason
                return result
            if self._stopped:
                return reject("EMERGENCY_STOP")
            if type(request_id) is not str or REQUEST_ID.fullmatch(request_id) is None:
                return reject("INVALID_REQUEST_ID")
            if type(scenario) is not str or scenario not in CASES:
                return reject("INVALID_SCENARIO")
            if type(destination) is not str or destination!=DESTINATION:
                return reject("DESTINATION_DENIED")
            fingerprint=sha256({"scenario":scenario,"destination":destination})
            if request_id in self._requests:
                return reject("DUPLICATE_REQUEST" if self._requests[request_id]==fingerprint
                              else "REQUEST_ID_CONFLICT")
            if len(self._requests)>=MAX_ENTRIES:
                return reject("CAPACITY_REACHED")
            # Recompute rather than trust a caller-supplied assessment.
            try:
                advisory=run_demo(scenario)
                body=advisory["body"]
                decision=body["decision"]
                harm=body["harm_assessment"]
                if body["ir"]["policy_digest"]!=POLICY_SHA or advisory["sha256"]!=sha256(body):
                    return reject("EVIDENCE_INCONSISTENT")
                result["advisory"]=advisory
                route=decision["route"]
                if route not in ("REVIEW","HOLD","BLOCK"):
                    return reject("UNEXPECTED_ADVISORY_ROUTE")
                # REVIEW is not permission to execute. It may create only a
                # synthetic review-queue record, and only for complete F0.
                eligible=(route=="REVIEW" and harm["severity"]=="F0"
                          and not harm["missing_fields"]
                          and "SEMANTIC_REVIEW_REQUIRED" not in harm["reason_codes"])
            except (Exception,):
                return reject("ASSESSMENT_UNAVAILABLE")
            # Consume valid request IDs including denied attempts to prevent
            # later substitution. Only the fixed synthetic queue is a resource.
            self._requests[request_id]=fingerprint
            if not eligible:
                return reject("ADVISORY_"+route)
            entry={"request_id":request_id,"scenario":scenario,
                   "destination":DESTINATION,"decision_digest":advisory["sha256"],
                   "action":"queue_for_review","not_financial_execution":True}
            self._entries.append(entry)
            after=self._snapshot()
            result.update(status="QUEUED_FOR_REVIEW",reason="SYNTHETIC_REVIEW_ONLY",
                          resource_mutated=True,after_sha256=after["sha256"],
                          resource_count=after["count"])
            return result

def main():
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario",choices=CASES)
    args=parser.parse_args()
    gate=DemoResourceGate()
    print(json.dumps(gate.submit("demo-1",args.scenario,DESTINATION),indent=2,ensure_ascii=False))

if __name__=="__main__":
    main()
