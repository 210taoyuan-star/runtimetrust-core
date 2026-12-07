"""Read-only engineering gate. No code generation, execution or release authorization."""
import json
from pathlib import Path
BRANCH="audit/utl01-int01-foundation-v01"
SEC="c4a39b5d6dc8468ffae1d740660d8ffe9a98df10"
def next_task(queue, *, branch, sec_commit, regression, browser):
    result={"status":"STOP","next_task":None,"auto_commit":False,"release_approved":False}
    if branch!=BRANCH or sec_commit!=SEC:return result
    if regression!="success" or browser!="success":return result
    try:
        if queue["schema"]!="rrca.auto-dev.queue.v1" or queue["candidate_branch"]!=BRANCH or queue["protected_sec_commit"]!=SEC:return result
        tasks=queue["tasks"]
        states={}
        for t in tasks:
            if set(t)!={"id","state","depends"} or type(t["id"]) is not str or t["id"] in states or t["state"] not in ("OPEN","VERIFIED","MANUAL","BLOCKED"):return result
            if type(t["depends"]) is not list or any(d not in states for d in t["depends"]):return result
            if t["state"]=="VERIFIED" and any(states[d]!="VERIFIED" for d in t["depends"]):return result
            states[t["id"]]=t["state"]
        for t in tasks:
            if t["state"]=="OPEN" and all(states[d]=="VERIFIED" for d in t["depends"]):
                return {**result,"status":"REVIEW_NEXT","next_task":t["id"]}
        return {**result,"status":"NO_AUTOMATIC_TASK"}
    except (KeyError,TypeError,ValueError):return result
def main():
    import argparse
    p=argparse.ArgumentParser()
    p.add_argument("--branch",required=True);p.add_argument("--sec-commit",required=True)
    p.add_argument("--regression",required=True);p.add_argument("--browser",required=True)
    a=p.parse_args()
    q=json.loads(Path("docs/utl01/AUTO_DEV_QUEUE.json").read_text())
    print(json.dumps(next_task(q,branch=a.branch,sec_commit=a.sec_commit,regression=a.regression,browser=a.browser)))
if __name__=="__main__":main()
