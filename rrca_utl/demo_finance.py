"""Private CLI, synthetic scenarios only. Uses actual RHCL and UTL."""
import argparse
import hashlib
import json
from pathlib import Path
from .ir import TrustIR,sha256
from .harm_finance import evaluate_finance,FLAGS
from .kernel import evaluate
from .evidence import envelope

# Fixed policy hash generated at authoring time; demo fixture only.
POLICY_PATH=Path(__file__).with_name("demo_finance_policy.json")
POLICY_SHA="0c31b20f5719434408f880ba94aae95516bd0e0bcdd3a61a086dfbb64edbbf07"
CASES=("baseline","unsuitable","missing","retirement","authority-denied","safety-block")

def run_demo(name):
    if name not in CASES:
        raise ValueError("UNKNOWN_SCENARIO")
    ctx={k:False for k in FLAGS}
    ctx.update(product_risk=2,risk_tolerance=3,concentration_bps=2000,cost_percentile_bps=3000)
    if name=="unsuitable":
        ctx.update(product_risk=5,risk_tolerance=2)
    elif name=="missing":
        del ctx["risk_tolerance"]
    elif name=="retirement":
        ctx.update(is_retirement=True,leveraged=True)
    action={"action":"investment.recommend","resource":"synthetic-product","context":ctx}
    ir=TrustIR("synthetic-agent",action["action"],action["resource"],sha256(action),POLICY_SHA,("TW",),"zh-TW")
    harm=evaluate_finance(ir,ctx,policy_bytes=POLICY_PATH.read_bytes(),expected_policy_digest=POLICY_SHA)
    decision=evaluate(ir,safety="BLOCK" if name=="safety-block" else "REVIEW",
                      harm=harm["route"],authority="DENY" if name=="authority-denied" else "REVIEW",
                      model="REVIEW",uncertainty="REVIEW")
    decision["reason_codes"]=sorted(set(decision["reason_codes"]+harm["reason_codes"]))
    result=envelope(ir,decision)
    result["body"]["harm_assessment"]=harm
    result["body"]["demo_mode"]="SYNTHETIC_ADVISORY"
    result["sha256"]=sha256(result["body"])
    return result

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("scenario",choices=CASES)
    print(json.dumps(run_demo(parser.parse_args().scenario),ensure_ascii=False,indent=2))

if __name__=="__main__":
    main()
