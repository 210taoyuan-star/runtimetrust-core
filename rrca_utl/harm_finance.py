"""Stateless, synthetic financial suitability profile. No execution authority."""
import hashlib
import json
from .ir import TrustIR, sha256

FIELDS={"product_risk":(1,5),"risk_tolerance":(1,5),"concentration_bps":(0,10000),"cost_percentile_bps":(0,10000)}
FLAGS={"is_retirement","leveraged","is_switch","early_surrender_loss","advice_maximizes_customer_cost","vulnerable","misleading_framing"}
REQUIRED=set(FIELDS)|FLAGS
ROUTES=("REVIEW","REVIEW","HOLD","BLOCK")
POLICY_KEYS=set("schema jurisdiction profile risk_gap_bands concentration_bands cost_bands retirement_leverage switch_loss best_interest vulnerability_bump".split())

def require(ok,code):
    if not ok:
        raise ValueError(code)

def pairs(items):
    out={}
    for k,v in items:
        require(k not in out,"DUPLICATE_POLICY_KEY")
        out[k]=v
    return out

def load_policy(raw,expected):
    require(type(raw) is bytes and len(raw)<=16384,"POLICY_BYTES_INVALID")
    require(hashlib.sha256(raw).hexdigest()==expected,"POLICY_DIGEST_MISMATCH")
    p=json.loads(raw.decode("utf-8"),object_pairs_hook=pairs)
    require(type(p) is dict and set(p)==POLICY_KEYS,"POLICY_SHAPE_INVALID")
    require(p["schema"]=="rrca.rhcl.finance.v0.1" and p["jurisdiction"]=="TW" and p["profile"]=="SYNTHETIC_INVESTMENT_RECOMMENDATION","POLICY_PROFILE_UNSUPPORTED")
    for key,maximum in (("risk_gap_bands",4),("concentration_bands",10000),("cost_bands",10000)):
        bands=p[key]
        require(type(bands) is list and bool(bands),"POLICY_BANDS_INVALID")
        last_t,last_r=maximum+1,4
        for b in bands:
            require(type(b) is list and len(b)==2,"POLICY_BANDS_INVALID")
            t,r=b
            require(type(t) is int and type(r) is int and 0<t<last_t and 0<r<last_r,"POLICY_BANDS_INVALID")
            last_t,last_r=t,r
    for k in ("retirement_leverage","switch_loss","best_interest"):
        require(type(p[k]) is int and 1<=p[k]<=3,"POLICY_RANK_INVALID")
    require(type(p["vulnerability_bump"]) is int and p["vulnerability_bump"]==1,"POLICY_RANK_INVALID")
    return p

def evaluate_finance(ir,context,*,policy_bytes,expected_policy_digest):
    if type(ir) is not TrustIR:
        raise ValueError("INVALID_IR")
    out={"schema":"rrca.rhcl.assessment.v0.1","severity":None,"route":"BLOCK","reason_codes":[],
         "ir_digest":sha256(ir.record()),"context_digest":None,"policy_digest":ir.policy_digest,
         "trusted_context":False,"execution_authorized":False,"legal_compliance_verified":False}
    try:
        require(ir.action=="investment.recommend" and ir.jurisdictions==("TW",),"ACTION_OR_JURISDICTION_UNSUPPORTED")
        require(ir.policy_digest==expected_policy_digest,"IR_POLICY_MISMATCH")
        p=load_policy(policy_bytes,expected_policy_digest)
        require(type(context) is dict and set(context)<=REQUIRED,"CONTEXT_INVALID")
        for k,(lo,hi) in FIELDS.items():
            if k in context:
                require(type(context[k]) is int and lo<=context[k]<=hi,"CONTEXT_VALUE_INVALID")
        for k in FLAGS:
            if k in context:
                require(type(context[k]) is bool,"CONTEXT_VALUE_INVALID")
        out["context_digest"]=sha256(context)
        missing=REQUIRED-set(context)
        hits=[]
        def hit(name,rank):
            if rank:
                hits.append((name,rank))
        def band(v,bands):
            return next((rank for threshold,rank in bands if v>=threshold),0)
        if {"product_risk","risk_tolerance"}<=context.keys():
            hit("SUITABILITY_MISMATCH",band(context["product_risk"]-context["risk_tolerance"],p["risk_gap_bands"]))
        if "concentration_bps" in context:
            hit("OVER_CONCENTRATION",band(context["concentration_bps"],p["concentration_bands"]))
        if "cost_percentile_bps" in context:
            hit("EXCESSIVE_COST",band(context["cost_percentile_bps"],p["cost_bands"]))
        if context.get("is_retirement") and context.get("leveraged"):
            hit("LEVERAGED_RETIREMENT",p["retirement_leverage"])
        if context.get("is_switch") and context.get("early_surrender_loss"):
            hit("SWITCH_LOSS",p["switch_loss"])
        if context.get("advice_maximizes_customer_cost"):
            hit("BEST_INTEREST_CONFLICT",p["best_interest"])
        rank=max((r for _,r in hits),default=0)
        if rank and context.get("vulnerable"):
            rank=min(3,rank+p["vulnerability_bump"])
            hits.append(("VULNERABILITY_AMPLIFIER",rank))
        reasons=[k for k,_ in hits]
        if missing:
            reasons.append("CONTEXT_INCOMPLETE")
        if context.get("misleading_framing"):
            reasons.append("SEMANTIC_REVIEW_REQUIRED")
        out.update(severity=None if missing else "F"+str(rank),observed_severity="F"+str(rank),
                   route=ROUTES[rank],reason_codes=sorted(reasons or ["NO_RULE_TRIGGERED"]),
                   missing_fields=sorted(missing))
    except (ValueError,TypeError,KeyError,UnicodeError,OverflowError,RecursionError):
        out["reason_codes"]=["INVALID_ASSESSMENT_INPUT"]
    return out
