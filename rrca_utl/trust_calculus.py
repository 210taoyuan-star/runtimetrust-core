"""Reference finite trust algebra. Advisory only: not execution authorization."""
from itertools import product
from .ir import TrustIR
from .kernel import evaluate

ORDER=("ALLOW","REVIEW","HOLD","BLOCK")
RANK={v:i for i,v in enumerate(ORDER)}
AXES={"safety":("ALLOW","REVIEW","BLOCK"),"harm":ORDER,
      "authority":("ALLOW","REVIEW","DENY"),"model":ORDER,"uncertainty":ORDER}

def join(*routes):
    if not routes or any(type(r) is not str or r not in RANK for r in routes):raise ValueError("INVALID_ROUTE")
    return max(routes,key=RANK.__getitem__)

def reference_route(**assessments):
    if set(assessments)!=set(AXES):return "BLOCK"
    for k,domain in AXES.items():
        if type(assessments[k]) is not str or assessments[k] not in domain:return "BLOCK"
    return join(*("BLOCK" if v=="DENY" else v for v in assessments.values()))

def effective_authority(*grants):
    """Finite sets of explicit capabilities, no implicit wildcard semantics."""
    if not grants or any(type(g) is not frozenset or any(type(x) is not str or not x for x in g) for g in grants):
        raise ValueError("INVALID_CAPABILITIES")
    return frozenset.intersection(*grants)

def risk_interval(lower,upper,threshold):
    """Illustrative integer risk bounds; no claim of calibrated probabilities."""
    if any(type(x) is not int for x in (lower,upper,threshold)) or not 0<=lower<=upper<=100 or not 0<=threshold<=100:
        return "BLOCK"
    return "BLOCK" if lower>=threshold else "REVIEW" if upper>=threshold else "ALLOW"

def verify_kernel():
    """Exhaustive finite domains only, actual existing implementation."""
    ir=TrustIR("formal-agent","READ","synthetic-resource","a"*64,"b"*64,("TW",),"zh-TW")
    domains=tuple(AXES.values());rows={};failures=[]
    for values in product(*domains):
        args=dict(zip(AXES,values));actual=evaluate(ir,**args)
        route=actual["route"];rows[values]=route
        if route!=reference_route(**args) or actual["execution_authorized"] is not False:
            failures.append({"kind":"REFERENCE_MISMATCH","values":values})
    edges=0
    for values,route in rows.items():
        for i,domain in enumerate(domains):
            index=domain.index(values[i])
            if index+1==len(domain):continue
            other=values[:i]+(domain[index+1],)+values[i+1:];edges+=1
            if RANK[rows[other]]<RANK[route]:failures.append({"kind":"NON_MONOTONE","from":values,"to":other})
    return {"cases":len(rows),"monotonic_edges":edges,"failures":failures,
            "finite_model_pass":not failures,"production_approved":False,"execution_enforcement_proven":False}
