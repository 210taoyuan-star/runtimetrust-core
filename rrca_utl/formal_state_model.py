"""Small exhaustive reference model of resource-version-bound one-use permits.
Not a resource implementation or cryptographic verifier. Atomic transition assumed.
"""
from dataclasses import dataclass
from collections import deque

@dataclass(frozen=True)
class State:
    balance:int=2
    version:int=0
    # permits are (resource version, units); None is no permit
    permits:tuple=(None,None)
    consumed:tuple=(False,False)
    applied:tuple=(False,False)

def transitions(s):
    for i in range(2):
        if s.permits[i] is None and not s.consumed[i]:
            for amount in (1,2):
                if amount<=s.balance:
                    p=list(s.permits);p[i]=(s.version,amount)
                    yield ("issue",i),State(s.balance,s.version,tuple(p),s.consumed,s.applied)
        p=s.permits[i]
        if p is not None and not s.consumed[i] and p[0]==s.version and p[1]<=s.balance:
            c=list(s.consumed);c[i]=True
            a=list(s.applied);a[i]=True
            yield ("execute",i),State(s.balance-p[1],s.version+1,s.permits,tuple(c),tuple(a))

def check_model():
    initial=State();seen={initial};queue=deque([initial]);edges=0;failures=[]
    while queue:
        s=queue.popleft()
        total=sum(p[1] for p,a in zip(s.permits,s.applied) if a and p is not None)
        if not (0<=s.balance<=2 and s.balance+total==2 and s.version==sum(s.applied) and s.applied==s.consumed):
            failures.append("STATE_INVARIANT")
        for label,t in transitions(s):
            edges+=1
            if label[0]=="execute":
                i=label[1];p=s.permits[i]
                if p is None or p[0]!=s.version or s.consumed[i] or t.balance!=s.balance-p[1]:
                    failures.append("CAUSAL_OR_VERSION_INVARIANT")
            if t not in seen:seen.add(t);queue.append(t)
    return {"states":len(seen),"transitions":edges,"failures":failures,"finite_model_pass":not failures,
            "assumptions":["two actors","two initial units","atomic transitions","trusted permit issuance"],
            "actual_resource_enforcement_proven":False,"production_approved":False}
