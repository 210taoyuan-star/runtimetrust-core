"""DYNAMIC-01: monotonic synthetic budget at the SQLite transaction boundary.
Trusted host, fresh dedicated causal resource database, no external bypass claims.
"""
from contextlib import closing
from .versioned_resource import integer
from .causal_resource import CausalResource,CausalRuntime

GUARD="""CREATE TRIGGER risk_guard BEFORE INSERT ON journal BEGIN
 SELECT CASE WHEN (SELECT COUNT(*) FROM risk_budget)!=1
 OR NEW.units > (SELECT (ceiling-spent)/unit_cost FROM risk_budget WHERE id=1)
 THEN RAISE(ABORT,'RISK_BUDGET_EXCEEDED') END;
 END"""
CHARGE="""CREATE TRIGGER risk_charge AFTER INSERT ON journal BEGIN
 UPDATE risk_budget SET spent=spent+NEW.units*unit_cost WHERE id=1;
 END"""

class _GuardedCausalResource(CausalResource):
    """Validate budget configuration and invariants inside every state read.
    Inherited apply calls _state under BEGIN IMMEDIATE before and after writes.
    Trusted host only; SQL administrators remain outside the threat model.
    """
    def __init__(self,path,*,ceiling,unit_cost,initial=None,**config):
        self._ceiling=ceiling
        self._unit_cost=unit_cost
        self._budget_ready=False
        super().__init__(path,initial=initial,**config)

    def _state(self,db):
        state=super()._state(db)
        if self._budget_ready:
            _audit_budget(db,state,self._ceiling,self._unit_cost)
        return state

def _audit_budget(db,state,ceiling,unit_cost):
    rows=db.execute("SELECT id,ceiling,unit_cost,spent FROM risk_budget").fetchall()
    if len(rows)!=1 or rows[0][:3]!=(1,ceiling,unit_cost):
        raise ValueError("RISK_CONFIG_MISMATCH")
    spent=integer(rows[0][3],0,ceiling)
    if spent!=state["consumed"]*unit_cost:
        raise ValueError("RISK_CONSERVATION_FAILURE")
    actual=dict(db.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger' AND name IN ('risk_guard','risk_charge')"))
    if actual!={"risk_guard":GUARD,"risk_charge":CHARGE}:
        raise ValueError("RISK_TRIGGER_MISMATCH")
    return {"ceiling":ceiling,"unit_cost":unit_cost,"spent":spent,"remaining":ceiling-spent,"resource":state}

class BudgetedResource:
    """Host-only wrapper. Never expose raw connection or signing keys to agent."""
    def __init__(self,path,*,ceiling,unit_cost,receipt_key,initial=None,**config):
        self.ceiling=integer(ceiling,1)
        self.unit_cost=integer(unit_cost,1)
        self.resource=_GuardedCausalResource(path,ceiling=self.ceiling,unit_cost=self.unit_cost,receipt_key=receipt_key,initial=initial,**config)
        with closing(self.resource.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            if initial is not None:
                db.execute("""CREATE TABLE risk_budget(id INTEGER PRIMARY KEY CHECK(id=1),
                 ceiling INTEGER NOT NULL CHECK(ceiling>0),unit_cost INTEGER NOT NULL CHECK(unit_cost>0),
                 spent INTEGER NOT NULL CHECK(spent>=0 AND spent<=ceiling))""")
                db.execute("INSERT INTO risk_budget VALUES(1,?,?,0)",(self.ceiling,self.unit_cost))
                db.execute(GUARD)
                db.execute(CHARGE)
            self._audit(db)
            db.commit()
        self.resource._budget_ready=True
    def _audit(self,db):
        state=self.resource._state(db)
        return _audit_budget(db,state,self.ceiling,self.unit_cost)
    def snapshot(self):
        with closing(self.resource.connect()) as db:
            db.execute("BEGIN")
            return self._audit(db)

class BudgetedRuntime:
    def __init__(self,*,budget,adapter,policy,issuer):
        if type(budget) is not BudgetedResource:raise ValueError("BUDGET_REQUIRED")
        self.budget=budget
        self.runtime=CausalRuntime(adapter=adapter,policy=policy,resource=budget.resource,issuer=issuer)
    def execute(self,credential,*,units):
        try:
            integer(units,1)
            before=self.budget.snapshot()
            if units*before["unit_cost"]>before["remaining"]:
                return {"status":"REJECTED","reason":"RISK_BUDGET_EXCEEDED"}
            # Precheck is advisory; trigger enforces the same bound under write lock.
            result=self.runtime.execute(credential,units=units)
            if result["status"]=="APPLIED":
                try:result["risk_observation"]=self.budget.snapshot()
                except Exception:return {"status":"UNKNOWN","reason":"POST_COMMIT_AUDIT_FAILURE"}
            return result
        except Exception:
            return {"status":"UNKNOWN","reason":"RISK_OR_INPUT_FAILURE"}
