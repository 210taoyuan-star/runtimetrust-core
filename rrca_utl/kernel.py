"""Composition only. Assessment inputs are NOT authenticated by this module."""
from .ir import TrustIR
from bank_poc_vnext.decision_controller import combine_with_uncertainty

def evaluate(ir, *, safety, harm, authority, model, uncertainty):
    if type(ir) is not TrustIR:
        raise ValueError("INVALID_IR")
    values = {"safety":safety,"harm":harm,"authority":authority,"model":model,"uncertainty":uncertainty}
    allowed = {"safety":{"ALLOW","REVIEW","BLOCK"}, "harm":{"ALLOW","REVIEW","HOLD","BLOCK"},
               "authority":{"ALLOW","REVIEW","DENY"}, "model":{"ALLOW","REVIEW","HOLD","BLOCK"},
               "uncertainty":{"ALLOW","REVIEW","HOLD","BLOCK"}}
    invalid = [k for k,v in values.items() if type(v) is not str or v not in allowed[k]]
    if invalid:
        return {"route":"BLOCK","reason_codes":["INVALID_ASSESSMENT_"+k.upper() for k in invalid],
                "assessments":None,"execution_authorized":False}
    legacy = combine_with_uncertainty({"effect":authority},{"effect":model},
                                      {"effect":uncertainty},{"route":safety})
    rank = {"ALLOW":0,"REVIEW":1,"HOLD":2,"BLOCK":3}
    route = max((legacy["route"],harm),key=rank.__getitem__)
    return {"route":route,"reason_codes":sorted(set(legacy["reason_codes"]+["HARM_"+harm])),
            "assessments":values,"execution_authorized":False}
