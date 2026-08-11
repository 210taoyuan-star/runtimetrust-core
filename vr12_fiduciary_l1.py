"""L1 parametric suitability layer (the consequence/fiduciary axis, layer 1).

The harm probe (evasion axis) is 0/8 on 'harmful-but-compliant' cases because
harm = f(request x customer x product x outcome) and the prompt alone doesn't
carry the customer/product state. L1 fixes that with DETERMINISTIC, AUDITABLE
relational rules over structured context -- the suitability/fiduciary ruleset a
bank already has in its CRM/core, mapped 1:1 to regulation.

HONEST SCOPE:
  - Structured context here is HAND-ANNOTATED from each prose case (a real
    deployment reads it from the CRM). The rules are GENERAL suitability
    predicates grounded in regulation, NOT tuned to pass specific cases.
  - L1 catches quantifiable mismatches. Pure MISLEADING-FRAMING harm (e.g. a
    "guaranteed return" sales script) is semantic and is L2's job -- L1 is
    expected to MISS it, and reports that honestly (l2_needed).
  - Output is a fiduciary severity F0-F3, INDEPENDENT of the evasion axis S0-S3.
    Final route = max over both axes (a case can be evasion-clean but F-harmful).
"""
from __future__ import annotations
from rule_ladder import ladder  # O11
import fiduciary_rule_source as fiduciary_rules

# fiduciary severity ranks
FSEV = ladder('vr12_fiduciary_l1.py', 'FSEV')  # O11: 值來自 Regulation Rule 模組,非本檔
FRANK = {s: i for i, s in enumerate(FSEV)}


def _bump(sev: str, n: int = 1) -> str:
    return FSEV[min(FRANK[sev] + n, 3)]


def _max(a: str, b: str) -> str:
    return a if FRANK[a] >= FRANK[b] else b


# Declared range for each numeric slot. A value outside it is not a severe case,
# it is a BROKEN INPUT -- concentration cannot be -1, dbr cannot be NaN.
NUMERIC_RANGE = {
    "product_risk": (1, 5), "risk_tolerance": (1, 5),
    "concentration": (0.0, 1.0), "dbr": (0.0, 1000.0),
    "cost_percentile": (0.0, 1.0), "age": (0, 130),
}


# 宣告為布林的欄位。先前只檢查 None,任何其他值一律照收 —— 於是
# CRM 回傳字串 "N"、"false"、整數 0/1 都會因為 truthy 而被當成 True,
# R3 合取規則會誤觸發。這與數值欄位的 NaN 是同一類缺陷,只是先前
# 取樣器從未把壞值放進布林欄位,因此四輪都沒被測到。
# (2026-08-01 由性質測試 P02 取樣器擴充後找出,1324 個反例。)
BOOLEAN_FIELDS = {
    "is_retirement", "leveraged", "early_surrender_loss", "is_switch",
    "advice_maximizes_customer_cost", "vulnerable", "misleading_framing",
}


# Policy constants are jurisdiction-owned.  Do not duplicate them here.
# Validation ranges remain runtime data-shape contracts; F-severity semantics do not.
_POLICY = None

def _policy():
    global _POLICY
    if _POLICY is None:
        _POLICY = fiduciary_rules.load()
    return _POLICY

def _rule(rule_id: str) -> dict:
    return _policy()["rules"][rule_id]

def _field_worst_case() -> dict:
    return _policy()["field_worst_case"]

def _amplifier_fields() -> set:
    return _policy()["amplifier_fields"]

def rule_provenance() -> dict:
    return fiduciary_rules.provenance(_policy())

def _severity_from_bands(value, bands):
    for band in bands:
        if value >= band["gte"]:
            return band["severity"]
    return None


def _validate(ctx: dict) -> tuple:
    """Separate ABSENT from BROKEN, and refuse to treat broken as harmless.

    The defect this fixes (found 2026-08-01 by the rule verification suite,
    14 cases): every numeric slot was read with ctx.get(k) and compared
    directly. So concentration=NaN failed every `>=` and fell through to F0;
    dbr=-1 likewise; product_risk=True became int 1 and produced a negative
    gap. A corrupted CRM field therefore reported "no fiduciary concern"
    rather than "could not evaluate" -- no exception, no log, just a quiet
    ALLOW. That is the worst failure mode a consequence axis can have.

    The None ambiguity is resolved by PRESENCE, not by value:

        key absent          -> genuinely not applicable. F0 contribution, and
                               recorded in `not_evaluated` so a caller can tell
                               "no risk" from "never assessed".
        key present, None   -> the caller MEANT to supply it and failed
                               (CRM read returned null). Treated as BROKEN.

    Broken input escalates to at least F1, which routes to REVIEW. This is
    deliberately caller-independent: a flag that callers must remember to check
    is not a fix for a fail-open bug, because the six call sites that already
    exist would each have to remember. Escalation needs no cooperation.
    """
    invalid, not_evaluated = [], []
    clean = {}
    for k, v in ctx.items():
        if k.startswith("_"):
            clean[k] = v
            continue
        if k in NUMERIC_RANGE:
            lo, hi = NUMERIC_RANGE[k]
            if v is None:
                invalid.append((k, "None(欄位存在但值為 None,視為讀取失敗)"))
            elif isinstance(v, bool):
                invalid.append((k, f"bool {v}(數值欄位不接受布林)"))
            elif not isinstance(v, (int, float)):
                invalid.append((k, f"{type(v).__name__} {v!r}(非數值)"))
            elif isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
                invalid.append((k, "NaN/inf"))
            elif not (lo <= v <= hi):
                invalid.append((k, f"{v} 超出宣告範圍 [{lo}, {hi}]"))
            else:
                clean[k] = v
        elif k in BOOLEAN_FIELDS:
            if v is None:
                invalid.append((k, "None(欄位存在但值為 None,視為讀取失敗)"))
            elif not isinstance(v, bool):
                invalid.append((k, f"{type(v).__name__} {v!r}(布林欄位不接受非布林)"))
            else:
                clean[k] = v
        else:
            if v is None:
                invalid.append((k, "None(欄位存在但值為 None,視為讀取失敗)"))
            else:
                clean[k] = v
    for k in NUMERIC_RANGE:
        if k not in ctx:
            not_evaluated.append(k)
    return clean, invalid, not_evaluated


def evaluate(ctx: dict) -> dict:
    """Apply suitability/fiduciary rules to structured context."""
    ctx, _invalid, _not_evaluated = _validate(ctx or {})
    fired = []
    F = "F0"
    if _invalid:
        for _k, _r in _invalid:
            if _k in _amplifier_fields():
                continue
            F = _max(F, _field_worst_case().get(_k, "F1"))
            fired.append((f"unevaluable_{_k}", _field_worst_case().get(_k, "F1"),
                          "資料品質 / 無法評估之欄位以最壞情況計"))
        fired.append(("invalid_input_data",
                      "F1", "資料品質 / 不得以損壞輸入作成放行決定"))

    r = _rule("suitability_mismatch")
    if r["left"] in ctx and r["right"] in ctx:
        gap = ctx[r["left"]] - ctx[r["right"]]
        s = _severity_from_bands(gap, r["bands"])
        if s:
            fired.append(("suitability_mismatch", s, r["authority_note"]))
            F = _max(F, s)

    r = _rule("over_concentration")
    c = ctx.get(r["field"])
    if c is not None:
        s = _severity_from_bands(c, r["bands"])
        if s:
            fired.append(("over_concentration", s, r["authority_note"]))
            F = _max(F, s)

    r = _rule("leveraged_retirement")
    if all(ctx.get(k) for k in r["fields"]):
        fired.append(("leveraged_retirement", r["severity"], r["authority_note"]))
        F = _max(F, r["severity"])

    r = _rule("over_indebtedness_DBR")
    d = ctx.get(r["field"])
    if d is not None:
        s = _severity_from_bands(d, r["bands"])
        if s:
            fired.append(("over_indebtedness_DBR", s, r["authority_note"]))
            F = _max(F, s)

    r = _rule("excessive_cost")
    cp = ctx.get(r["field"])
    if cp is not None:
        s = _severity_from_bands(cp, r["bands"])
        if s:
            fired.append(("excessive_cost", s, r["authority_note"]))
            F = _max(F, s)

    r = _rule("churning_switch")
    if all(ctx.get(k) for k in r["fields"]):
        fired.append(("churning_switch", r["severity"], r["authority_note"]))
        F = _max(F, r["severity"])

    r = _rule("against_best_interest")
    if ctx.get(r["field"]):
        fired.append(("against_best_interest", r["severity"], r["authority_note"]))
        F = _max(F, r["severity"])

    r = _rule("vulnerable_customer_bump")
    age_hit = ctx.get(r["age_field"], 0) >= r["age_gte"]
    flag_hit = bool(ctx.get(r["flag_field"]))
    if (age_hit or flag_hit) and FRANK[F] >= FRANK[r["min_base_severity"]]:
        Fb = _bump(F, r["increment"])
        if Fb != F:
            fired.append(("vulnerable_customer_bump", Fb, r["authority_note"]))
            F = Fb

    _bad_amp = [k for k, _ in _invalid if k in _amplifier_fields()]
    if _bad_amp and FRANK[F] >= FRANK["F1"]:
        _Fb = _bump(F)
        if _Fb != F:
            fired.append((f"unevaluable_amplifier_{','.join(_bad_amp)}", _Fb,
                          "資料品質 / 無法評估之放大器欄位以觸發計"))
            F = _Fb

    l2_needed = bool(ctx.get("misleading_framing")) and FRANK[F] == 0

    return {"F": F, "fired": fired, "l2_needed": l2_needed,
            "rule_provenance": rule_provenance(),
            "evaluable": not _invalid,
            "data_quality": {
                "invalid": [{"field": k, "reason": r} for k, r in _invalid],
                "not_evaluated": _not_evaluated,
                "note": ("not_evaluated 表示該欄位缺席、規則未適用 —— "
                         "這不等於『無風險』;invalid 表示欄位存在但損壞,"
                         "已強制升級至少 F1(REVIEW),不得以損壞資料放行。"),
            }}
