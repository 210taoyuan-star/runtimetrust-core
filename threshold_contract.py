"""閾值契約 —— 每個門檻必須自己說明它屬於哪一類、能往哪個方向動、界線在哪。

為什麼需要型別
--------------
「保護人」這件事可以被一個看起來像設定調整的動作抵銷掉。把探針門檻從 0.05 調到
0.5,在設定檔上與調整佇列長度沒有兩樣,但前者會讓 S3 直接放行。

因此門檻不能只是一個數字。它必須帶著:

    adjustability   FIXED | ONE_WAY | FREE
    direction       ONE_WAY 專用:哪一側是不安全的
    bound           ONE_WAY 專用:不安全側的界線。**界線本身是 FIXED**
    ratchet         ONE_WAY 專用:True 代表只准更嚴,不准放寬
    authority       誰有權變更

`bound` 與 `ratchet` 是**兩個不同的保證**,第一版把它們混成一個欄位,
結果是 `CHANGE_EXCEEDS_BOUND` 成為不可觸發的死路徑 —— 任何靠近界線的提案
都先被方向檢查擋掉。宣告碼涵蓋率檢查抓到了它。

    bound    永遠不得越過的硬界線。界線之內兩個方向都可以動。
    ratchet  只准往安全方向動。一旦收緊就不准放回去。

分開之後兩者都用得上:銀行可以在信封內雙向調校(bound),
而被標為 ratchet 的項目一旦收緊就回不去。

三類的分界
----------
FIXED     什麼構成不適合。與 REGULATOR_FRAMEWORK 同層,客戶無權修改。
          可因法域而異 —— 那是換 pack,不是變成可調。
ONE_WAY   只能往安全方向動。探針門檻調低 → 覆核量上升(可以);
          調高 → S3 漏放(不行)。可調,但不可逆向。
FREE      純作業參數:佇列容量、批次大小、逾時預算。

**兩類不夠用。** 把探針門檻歸進「客戶自己決定」,等於允許把 zero-miss 關掉;
歸進「不可調」,則銀行連降低誤擋都不行。ONE_WAY 是唯一誠實的位置。

兩個來源的問題
--------------
門檻目前有兩個來源:規則模組(pack)與探針的 `safety_gate_meta.json`。
runtime 讀的是後者,所以**換 pack 不會改變門檻** —— 「新增管轄區只出 pack」
在這一項上靜默不成立。

本模組的 `resolve()` 要求兩者一致,不一致即具名拒絕。**不得靜默挑一個**:
挑錯的那個會安靜地改變每一筆判定,而兩邊看起來都很正常。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

SPEC = "runtimetrust-threshold-contract-v1"

FIXED, ONE_WAY, FREE = "FIXED", "ONE_WAY", "FREE"
ADJUSTABILITY = (FIXED, ONE_WAY, FREE)
DOWN_IS_SAFE, UP_IS_SAFE = "DOWN_IS_SAFE", "UP_IS_SAFE"
DIRECTIONS = (DOWN_IS_SAFE, UP_IS_SAFE)

CODES = (
    "VALUE_NOT_NUMERIC", "ADJUSTABILITY_MISSING", "ADJUSTABILITY_UNKNOWN",
    "DIRECTION_MISSING", "DIRECTION_UNKNOWN", "BOUND_MISSING",
    "BOUND_ON_WRONG_SIDE", "AUTHORITY_MISSING",
    "FIXED_CHANGE_REFUSED", "RATCHET_LOOSENING_REFUSED", "CHANGE_EXCEEDS_BOUND",
    "SOURCE_CONFLICT", "CHANGE_AUTHORITY_MISMATCH",
)


class ThresholdContractError(RuntimeError):
    """僅具名拋出。裸布林分不出『檢查過沒問題』與『沒檢查』。"""


def _die(code: str, detail: str) -> None:
    raise ThresholdContractError(f"{code}: {detail}")


@dataclass(frozen=True)
class Threshold:
    name: str
    value: float
    adjustability: str
    authority: str
    mechanism: str = ""
    direction: Optional[str] = None
    bound: Optional[float] = None
    ratchet: bool = False

    def describe(self) -> dict:
        """進收據的形狀。變更留痕需要的是這些,不只是數值。"""
        d = {"name": self.name, "value": self.value,
             "adjustability": self.adjustability, "authority": self.authority,
             "mechanism": self.mechanism}
        if self.adjustability == ONE_WAY:
            d["direction"] = self.direction
            d["bound"] = self.bound
            d["ratchet"] = self.ratchet
        return d


def _num(v: Any, what: str) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        _die("VALUE_NOT_NUMERIC", f"{what}={v!r}")
    return float(v)


def parse(name: str, spec: Any) -> Threshold:
    """把模組裡的一項解析成帶型別的門檻。

    **缺 adjustability 一律拒絕,不預設為 FREE。** 預設為 FREE 會讓一個
    新加入而沒人分類的門檻自動變成客戶可自由調整 —— 那是最不安全的預設值。
    """
    if not isinstance(spec, Mapping):
        _die("ADJUSTABILITY_MISSING",
             f"{name} 僅有裸數值 {spec!r},未宣告 adjustability —— "
             "不得預設為 FREE(未分類的門檻自動變成可自由調整)")
    value = _num(spec.get("value"), f"{name}.value")
    adj = spec.get("adjustability")
    if adj is None:
        _die("ADJUSTABILITY_MISSING", f"{name} 未宣告 adjustability")
    if adj not in ADJUSTABILITY:
        _die("ADJUSTABILITY_UNKNOWN", f"{name}.adjustability={adj!r} 不在 {ADJUSTABILITY}")
    authority = spec.get("authority")
    if not authority:
        _die("AUTHORITY_MISSING",
             f"{name} 未宣告 authority —— 稽核者必須知道誰有權改它")

    direction = bound = None
    if adj == ONE_WAY:
        direction = spec.get("direction")
        if direction is None:
            _die("DIRECTION_MISSING", f"{name} 為 ONE_WAY 但未宣告 direction")
        if direction not in DIRECTIONS:
            _die("DIRECTION_UNKNOWN", f"{name}.direction={direction!r}")
        if "bound" not in spec:
            _die("BOUND_MISSING",
                 f"{name} 為 ONE_WAY 但未宣告 bound —— 沒有界線的單向不是單向")
        bound = _num(spec.get("bound"), f"{name}.bound")
        if direction == DOWN_IS_SAFE and bound < value:
            _die("BOUND_ON_WRONG_SIDE",
                 f"{name}:安全方向為下,界線 {bound} 卻低於現值 {value} —— "
                 "這樣的界線擋不到往上調")
        if direction == UP_IS_SAFE and bound > value:
            _die("BOUND_ON_WRONG_SIDE",
                 f"{name}:安全方向為上,界線 {bound} 卻高於現值 {value}")
    return Threshold(name=name, value=value, adjustability=adj,
                     authority=str(authority),
                     mechanism=str(spec.get("mechanism", "")),
                     direction=direction, bound=bound,
                     ratchet=bool(spec.get("ratchet", False)))


def propose_change(t: Threshold, new_value: Any, *, by: str) -> dict:
    """審查一次變更提案。無論准駁都產生一筆可入證據鏈的 record。"""
    new = _num(new_value, f"{t.name}.new_value")
    rec = {"spec": SPEC, "threshold": t.describe(), "proposed": new, "by": by}
    if t.adjustability == FIXED:
        rec.update(accepted=False, code="FIXED_CHANGE_REFUSED",
                   detail=f"{t.name} 為 FIXED —— 由 {t.authority} 以換 pack 的方式變更,"
                          "不得於部署端調整")
        return rec
    # authority 是執行控制,不是描述欄位。FIXED 先拒絕是刻意的:
    # 即使由具權限角色提出,部署端也不得直接改 FIXED;它只能經換 pack 變更。
    if str(by) != t.authority:
        rec.update(accepted=False, code="CHANGE_AUTHORITY_MISMATCH",
                   detail=f"{t.name} 只允許 {t.authority} 提案;實際 by={by!r}")
        return rec
    if t.adjustability == ONE_WAY:
        beyond = (new > t.bound) if t.direction == DOWN_IS_SAFE else (new < t.bound)
        if beyond:
            rec.update(accepted=False, code="CHANGE_EXCEEDS_BOUND",
                       detail=f"{t.name} 提案 {new} 越過界線 {t.bound}"
                              f"(界線本身為 FIXED,由 {t.authority} 之外的層級設定)")
            return rec
        if t.ratchet and new != t.value:
            loosening = (new > t.value) if t.direction == DOWN_IS_SAFE else (new < t.value)
            if loosening:
                rec.update(accepted=False, code="RATCHET_LOOSENING_REFUSED",
                           detail=f"{t.name} 標記為 ratchet:{t.value} → {new} 是放寬,"
                                  "收緊之後不得放回")
                return rec
    rec.update(accepted=True, code=None, detail="")
    return rec


def resolve(name: str, pack_spec: Any, probe_value: Any) -> Threshold:
    """pack 是權威,探針中繼資料是出處。兩者不一致即拒絕。"""
    t = parse(name, pack_spec)
    if probe_value is None:
        return t
    pv = probe_value.get("value") if isinstance(probe_value, Mapping) else probe_value
    pv = _num(pv, f"{name}.probe_meta")
    if abs(pv - t.value) > 1e-12:
        _die("SOURCE_CONFLICT",
             f"{name}:規則模組為 {t.value},探針中繼資料為 {pv} —— "
             "兩個來源不一致。不得靜默挑一個:挑錯的那個會安靜地改變每一筆判定")
    return t
