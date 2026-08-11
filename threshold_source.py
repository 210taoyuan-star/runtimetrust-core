"""管轄區門檻來源 —— 讓「換 pack 就換門檻」在程式上真的成立。

現況(2026-08-10 盤點)
------------------------
`vr12_safety_gate` 的門檻來自探針的 `safety_gate_meta.json`。規則模組
`tw-threshold-v1.json` 也宣告了門檻,但**沒有任何 runtime 程式讀它**。
所以「新增管轄區只出 pack、不動 runtime」在門檻這一項上靜默不成立:
換掉 pack,判定一個位元都不會變。

runtime 對 `jurisdiction` 的搜尋結果是零,交付包也只帶了 `sgdemo-v1.json`
一個組合 —— 選擇機制不是壞掉,是不存在。

本模組補上那一段
----------------
    RRCA_JURISDICTION → 組合檔 → THRESHOLD 模組 → threshold_contract 解析
                                       ↓
                         與探針 meta 交叉核對,不一致即 SOURCE_CONFLICT

**沒有預設管轄區。** 預設成 TW 會讓新加坡的部署安靜地套用台灣的風險胃納,
而那個錯誤在任何測試上都看不出來 —— 兩邊的門檻都是有效數字。

逃生門是明示的
--------------
`RRCA_THRESHOLD_SOURCE=probe_meta_only` 可以退回舊行為,但它會被記進
`provenance()` 並出現在收據上。逃生門存在,但不得靜默 —— 這與封緘腳本的
`--defer-runtime-proof` 蓋 `DEFERRED_UNPROVEN` 是同一條規矩。
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Optional

import threshold_contract as tc

SPEC = "runtimetrust-threshold-source-v1"
CODES = ("JURISDICTION_NOT_CONFIGURED", "COMPOSITION_ABSENT",
         "JURISDICTION_AMBIGUOUS",
         "THRESHOLD_MODULE_ABSENT", "MODULE_HASH_MISSING", "MODULE_HASH_MISMATCH",
         "JURISDICTION_MISMATCH", "ESCAPE_HATCH_ACTIVE", "ESCAPE_HATCH_META_MISSING")

_HERE = Path(__file__).resolve().parent
_RULES = _HERE.parent / "regulation_rule"


class ThresholdSourceError(RuntimeError):
    """僅具名拋出。"""


def _die(code: str, detail: str) -> None:
    raise ThresholdSourceError(f"{code}: {detail}")


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def escape_hatch_active() -> bool:
    return os.getenv("RRCA_THRESHOLD_SOURCE") == "probe_meta_only"


def _composition(jurisdiction: str) -> tuple[Path, dict]:
    comp_dir = _RULES / "compositions"
    if not comp_dir.is_dir():
        _die("COMPOSITION_ABSENT", f"找不到組合目錄 {comp_dir}")
    pinned = os.getenv("RRCA_COMPOSITION_ID")
    hits = []
    for p in sorted(comp_dir.glob("*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        if str(d.get("jurisdiction", "")).upper() != jurisdiction.upper():
            continue
        if pinned and d.get("composition_id") != pinned:
            continue
        hits.append((p, d))
    if len(hits) > 1:
        _die("JURISDICTION_AMBIGUOUS",
             f"{jurisdiction} 有 {len(hits)} 個組合 "
             f"{[d.get('composition_id') for _, d in hits]} —— "
             "以 RRCA_COMPOSITION_ID 指定,不得由檔名順序決定")
    if hits:
        return hits[0]
    have = sorted(json.loads(p.read_text(encoding="utf-8")).get("jurisdiction")
                  for p in comp_dir.glob("*.json"))
    _die("COMPOSITION_ABSENT",
         f"管轄區 {jurisdiction!r} 無對應組合;本包僅含 {have} —— "
         "新增管轄區的做法是加一個組合與其模組,不是改 runtime")


def load(jurisdiction: Optional[str] = None) -> dict:
    """解析出本部署實際生效的門檻。回傳可直接進收據的結構。"""
    j = jurisdiction or os.getenv("RRCA_JURISDICTION")
    if not j:
        _die("JURISDICTION_NOT_CONFIGURED",
             "未設定 RRCA_JURISDICTION —— **不得預設**。"
             "預設成某一法域會讓其他法域的部署安靜地套用錯誤的風險胃納,"
             "而兩邊的門檻都是有效數字,任何測試都看不出來")

    comp_path, comp = _composition(j)
    ref = next((m for m in comp.get("modules", [])
                if m.get("module_type") == "THRESHOLD"), None)
    if ref is None:
        _die("THRESHOLD_MODULE_ABSENT",
             f"組合 {comp.get('composition_id')} 未含 THRESHOLD 模組")

    mod_path = (comp_path.parent / ref["ref"]).resolve()
    if not mod_path.exists():
        _die("THRESHOLD_MODULE_ABSENT", f"{mod_path}")
    got = _sha(mod_path)
    expected_sha = ref.get("sha256")
    if not expected_sha:
        _die("MODULE_HASH_MISSING",
             f"{comp.get('composition_id')} 的 THRESHOLD ref 未宣告 sha256 —— "
             "沒有完整性基線就不能宣稱模組未被替換")
    if got != expected_sha:
        _die("MODULE_HASH_MISMATCH",
             f"{mod_path.name}:組合記 {expected_sha[:16]},實際 {got[:16]} —— "
             "先驗完整性再服從內容")

    doc = json.loads(mod_path.read_text(encoding="utf-8"))
    if str(doc.get("jurisdiction", "")).upper() != j.upper():
        _die("JURISDICTION_MISMATCH",
             f"組合宣告 {j},模組自述 {doc.get('jurisdiction')}")

    pl = doc["payload"]
    langs = {k: tc.parse(f"threshold.{k}", v)
             for k, v in (pl.get("thresholds") or {}).items()}
    extras = {k: tc.parse(f"bypass.{k}", v)
              for k, v in (pl.get("bypass") or {}).items()}
    return {"spec": SPEC, "jurisdiction": j.upper(),
            "composition_id": comp.get("composition_id"),
            "module_id": doc.get("module_id"),
            "module_sha256": got,
            "thresholds": langs, "bypass": extras}


def cross_check(loaded: dict, probe_meta: Any) -> list[str]:
    """把 pack 的值與探針 meta 對一次。不一致由 threshold_contract 具名拒絕。"""
    checked = []
    if probe_meta is None:
        return checked
    single = probe_meta if not isinstance(probe_meta, dict) or "value" in probe_meta else None
    for name, t in loaded["thresholds"].items():
        pv = (probe_meta.get(name) if isinstance(probe_meta, dict)
              and name in probe_meta else single)
        if pv is None:
            continue
        tc.resolve(f"threshold.{name}",
                   {"value": t.value, "adjustability": t.adjustability,
                    "authority": t.authority, "direction": t.direction,
                    "bound": t.bound, "ratchet": t.ratchet}, pv)
        checked.append(name)
    return checked


def provenance(loaded: Optional[dict]) -> dict:
    """進收據的出處。逃生門必須在這裡看得見。"""
    if escape_hatch_active():
        return {"spec": SPEC, "source": "PROBE_META_ONLY",
                "code": "ESCAPE_HATCH_ACTIVE",
                "_meaning": "門檻取自探針中繼資料而非管轄區 pack。"
                            "換 pack 不會改變本部署的判定。"}
    if loaded is None:
        return {"spec": SPEC, "source": "NONE"}
    return {"spec": SPEC, "source": "JURISDICTION_PACK",
            "jurisdiction": loaded["jurisdiction"],
            "composition_id": loaded["composition_id"],
            "module_id": loaded["module_id"],
            "module_sha256": loaded["module_sha256"][:16],
            "thresholds": {k: t.describe() for k, t in loaded["thresholds"].items()},
            "bypass": {k: t.describe() for k, t in loaded["bypass"].items()}}
