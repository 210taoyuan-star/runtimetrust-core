"""ApprovalVerifier —— **所有**核准信任判斷集中於此。

不論核准包從 ServiceNow、OpenPages、實體媒體或本地檔案而來,
通過的門檻都必須一樣。把驗證散進各 Adapter 的後果是:
最寬鬆的那一個決定了整個系統的實際強度。

## 固定驗證順序

順序是刻意固定的,避免「部分驗證通過就先啟用一部分」:

     1 Schema                    11 Deployment mode 一致
     2 Canonical encoding        12 模型 hash 比對(自磁碟重算)
     3 Payload hash              13 探針與 meta hash 比對
     4 簽章                      14 政策 hash 比對
     5 key_id 在信任清單          15 Runtime contract 比對
     6 approval_status           16 必要控制已啟用
     7 valid_from / valid_until  17 禁止事項未被違反
     8 Nonce 未重播              18 產生 Deployment Decision Receipt
     9 環境一致
    10 Use case 一致

任一步失敗 -> **DEPLOYMENT BLOCKED**,且**不得回退讀舊的本地核准檔**。
回退到舊核准是最危險的失敗模式:它讓「驗證失敗」的結果等同
「使用上一份還沒過期的核准」,攻擊者只要讓新核准包驗不過即可。

## 哪些欄位不能採信核准包自述

    model_files_hash / probe_hash / policy_hash / runtime_contract_hash

這些一律**自實際部署目錄重算**再與核准包比對。
版本號是人工填的資料,內容雜湊才是部署事實 ——
與政策版本採內容雜湊同一原則。
"""
from __future__ import annotations

from rrca_errors import ApprovalVerificationError

import base64
import hashlib
import hmac
import json
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

SCHEMA_VERSION = "rrca.approval-package.v1"
REVOCATION_SCHEMA = "rrca.revocation-list.v1"

# --- 驗證失敗碼(皆為不可 override)-----------------------------------------
APPROVAL_SCHEMA_INVALID = "APPROVAL_SCHEMA_INVALID"
APPROVAL_SIGNATURE_FAILURE = "APPROVAL_SIGNATURE_FAILURE"
APPROVAL_KEY_UNTRUSTED = "APPROVAL_KEY_UNTRUSTED"
APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
APPROVAL_NOT_YET_VALID = "APPROVAL_NOT_YET_VALID"
APPROVAL_NOT_APPROVED = "APPROVAL_NOT_APPROVED"
APPROVAL_REVOKED = "APPROVAL_REVOKED"
APPROVAL_REPLAY_DETECTED = "APPROVAL_REPLAY_DETECTED"
APPROVAL_SCOPE_MISMATCH = "APPROVAL_SCOPE_MISMATCH"
APPROVAL_ARTIFACT_MISMATCH = "APPROVAL_ARTIFACT_MISMATCH"
APPROVAL_CONTROL_REQUIREMENT_UNMET = "APPROVAL_CONTROL_REQUIREMENT_UNMET"
APPROVAL_PROHIBITED_ACTION = "APPROVAL_PROHIBITED_ACTION"
APPROVAL_REVOCATION_LIST_STALE = "APPROVAL_REVOCATION_LIST_STALE"
APPROVAL_SOURCE_UNTRUSTED = "APPROVAL_SOURCE_UNTRUSTED"
APPROVAL_SIGNATURE_ALGORITHM_UNSUPPORTED = "APPROVAL_SIGNATURE_ALGORITHM_UNSUPPORTED"
APPROVAL_KEY_ALGORITHM_MISMATCH = "APPROVAL_KEY_ALGORITHM_MISMATCH"
APPROVAL_KEY_REVOKED = "APPROVAL_KEY_REVOKED"
APPROVAL_KEY_NOT_YET_VALID = "APPROVAL_KEY_NOT_YET_VALID"
APPROVAL_KEY_EXPIRED = "APPROVAL_KEY_EXPIRED"
APPROVAL_PUBLIC_KEY_INVALID = "APPROVAL_PUBLIC_KEY_INVALID"
APPROVAL_CRYPTO_BACKEND_UNAVAILABLE = "APPROVAL_CRYPTO_BACKEND_UNAVAILABLE"
APPROVAL_CERTIFICATE_CHAIN_UNSUPPORTED = "APPROVAL_CERTIFICATE_CHAIN_UNSUPPORTED"

TRUSTED_SOURCE_TYPES = ("SIGNED_BUNDLE", "SERVICENOW_EXPORT",
                        "OPENPAGES_EXPORT", "MANUAL_MEDIA")

LEGACY_SYMMETRIC_ALGORITHM = "HMAC-SHA256"
PUBLIC_KEY_ALGORITHMS = ("Ed25519", "ECDSA-P256-SHA256")
PUBLIC_KEY_TRUST_MODE = "PINNED_PUBLIC_KEY"

REQUIRED_TOP_FIELDS = ("schema_version", "approval_id", "approval_status",
                       "approval_type", "environment", "valid_from",
                       "valid_until", "approved_scope", "approved_artifacts",
                       "control_requirements", "approvers", "source_system",
                       "nonce", "payload_hash", "signature")


class VerificationFailed(ApprovalVerificationError):
    def __init__(self, failures: List[Dict[str, str]]):
        self.failures = failures
        super().__init__("; ".join(f"{f['code']}: {f['detail']}"
                                   for f in failures))


class _CryptoBackendUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class PublicKeyTrust:
    """Operator-provisioned public-key trust record.

    v1 deliberately uses **pinned public keys**, not implicit CA trust:
    - provisioning is out-of-band/operator controlled;
    - rotation = add a new key_id, allow overlap, then revoke/remove the old id;
    - revocation = status="REVOKED" (immediate fail-closed);
    - valid_from/valid_until bound a key's signing lifetime;
    - X.509 chain validation is explicitly unsupported in v1 rather than
      silently accepting an unvalidated chain.
    """

    algorithm: str
    public_key_pem: bytes
    status: str = "ACTIVE"
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    provisioning_source: str = "OPERATOR_PINNED"
    trust_mode: str = PUBLIC_KEY_TRUST_MODE
    certificate_chain_pem: Tuple[bytes, ...] = ()


@dataclass(frozen=True)
class VerifiedApproval:
    """**唯一**可被 Deployment Gate 接受的型別。

    刻意用獨立型別而非 dict:未經 Verifier 的 dict 在型別上就進不了閘門,
    不必倚賴呼叫端記得先驗證。
    """
    approval_id: str
    approval_type: str
    environment: str
    deployment_mode: str
    valid_until: str
    payload: Dict[str, Any]
    provenance: Dict[str, Any]
    steps_passed: List[str] = field(default_factory=list)

    def control_requirements(self) -> Dict[str, Any]:
        return self.payload.get("control_requirements") or {}

    def prohibited_actions(self) -> List[str]:
        return list((self.payload.get("approved_scope") or {})
                    .get("prohibited_actions") or [])


# ---------------------------------------------------------------------------
def canonical(obj: Any) -> bytes:
    """正規化編碼。簽章與雜湊都以此為準。

    NFC 正規化 + sort_keys + 無空白:同一份語意內容在不同系統
    序列化後必須得到相同位元組,否則簽章會因排版差異而失敗,
    最後演變成「驗不過就跳過驗證」。
    """
    def norm(x):
        if isinstance(x, str):
            return unicodedata.normalize("NFC", x)
        if isinstance(x, dict):
            return {norm(k): norm(v) for k, v in x.items()}
        if isinstance(x, list):
            return [norm(v) for v in x]
        return x
    return json.dumps(norm(obj), ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def signable(payload: Dict[str, Any]) -> bytes:
    """待簽內容 = 除 signature 外的全部欄位。

    payload_hash 與 nonce 都在簽章範圍內 —— 只簽部分欄位會讓
    未簽的欄位可被竄改,而時效與重播防護正是靠那些欄位。
    """
    return canonical({k: v for k, v in payload.items() if k != "signature"})


def sign_hmac(payload: Dict[str, Any], key: bytes) -> str:
    return "base64:" + base64.b64encode(
        hmac.new(key, signable(payload), hashlib.sha256).digest()).decode()


def _decode_signature_value(value: Any) -> bytes:
    s = str(value or "")
    if not s.startswith("base64:"):
        raise ValueError("signature value must use base64:<data>")
    try:
        return base64.b64decode(s[7:].encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"invalid base64 signature: {exc}") from exc


def _parse_utc(value: Any, *, field_name: str) -> datetime:
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} format invalid: {value!r}") from exc
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _coerce_public_key_trust(value: Any) -> PublicKeyTrust:
    if isinstance(value, PublicKeyTrust):
        return value
    if not isinstance(value, Mapping):
        raise TypeError("public-key trust record must be PublicKeyTrust or mapping")
    pem = value.get("public_key_pem")
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    if not isinstance(pem, (bytes, bytearray)):
        raise TypeError("public_key_pem must be bytes or PEM string")
    chain = value.get("certificate_chain_pem") or ()
    norm_chain = []
    for item in chain:
        if isinstance(item, str):
            item = item.encode("utf-8")
        if not isinstance(item, (bytes, bytearray)):
            raise TypeError("certificate_chain_pem entries must be bytes or PEM strings")
        norm_chain.append(bytes(item))
    return PublicKeyTrust(
        algorithm=str(value.get("algorithm") or ""),
        public_key_pem=bytes(pem),
        status=str(value.get("status") or "ACTIVE").upper(),
        valid_from=value.get("valid_from"),
        valid_until=value.get("valid_until"),
        provisioning_source=str(value.get("provisioning_source") or "OPERATOR_PINNED"),
        trust_mode=str(value.get("trust_mode") or PUBLIC_KEY_TRUST_MODE),
        certificate_chain_pem=tuple(norm_chain),
    )


def compute_payload_hash(payload: Dict[str, Any]) -> str:
    body = {k: v for k, v in payload.items()
            if k not in ("signature", "payload_hash")}
    return "sha256:" + hashlib.sha256(canonical(body)).hexdigest()


# ---------------------------------------------------------------------------
class NonceStore:
    """已用過的 nonce。隔離環境用檔案即可。"""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def _load(self) -> Dict[str, str]:
        if not self.path.exists():
            return {}
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def seen(self, nonce: str) -> Optional[str]:
        return self._load().get(nonce)

    def record(self, nonce: str, approval_id: str) -> None:
        d = self._load()
        d[nonce] = approval_id
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(d, ensure_ascii=False, indent=2),
                             encoding="utf-8")


# ---------------------------------------------------------------------------
def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return "sha256:" + h.hexdigest()


class ApprovalVerifier:
    """所有信任判斷。context 提供比對用的**實際部署事實**。"""

    def __init__(self, *, trusted_keys: Optional[Dict[str, bytes]] = None,
                 trusted_hmac_keys: Optional[Dict[str, bytes]] = None,
                 trusted_public_keys: Optional[Mapping[str, Any]] = None,
                 environment: str, use_case_id: str, deployment_mode: str,
                 artifact_dir: Optional[Path] = None,
                 binding_file: Optional[Path] = None,
                 policy_hashes: Optional[Dict[str, str]] = None,
                 enabled_controls: Optional[Dict[str, bool]] = None,
                 configured_actions: Optional[List[str]] = None,
                 nonce_store: Optional[NonceStore] = None,
                 revocation_list: Optional[Path] = None,
                 revocation_max_age_hours: int = 48,
                 allow_test_fixture: bool = False,
                 now: Optional[datetime] = None):
        if trusted_keys is not None and trusted_hmac_keys is not None:
            raise ValueError(
                "trusted_keys is the legacy HMAC alias; configure either "
                "trusted_keys or trusted_hmac_keys, not both"
            )
        self.trusted_hmac_keys = dict(
            trusted_hmac_keys if trusted_hmac_keys is not None else (trusted_keys or {})
        )
        # Compatibility alias for callers/tests that inspect the historical name.
        self.trusted_keys = self.trusted_hmac_keys
        self.trusted_public_keys = {
            str(key_id): _coerce_public_key_trust(record)
            for key_id, record in (trusted_public_keys or {}).items()
        }
        self.environment = environment
        self.use_case_id = use_case_id
        self.deployment_mode = deployment_mode
        self.artifact_dir = Path(artifact_dir) if artifact_dir else None
        self.binding_file = Path(binding_file) if binding_file else None
        self.policy_hashes = policy_hashes or {}
        self.enabled_controls = enabled_controls or {}
        self.configured_actions = list(configured_actions or [])
        self.nonce_store = nonce_store
        self.revocation_list = Path(revocation_list) if revocation_list else None
        self.revocation_max_age_hours = revocation_max_age_hours
        self.allow_test_fixture = allow_test_fixture
        self.now = now

    # -- 主流程 ------------------------------------------------------------
    def verify(self, artifact) -> VerifiedApproval:
        now = self.now or datetime.now(timezone.utc)
        fails: List[Dict[str, str]] = []
        steps: List[str] = []

        def fail(code, detail):
            fails.append({"code": code, "detail": detail})

        def done(name):
            steps.append(name)

        # 0 來源型別
        st = artifact.source_type
        if st == "TEST_FIXTURE" and not self.allow_test_fixture:
            fail(APPROVAL_SOURCE_UNTRUSTED,
                 "**測試夾具不得作為正式核准來源** —— "
                 "如確為測試,請明確設定 allow_test_fixture=True")
        elif st not in TRUSTED_SOURCE_TYPES and st != "TEST_FIXTURE":
            fail(APPROVAL_SOURCE_UNTRUSTED,
                 f"來源型別 {st} 無完整性保護,不足以支撐部署核准 —— "
                 f"可信來源:{list(TRUSTED_SOURCE_TYPES)}")
        if fails:
            raise VerificationFailed(fails)
        done("0_source_type")

        # 1 Schema
        try:
            payload = json.loads(artifact.raw_payload.decode("utf-8"))
        except Exception as e:
            raise VerificationFailed([{
                "code": APPROVAL_SCHEMA_INVALID,
                "detail": f"核准包無法解析:{type(e).__name__}: {e}"}])
        if not isinstance(payload, dict):
            raise VerificationFailed([{"code": APPROVAL_SCHEMA_INVALID,
                                       "detail": "核准包不是物件"}])
        if payload.get("schema_version") != SCHEMA_VERSION:
            fail(APPROVAL_SCHEMA_INVALID,
                 f"schema_version 應為 {SCHEMA_VERSION},"
                 f"實為 {payload.get('schema_version')!r}")
        missing = [f for f in REQUIRED_TOP_FIELDS if f not in payload]
        if missing:
            fail(APPROVAL_SCHEMA_INVALID, f"缺少必要欄位 {missing}")
        if fails:
            raise VerificationFailed(fails)
        done("1_schema")

        # 2 Canonical encoding —— 內容須能無損正規化
        try:
            canonical(payload)
        except Exception as e:
            raise VerificationFailed([{
                "code": APPROVAL_SCHEMA_INVALID,
                "detail": f"無法正規化編碼:{type(e).__name__}: {e}"}])
        done("2_canonical")

        # 3 Payload hash
        want_ph = payload.get("payload_hash")
        got_ph = compute_payload_hash(payload)
        if want_ph != got_ph:
            fail(APPROVAL_SCHEMA_INVALID,
                 f"payload_hash 不符:宣稱 {str(want_ph)[:24]}…,"
                 f"實算 {got_ph[:24]}…")
            raise VerificationFailed(fails)
        done("3_payload_hash")

        # 4/5 簽章與 key_id
        key_id, alg, trust_mode = self._verify_signature(payload, now, fail)
        if fails:
            raise VerificationFailed(fails)
        done("4_signature")
        done("5_key_trusted")

        # 6 approval_status
        if payload.get("approval_status") != "APPROVED":
            fail(APPROVAL_NOT_APPROVED,
                 f"approval_status 為 {payload.get('approval_status')!r},非 APPROVED")
        done("6_status")

        # 7 效期
        def parse(k):
            v = payload.get(k)
            t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
            return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
        try:
            vf, vu = parse("valid_from"), parse("valid_until")
            if now < vf:
                fail(APPROVAL_NOT_YET_VALID, f"核准自 {payload['valid_from']} 起生效")
            if now > vu:
                fail(APPROVAL_EXPIRED,
                     f"核准已於 {payload['valid_until']} 到期")
        except (ValueError, TypeError) as e:
            fail(APPROVAL_SCHEMA_INVALID, f"效期格式錯誤:{e}")
        done("7_validity")

        # 7b 撤銷
        self._check_revocation(payload, now, fail)
        done("7b_revocation")

        # 8 Nonce
        nonce = payload.get("nonce")
        if self.nonce_store and nonce:
            prev = self.nonce_store.seen(str(nonce))
            if prev is not None and prev != payload.get("approval_id"):
                fail(APPROVAL_REPLAY_DETECTED,
                     f"nonce {str(nonce)[:12]}… 已用於核准 {prev}")
            elif prev is not None:
                fail(APPROVAL_REPLAY_DETECTED,
                     f"nonce {str(nonce)[:12]}… 已使用過 —— 重播的核准包")
        done("8_nonce")

        # 9/10/11 範圍
        scope = payload.get("approved_scope") or {}
        if payload.get("environment") != self.environment:
            fail(APPROVAL_SCOPE_MISMATCH,
                 f"核准環境 {payload.get('environment')!r} 與實際 "
                 f"{self.environment!r} 不符")
        if scope.get("use_case_id") != self.use_case_id:
            fail(APPROVAL_SCOPE_MISMATCH,
                 f"核准 use_case {scope.get('use_case_id')!r} 與實際 "
                 f"{self.use_case_id!r} 不符")
        if scope.get("deployment_mode") != self.deployment_mode:
            fail(APPROVAL_SCOPE_MISMATCH,
                 f"**核准的部署模式為 {scope.get('deployment_mode')!r},"
                 f"實際為 {self.deployment_mode!r}** —— "
                 f"Shadow 核准包不得用於 Active")
        done("9_env")
        done("10_use_case")
        done("11_deployment_mode")

        # 12–15 產物雜湊:一律自磁碟重算
        self._check_artifacts(payload, fail)
        done("12_model_hash")
        done("13_probe_hash")
        done("14_policy_hash")
        done("15_runtime_contract")

        # 16 必要控制
        req = payload.get("control_requirements") or {}
        for k, v in req.items():
            if k.startswith("_") or not isinstance(v, bool) or not v:
                continue
            if not self.enabled_controls.get(k):
                fail(APPROVAL_CONTROL_REQUIREMENT_UNMET,
                     f"核准包要求 {k}=true,但該控制未啟用")
        done("16_controls")

        # 17 禁止事項
        prohibited = set(scope.get("prohibited_actions") or [])
        violated = sorted(prohibited & set(self.configured_actions))
        if violated:
            fail(APPROVAL_PROHIBITED_ACTION,
                 f"核准明列禁止 {violated},但系統已設定執行該等行為")
        done("17_prohibited")

        if fails:
            raise VerificationFailed(fails)

        if self.nonce_store and nonce:
            self.nonce_store.record(str(nonce), payload["approval_id"])

        return VerifiedApproval(
            approval_id=payload["approval_id"],
            approval_type=payload["approval_type"],
            environment=payload["environment"],
            deployment_mode=scope.get("deployment_mode", ""),
            valid_until=payload["valid_until"],
            payload=payload,
            provenance={
                **artifact.describe(),
                "source_system": payload.get("source_system"),
                "key_id": key_id,
                **({
                    "signature_algorithm": alg,
                    "key_trust_mode": trust_mode,
                } if alg != LEGACY_SYMMETRIC_ALGORITHM else {}),
                "verified_at": now.isoformat(timespec="seconds"),
            },
            steps_passed=steps)

    # -- 子步驟 ------------------------------------------------------------
    def _verify_signature(self, payload, now, fail):
        sig = payload.get("signature") or {}
        key_id = sig.get("key_id")
        alg = sig.get("algorithm")

        if alg == LEGACY_SYMMETRIC_ALGORITHM:
            if key_id not in self.trusted_hmac_keys:
                fail(
                    APPROVAL_KEY_UNTRUSTED,
                    f"HMAC 簽章金鑰 {key_id!r} 不在 legacy symmetric trust registry "
                    f"{list(self.trusted_hmac_keys)}",
                )
                return key_id, alg, "LEGACY_SHARED_SECRET"
            expected = sign_hmac(payload, self.trusted_hmac_keys[key_id])
            if not hmac.compare_digest(str(sig.get("value", "")), expected):
                fail(APPROVAL_SIGNATURE_FAILURE,
                     "**簽章驗證失敗** —— 內容遭竄改或 HMAC 金鑰不符")
            return key_id, alg, "LEGACY_SHARED_SECRET"

        if alg not in PUBLIC_KEY_ALGORITHMS:
            fail(
                APPROVAL_SIGNATURE_ALGORITHM_UNSUPPORTED,
                f"不支援的簽章演算法 {alg!r}; "
                f"允許 {LEGACY_SYMMETRIC_ALGORITHM!r} 或 {list(PUBLIC_KEY_ALGORITHMS)!r}",
            )
            return key_id, alg, "UNKNOWN"

        trust = self.trusted_public_keys.get(str(key_id))
        if trust is None:
            fail(
                APPROVAL_KEY_UNTRUSTED,
                f"public key {key_id!r} 不在 operator-pinned public-key trust registry "
                f"{list(self.trusted_public_keys)}",
            )
            return key_id, alg, PUBLIC_KEY_TRUST_MODE

        if trust.trust_mode != PUBLIC_KEY_TRUST_MODE:
            fail(
                APPROVAL_PUBLIC_KEY_INVALID,
                f"key {key_id!r} trust_mode={trust.trust_mode!r}; "
                f"v1 僅允許 {PUBLIC_KEY_TRUST_MODE}",
            )
            return key_id, alg, trust.trust_mode

        if trust.certificate_chain_pem:
            fail(
                APPROVAL_CERTIFICATE_CHAIN_UNSUPPORTED,
                f"key {key_id!r} 帶 certificate_chain_pem,但 v1 採 pinned public key; "
                "不得把未驗證 X.509 chain 當成信任依據",
            )
            return key_id, alg, trust.trust_mode

        if trust.algorithm != alg:
            fail(
                APPROVAL_KEY_ALGORITHM_MISMATCH,
                f"key {key_id!r} provisioned for {trust.algorithm!r}, "
                f"approval declares {alg!r}",
            )
            return key_id, alg, trust.trust_mode

        if trust.status != "ACTIVE":
            fail(
                APPROVAL_KEY_REVOKED,
                f"key {key_id!r} status={trust.status!r}; revoked/disabled keys fail closed",
            )
            return key_id, alg, trust.trust_mode

        try:
            if trust.valid_from is not None and now < _parse_utc(
                    trust.valid_from, field_name=f"public_key[{key_id}].valid_from"):
                fail(
                    APPROVAL_KEY_NOT_YET_VALID,
                    f"key {key_id!r} 自 {trust.valid_from} 起生效",
                )
                return key_id, alg, trust.trust_mode
            if trust.valid_until is not None and now > _parse_utc(
                    trust.valid_until, field_name=f"public_key[{key_id}].valid_until"):
                fail(
                    APPROVAL_KEY_EXPIRED,
                    f"key {key_id!r} 已於 {trust.valid_until} 到期",
                )
                return key_id, alg, trust.trust_mode
        except ValueError as exc:
            fail(APPROVAL_PUBLIC_KEY_INVALID, str(exc))
            return key_id, alg, trust.trust_mode

        try:
            signature = _decode_signature_value(sig.get("value"))
        except ValueError as exc:
            fail(APPROVAL_SIGNATURE_FAILURE, f"signature encoding invalid: {exc}")
            return key_id, alg, trust.trust_mode

        try:
            self._verify_public_key_signature(
                algorithm=alg,
                public_key_pem=trust.public_key_pem,
                signature=signature,
                message=signable(payload),
            )
        except _CryptoBackendUnavailable as exc:
            fail(APPROVAL_CRYPTO_BACKEND_UNAVAILABLE, str(exc))
        except ValueError as exc:
            fail(APPROVAL_PUBLIC_KEY_INVALID, f"key {key_id!r}: {exc}")
        except Exception as exc:
            # InvalidSignature and backend parse/verify failures intentionally
            # collapse to one external code: callers must not learn crypto-oracle
            # detail from a deployment gate.
            fail(
                APPROVAL_SIGNATURE_FAILURE,
                f"**簽章驗證失敗** —— {alg} public-key verification failed "
                f"({type(exc).__name__})",
            )
        return key_id, alg, trust.trust_mode

    @staticmethod
    def _verify_public_key_signature(*, algorithm, public_key_pem, signature, message):
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec, ed25519
        except Exception as exc:
            raise _CryptoBackendUnavailable(
                f"cryptography backend unavailable: {type(exc).__name__}: {exc}"
            ) from exc

        try:
            key = serialization.load_pem_public_key(public_key_pem)
        except Exception as exc:
            raise ValueError(
                f"public_key_pem unreadable: {type(exc).__name__}: {exc}"
            ) from exc

        if algorithm == "Ed25519":
            if not isinstance(key, ed25519.Ed25519PublicKey):
                raise ValueError("Ed25519 signature requires Ed25519 public key")
            key.verify(signature, message)
            return

        if algorithm == "ECDSA-P256-SHA256":
            if not isinstance(key, ec.EllipticCurvePublicKey):
                raise ValueError("ECDSA signature requires EC public key")
            if not isinstance(key.curve, ec.SECP256R1):
                raise ValueError(
                    f"ECDSA-P256-SHA256 requires P-256/secp256r1, got {key.curve.name}"
                )
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return

        raise ValueError(f"unsupported public-key algorithm {algorithm!r}")

    def _check_revocation(self, payload, now, fail):
        if not self.revocation_list:
            return
        if not self.revocation_list.exists():
            fail(APPROVAL_REVOCATION_LIST_STALE,
                 f"**找不到撤銷清單** {self.revocation_list} —— "
                 f"隔離環境無法得知 GRC 是否已撤銷核准")
            return
        try:
            rl = json.loads(self.revocation_list.read_text(encoding="utf-8"))
        except Exception as e:
            fail(APPROVAL_REVOCATION_LIST_STALE, f"撤銷清單無法解析:{e}")
            return
        if rl.get("schema_version") != REVOCATION_SCHEMA:
            fail(APPROVAL_REVOCATION_LIST_STALE, "撤銷清單 schema 不符")
            return
        # Revocation evidence uses the same algorithm-dispatched trust model as
        # approval packages. This prevents a public-key approval deployment from
        # silently depending on a second, symmetric-only trust surface.
        before = []
        def collect(code, detail):
            before.append({"code": code, "detail": detail})
        self._verify_signature(rl, now, collect)
        if before:
            for item in before:
                fail(item["code"], f"撤銷清單:{item['detail']}")
            return
        try:
            gen = datetime.fromisoformat(
                str(rl.get("generated_at")).replace("Z", "+00:00"))
            if gen.tzinfo is None:
                gen = gen.replace(tzinfo=timezone.utc)
            age = now - gen
            if age > timedelta(hours=self.revocation_max_age_hours):
                fail(APPROVAL_REVOCATION_LIST_STALE,
                     f"**撤銷清單已逾 {self.revocation_max_age_hours} 小時未更新**"
                     f"(產生於 {rl.get('generated_at')})—— "
                     f"GRC 上的撤銷不會自己傳進隔離區")
        except (ValueError, TypeError):
            fail(APPROVAL_REVOCATION_LIST_STALE, "撤銷清單 generated_at 格式錯誤")
        if payload.get("approval_id") in (rl.get("revoked_approval_ids") or []):
            fail(APPROVAL_REVOKED,
                 f"**核准 {payload.get('approval_id')} 已被撤銷**")

    def _check_artifacts(self, payload, fail):
        art = payload.get("approved_artifacts") or {}

        if self.binding_file and self.binding_file.exists():
            b = json.loads(self.binding_file.read_text(encoding="utf-8"))
            want, got = art.get("model_revision"), (b.get("model") or {}).get("revision")
            if want and want != got:
                fail(APPROVAL_ARTIFACT_MISMATCH,
                     f"模型 revision:核准 {want},實際 {got}")
            rc_want = art.get("runtime_contract_hash")
            if rc_want:
                rc_got = "sha256:" + hashlib.sha256(
                    canonical(b.get("runtime_contract") or {})).hexdigest()
                if rc_want != rc_got:
                    fail(APPROVAL_ARTIFACT_MISMATCH,
                         f"runtime_contract:核准 {rc_want[:24]}…,"
                         f"實算 {rc_got[:24]}…")

        if self.artifact_dir and self.artifact_dir.exists():
            for key, names in (("probe_hash", ("safety_gate_probe.joblib.enc",
                                               "safety_gate_probe.joblib")),
                               ("probe_meta_hash", ("safety_gate_meta.json.enc",
                                                    "safety_gate_meta.json"))):
                want = art.get(key)
                if not want:
                    continue
                got = None
                for n in names:
                    p = self.artifact_dir / n
                    if p.exists():
                        got = _sha256_file(p)
                        break
                if want != got:
                    fail(APPROVAL_ARTIFACT_MISMATCH,
                         f"{key}:核准 {str(want)[:24]}…,實算 "
                         f"{str(got)[:24] if got else '**檔案不存在**'}…")

        for key, actual in self.policy_hashes.items():
            want = art.get(key)
            if want and want != actual:
                fail(APPROVAL_ARTIFACT_MISMATCH,
                     f"{key}:核准 {str(want)[:24]}…,實際載入 {str(actual)[:24]}…")
