#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_ROOT = Path(__file__).resolve().parent / "dist"
BUILD_ROOT = Path(__file__).resolve().parent / ".build"

FILES = [
    "ai_command_validation.py",
    "safety_decision.py",
    "runtime_threshold_policy.py",
    "threshold_source.py",
    "threshold_contract.py",
    "demo_edition/runtime_demo_v2.py",
    "demo_edition/test_demo_v2.py",
    "demo_edition/requirements.txt",
    "demo_edition/static/index.html",
    "artifacts/kms-binding-phase-a/receipt_signing_hardened.py",
    "independent_verification/verify_receipts.py",
    "independent_verification/verify_receipts_offline_v2.py",
    "bin/rrca-verify",
]

INSTALLER = r'''#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

echo "===================================================="
echo "RUNTIMETRUST Offline Demo — Air-Gapped Installer"
echo "===================================================="

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 not found"
  exit 1
fi

python3 - <<'PY'
import json, platform, sys
from pathlib import Path
meta=json.loads(Path('PLATFORM.json').read_text())
print('Bundle platform :', meta['platform'])
print('Bundle machine  :', meta['machine'])
print('Bundle Python   :', meta['python'])
print('Current platform:', platform.platform())
print('Current machine :', platform.machine())
print('Current Python  :', platform.python_version())
if platform.machine() != meta['machine']:
    raise SystemExit('PLATFORM_MISMATCH: machine differs from bundle wheelhouse')
if sys.version_info[:2] != tuple(meta['python_major_minor']):
    raise SystemExit('PYTHON_VERSION_MISMATCH: rebuild wheelhouse for this Python major.minor')
PY

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
source .venv/bin/activate
python -m pip install --no-index --find-links "$(pwd)/wheelhouse" -r app/demo_edition/requirements.txt
python -m py_compile app/ai_command_validation.py app/demo_edition/runtime_demo_v2.py
(
  cd app/demo_edition
  ../../.venv/bin/python test_demo_v2.py
)
./app/bin/rrca-verify --self-test-tamper

echo
echo "NETWORK PACKAGE INDEX       NOT USED"
echo "AI Command Validation       PASS"
echo "RuntimeTrust Core           PASS"
echo "Receipt Signing             PASS"
echo "Hardened v2 Offline Verifier PASS"
echo "Virtual KMS                 PASS"
echo "Browser UI                  READY"
echo
echo "RUNTIMETRUST OFFLINE DEMO READY"
'''

RUNNER = r'''#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  echo "Offline demo not installed. Run ./INSTALL_OFFLINE.command first."
  exit 1
fi
cd app/demo_edition
( sleep 1.2; open "http://127.0.0.1:8765" >/dev/null 2>&1 || true ) &
exec ../../.venv/bin/python runtime_demo_v2.py
'''

README = r'''# RuntimeTrust Offline Demo Bundle

This archive was prepared on a connected staging machine for transfer into an
offline / air-gapped demonstration environment.

1. Verify `SHA256_MANIFEST.json` if required by your transfer procedure.
2. Run `INSTALL_OFFLINE.command`.
3. Run `RUN_OFFLINE.command`.
4. Open `http://127.0.0.1:8765` if the browser does not open automatically.

No external LLM, bank KMS/HSM, witness, CDN, telemetry, or package index is used
during offline operation.

The RuntimeTrust AI-command validator, decision core, Phase-A receipt signer,
versioned v2 verifier entry, and executable `app/bin/rrca-verify` are packaged.
The installer runs the real Ed25519 positive and tamper-negative verifier self-test. AI proposals, policy metadata,
KMS and anchors remain explicit demonstration fixtures. Production IV is not claimed.
'''


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    if BUILD_ROOT.exists():
        shutil.rmtree(BUILD_ROOT)
    bundle = BUILD_ROOT / "RuntimeTrust_Offline_Demo"
    app = bundle / "app"
    wheelhouse = bundle / "wheelhouse"
    app.mkdir(parents=True)
    wheelhouse.mkdir(parents=True)

    for rel in FILES:
        src = ROOT / rel
        if not src.is_file():
            raise SystemExit(f"SOURCE_MISSING: {rel}")
        dst = app / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        if rel == "bin/rrca-verify":
            os.chmod(dst, 0o700)

    requirements = ROOT / "demo_edition" / "requirements.txt"
    subprocess.run(
        [sys.executable, "-m", "pip", "download", "--only-binary=:all:",
         "-r", str(requirements), "-d", str(wheelhouse)],
        check=True,
    )

    meta = {
        "platform": platform.platform(),
        "system": platform.system(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "python_major_minor": [sys.version_info.major, sys.version_info.minor],
        "implementation": platform.python_implementation(),
        "claim_boundary": {
            "offline_runtime": True,
            "real_llm_api": False,
            "real_bank_kms_hsm": False,
            "real_external_witness": False,
            "production_iv_ready": False,
        },
    }
    (bundle / "PLATFORM.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (bundle / "INSTALL_OFFLINE.command").write_text(INSTALLER, encoding="utf-8")
    (bundle / "RUN_OFFLINE.command").write_text(RUNNER, encoding="utf-8")
    (bundle / "README.md").write_text(README, encoding="utf-8")
    os.chmod(bundle / "INSTALL_OFFLINE.command", 0o700)
    os.chmod(bundle / "RUN_OFFLINE.command", 0o700)

    manifest = {}
    for p in sorted(bundle.rglob("*")):
        if p.is_file() and p.name != "SHA256_MANIFEST.json":
            manifest[str(p.relative_to(bundle))] = digest(p)
    (bundle / "SHA256_MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8"
    )

    tag = f"{platform.system()}-{platform.machine()}-py{sys.version_info.major}{sys.version_info.minor}"
    zip_path = OUT_ROOT / f"RuntimeTrust_Offline_Demo_{tag}.zip"
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(bundle.rglob("*")):
            if p.is_file():
                zf.write(p, Path(bundle.name) / p.relative_to(bundle))

    print("OFFLINE_BUNDLE_READY")
    print(zip_path)
    print("SHA256", digest(zip_path))
    print("IMPORTANT: wheelhouse is valid for this OS/CPU/Python family only.")


if __name__ == "__main__":
    main()
