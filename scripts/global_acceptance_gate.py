"""Candidate engineering gate. Not a production release approval."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess  # nosec B404 -- fixed engineering test commands, no shell
import sys
import unittest

DOMAINS = ("ZERO-EGRESS", "CRYPTO", "WITNESS", "TSA", "SUBSTRATE", "AX-E07",
           "GATEWAY", "BANK-POC", "RELEASE")
# Fixed engineering coverage; production domain adapters are not yet authorized.
CHECKS = {
    "foundation": ([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_utl_foundation.py", "-v"], 7, ()),
    "regression": ([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], 540, ()),
    "uid": (["/usr/bin/sudo", sys.executable, "tests/linux_uid_boundary_acceptance.py"], 4, ("UID_BOUNDARY_FILE_DENIAL_AND_MEDIATED_ACTION_PASS", "UID_BOUNDARY_PEER_UID_DENIAL_PASS")),
    "landlock": ([sys.executable, "tests/linux_same_uid_acceptance.py"], 1, ("SAME_UID_LANDLOCK_PASS",)),
    "launcher": ([sys.executable, "tests/linux_launcher_acceptance.py"], 3, ("SECURE_LAUNCHER_FILE_AND_FD_PASS",)),
    "memory": ([sys.executable, "tests/linux_memory_acceptance.py"], 2, ("TRUSTED_PROCESS_MEMORY_DENIAL_PASS",)),
}
def assess(code, output, minimum, markers):
    counts = re.findall(r"(?m)^Ran (\d+) tests? in ", output)
    return (code == 0 and len(counts) == 1 and int(counts[0]) >= minimum
            and re.search(r"(?m)^OK\s*$", output) is not None
            and all(m in output for m in markers)
            and not re.search(r"(?im)\b(skipped|expected failure|unexpected success)\b", output))
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def binding():
    commit = os.environ["GITHUB_SHA"]
    run = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ["GITHUB_RUN_ATTEMPT"]
    if not re.fullmatch("[0-9a-f]{40}", commit) or not run.isdigit() or not attempt.isdigit():
        raise ValueError("INVALID_BINDING")
    return {"commit": commit, "run": run, "attempt": attempt,
            "matrix": os.environ["RRCA_MATRIX"]}
def run(root):
    root.mkdir(exist_ok=False)
    b = binding()
    results = {}
    for name, (cmd, minimum, markers) in CHECKS.items():
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=300, check=False, shell=False)  # nosec B603 -- cmd comes only from fixed CHECKS matrix
            output = p.stdout
            ok = assess(p.returncode, output.decode("utf-8", "replace"), minimum, markers)
            code = p.returncode
        except (OSError, subprocess.TimeoutExpired) as e:
            output = (getattr(e, "stdout", None) or b"") + str(e).encode()
            ok, code = False, None
        path = root / (name + ".log")
        path.write_bytes(output)
        results[name] = {"status": "PASS" if ok else "FAIL", "returncode": code,
                         "sha256": digest(path)}
    manifest = {"schema": "rrca.engineering-evidence.v1", "binding": b, "checks": results,
                "release_domains": dict.fromkeys(DOMAINS, "NOT_VERIFIED"),
                "release_authorized": False}
    (root / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=2))
    return all(x["status"] == "PASS" for x in results.values())
def verify(root):
    expected = {"manifest.json"} | {n + ".log" for n in CHECKS}
    if {p.name for p in root.iterdir()} != expected:
        return False
    if any(p.is_symlink() or not p.is_file() for p in root.iterdir()):
        return False
    m = json.loads((root / "manifest.json").read_text())
    if (m["schema"] != "rrca.engineering-evidence.v1" or m["binding"] != binding()
            or set(m["checks"]) != set(CHECKS)
            or m["release_domains"] != dict.fromkeys(DOMAINS, "NOT_VERIFIED")
            or m["release_authorized"] is not False):
        return False
    for n, (_, minimum, markers) in CHECKS.items():
        p = root / (n + ".log")
        r = m["checks"][n]
        if (r["status"] != "PASS" or r["sha256"] != digest(p)
                or not assess(r["returncode"], p.read_text(errors="replace"), minimum, markers)):
            return False
    return True
def main():
    try:
        mode, path = sys.argv[1:]
        if mode == "release":
            print("RELEASE_BLOCKED: mandatory independent domain validators not provisioned")
            return 1
        if mode not in ("run", "verify"):
            return 1
        ok = (run if mode == "run" else verify)(Path(path))
        print("ENGINEERING_GATE_PASS" if ok else "ENGINEERING_GATE_FAIL")
        return 0 if ok else 1
    except Exception as e:
        print("GATE_ERROR:", type(e).__name__, str(e), file=sys.stderr)
        return 1
if __name__ == "__main__":
    sys.exit(main())
