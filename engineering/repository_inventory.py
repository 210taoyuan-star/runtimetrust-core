"""RUNNER-01A / REPO-AUDIT-01A. Inventory Git objects, not checkout bytes."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

def git(*args):
    return subprocess.check_output(["git", *args], timeout=120)

def inventory():
    head = git("rev-parse", "HEAD").decode().strip()
    if head != os.environ["GITHUB_SHA"]:
        raise ValueError("HEAD_MISMATCH")
    raw = git("ls-tree", "-r", "-z", "--full-tree", head)
    rows = []
    for item in raw.split(b"\0"):
        if not item:
            continue
        meta, name = item.split(b"\t", 1)
        mode, kind, oid = meta.decode("ascii").split()
        path = name.decode("utf-8", "surrogateescape")
        row = dict(path=path, mode=mode, kind=kind, oid=oid)
        if kind == "blob":
            data = git("cat-file", "blob", oid)
            row.update(size=len(data), sha256=hashlib.sha256(data).hexdigest(),
                       lfs_pointer=data.startswith(b"version https://git-lfs.github.com/spec/v1\n"))
        elif kind == "commit" and mode == "160000":
            row["external_submodule"] = True
        else:
            raise ValueError("UNKNOWN_GIT_OBJECT")
        rows.append(row)
    if not rows or len({r["path"] for r in rows}) != len(rows):
        raise ValueError("INVALID_INVENTORY")
    return dict(schema="rrca.repository-inventory.v1", commit=head,
                run=os.environ["GITHUB_RUN_ID"], attempt=os.environ["GITHUB_RUN_ATTEMPT"],
                entries=rows, tracked_count=len(rows),
                lfs_count=sum(r.get("lfs_pointer", False) for r in rows),
                submodule_count=sum(r.get("external_submodule", False) for r in rows),
                scope="TRACKED_GIT_OBJECTS_ONLY", security_audit_complete=False,
                release_authorized=False)

def encode(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, indent=2)+"\n").encode("ascii")

def main():
    mode, path = sys.argv[1:]
    root = Path(path)
    if git("status", "--porcelain", "--untracked-files=all"):
        raise ValueError("DIRTY_CHECKOUT")
    expected = encode(inventory())
    if mode == "collect":
        root.mkdir(exist_ok=False)
        (root / "inventory.json").write_bytes(expected)
        (root / "SHA256SUMS").write_text(hashlib.sha256(expected).hexdigest()+"  inventory.json\n")
    elif mode == "verify":
        if {p.name for p in root.iterdir()} != {"inventory.json", "SHA256SUMS"}:
            raise ValueError("EVIDENCE_SET_MISMATCH")
        if any(p.is_symlink() or not p.is_file() for p in root.iterdir()):
            raise ValueError("INVALID_EVIDENCE_PATH")
        if (root / "inventory.json").read_bytes() != expected:
            raise ValueError("INVENTORY_MISMATCH")
        if (root / "SHA256SUMS").read_text() != hashlib.sha256(expected).hexdigest()+"  inventory.json\n":
            raise ValueError("DIGEST_MISMATCH")
    else:
        raise ValueError("UNKNOWN_TASK")
    print("REPOSITORY_INVENTORY_PASS", json.loads(expected)["tracked_count"])

if __name__ == "__main__":
    main()
