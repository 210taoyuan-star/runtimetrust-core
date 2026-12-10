"""RUNNER-01A / REPO-AUDIT-01A. Inventory Git objects, not checkout bytes."""
import hashlib
import json
import os
from pathlib import Path
import subprocess  # nosec B404 -- limited to fixed read-only Git inventory commands
import sys
import stat

GIT_EXECUTABLE = Path('/usr/bin/git')

def trusted_git():
    p = GIT_EXECUTABLE.resolve(strict=True)
    for item in (p, *p.parents):
        info = item.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('UNTRUSTED_GIT_PATH')
    if not stat.S_ISREG(p.stat().st_mode) or not os.access(p, os.X_OK):
        raise ValueError('GIT_NOT_EXECUTABLE')
    return str(p)

def git(*args):
    if any(type(arg) is not str for arg in args):
        raise ValueError("GIT_ARGUMENT_INVALID")
    fixed = {
        ("rev-parse", "HEAD"),
        ("status", "--porcelain", "--untracked-files=all"),
    }
    tree_query = (len(args) == 5 and args[:4] == (
        "ls-tree", "-r", "-z", "--full-tree")
        and isinstance(args[4], str) and len(args[4]) == 40
        and all(ch in "0123456789abcdef" for ch in args[4]))
    blob_query = (len(args) == 3 and args[:2] == ("cat-file", "blob")
        and isinstance(args[2], str) and len(args[2]) == 40
        and all(ch in "0123456789abcdef" for ch in args[2]))
    if not (args in fixed or tree_query or blob_query):
        raise ValueError("GIT_COMMAND_NOT_ALLOWED")
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0",
           "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.check_output(  # nosec B603 -- root-owned Git binary; fixed read-only argv allowlist
        [trusted_git(), *args], timeout=120, env=env, shell=False
    )  # nosec B603 -- root-owned Git binary; only fixed read-only argv shapes accepted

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
