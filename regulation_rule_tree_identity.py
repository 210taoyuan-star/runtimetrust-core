"""Canonical identity for the regulation-rule artifacts actually shipped.

The delivery assembler ships:
  - regulation_rule/modules/**
  - regulation_rule/compositions/**
  - regulation_rule/rule_composition.py
  - regulation_rule/verify_engine_rule_split.py

Acceptance must bind that exact artifact set. Hashing arbitrary extra files in
the source tree would create false mismatches; omitting shipped files would
allow stale acceptance to authorize changed bytes.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Iterable

SPEC = "runtimetrust-regulation-rule-tree-identity-v1"

REQUIRED_ROOT_FILES = ("rule_composition.py", "verify_engine_rule_split.py")
JUNK_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}
JUNK_SUFFIXES = {".pyc", ".pyo", ".swp", ".orig", ".rej"}


class RuleTreeIdentityError(RuntimeError):
    pass


def _die(code: str, detail: str) -> None:
    raise RuleTreeIdentityError(f"{code}: {detail}")


def is_junk(path: Path) -> bool:
    return (
        path.name in JUNK_NAMES
        or path.name.startswith("._")
        or path.suffix in JUNK_SUFFIXES
        or "__pycache__" in path.parts
    )


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_shipped_rule_files(rule_root: Path) -> Iterable[Path]:
    rule_root = Path(rule_root)

    for dirname in ("modules", "compositions"):
        d = rule_root / dirname
        if not d.is_dir():
            _die("RULE_TREE_REQUIRED_DIR_MISSING", f"missing {dirname}/")
        for p in sorted(d.rglob("*")):
            if p.is_file() and not is_junk(p):
                yield p

    for name in REQUIRED_ROOT_FILES:
        p = rule_root / name
        if not p.is_file():
            _die("RULE_TREE_REQUIRED_FILE_MISSING", f"missing {name}")
        if not is_junk(p):
            yield p


def regulation_rule_tree_sha256(rule_root: Path) -> str:
    root = Path(rule_root)
    entries = []
    for p in iter_shipped_rule_files(root):
        rel = p.relative_to(root).as_posix()
        entries.append(f"{rel}\0{file_sha256(p)}\n")
    if not entries:
        _die("RULE_TREE_EMPTY", "no shippable regulation-rule artifacts")
    return hashlib.sha256("".join(entries).encode("utf-8")).hexdigest()


def validate_split_binding(split_acceptance: dict, rule_root: Path) -> str:
    accepted = split_acceptance.get("regulation_rule_tree_sha256")
    if not accepted:
        _die(
            "SPLIT_RULE_TREE_UNBOUND",
            "SPLIT acceptance does not identify regulation_rule_tree_sha256",
        )
    current = regulation_rule_tree_sha256(rule_root)
    if str(accepted) != current:
        _die(
            "SPLIT_RULE_TREE_MISMATCH",
            f"acceptance={str(accepted)[:16]} current={current[:16]}",
        )
    return current
