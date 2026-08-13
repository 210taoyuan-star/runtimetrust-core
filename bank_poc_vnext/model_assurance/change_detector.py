"""Pure comparison of two validated model manifests."""
from __future__ import annotations

from collections.abc import Mapping

from .model_manifest import parse_version


def detect_changes(current: Mapping, approved: Mapping) -> list[str]:
    changes = []
    current_version = parse_version(current["model_version"])
    approved_version = parse_version(approved["model_version"])
    if current_version < approved_version:
        changes.append("MODEL_VERSION_DOWNGRADE")
    elif current_version > approved_version:
        changes.append("MODEL_VERSION_CHANGED")
    if current["model_hash"] != approved["model_hash"]:
        changes.append("MODEL_WEIGHTS_CHANGED")
    if current["prompt_template_hash"] != approved["prompt_template_hash"]:
        changes.append("PROMPT_TEMPLATE_CHANGED")
    if current["runtime_config_hash"] != approved["runtime_config_hash"]:
        changes.append("RUNTIME_CONFIG_CHANGED")
    return changes or ["MODEL_UNCHANGED"]
