"""Threat intelligence management and signed updates for Sentinel Core."""

from __future__ import annotations

import importlib

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AutoUpdateStatus": ("sentinel.engine.intelligence.auto_updater", "AutoUpdateStatus"),
    "AutomatedDefinitionUpdater": (
        "sentinel.engine.intelligence.auto_updater",
        "AutomatedDefinitionUpdater",
    ),
    "DefinitionManifest": ("sentinel.engine.intelligence.manifest", "DefinitionManifest"),
    "DefinitionStore": ("sentinel.engine.intelligence.definitions", "DefinitionStore"),
    "DefinitionUpdater": ("sentinel.engine.intelligence.updater", "DefinitionUpdater"),
    "FamilyClassification": (
        "sentinel.engine.intelligence.family_classifier",
        "FamilyClassification",
    ),
    "HashDefinition": ("sentinel.engine.intelligence.definitions", "HashDefinition"),
    "UpdateResult": ("sentinel.engine.intelligence.updater", "UpdateResult"),
    "YaraRuleDefinition": ("sentinel.engine.intelligence.definitions", "YaraRuleDefinition"),
    "classify_evidence_family": (
        "sentinel.engine.intelligence.family_classifier",
        "classify_evidence_family",
    ),
    "parse_version": ("sentinel.engine.intelligence.validator", "parse_version"),
    "parse_yara_metadata": ("sentinel.engine.intelligence.validator", "parse_yara_metadata"),
    "validate_definition_entry": (
        "sentinel.engine.intelligence.validator",
        "validate_definition_entry",
    ),
    "validate_sha256": ("sentinel.engine.intelligence.validator", "validate_sha256"),
    "validate_yara_rule": ("sentinel.engine.intelligence.validator", "validate_yara_rule"),
}

__all__ = sorted(_LAZY_EXPORTS)


def __getattr__(name: str):
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
