"""Threat intelligence management and signed updates for Sentinel Core."""

from sentinel.engine.intelligence.auto_updater import (
    AutomatedDefinitionUpdater,
    AutoUpdateStatus,
)
from sentinel.engine.intelligence.definitions import (
    DefinitionStore,
    HashDefinition,
    YaraRuleDefinition,
)
from sentinel.engine.intelligence.family_classifier import (
    FamilyClassification,
    classify_evidence_family,
)
from sentinel.engine.intelligence.manifest import DefinitionManifest
from sentinel.engine.intelligence.updater import DefinitionUpdater, UpdateResult
from sentinel.engine.intelligence.validator import (
    parse_version,
    parse_yara_metadata,
    validate_definition_entry,
    validate_sha256,
    validate_yara_rule,
)

__all__ = [
    "AutoUpdateStatus",
    "AutomatedDefinitionUpdater",
    "DefinitionManifest",
    "DefinitionStore",
    "DefinitionUpdater",
    "FamilyClassification",
    "HashDefinition",
    "UpdateResult",
    "YaraRuleDefinition",
    "classify_evidence_family",
    "parse_version",
    "parse_yara_metadata",
    "validate_definition_entry",
    "validate_sha256",
    "validate_yara_rule",
]
