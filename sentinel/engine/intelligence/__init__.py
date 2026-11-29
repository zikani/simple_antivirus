"""Threat intelligence management and signed updates for Sentinel Core."""

from sentinel.engine.intelligence.definitions import (
    DefinitionStore,
    HashDefinition,
    YaraRuleDefinition,
)
from sentinel.engine.intelligence.manifest import DefinitionManifest
from sentinel.engine.intelligence.updater import DefinitionUpdater, UpdateResult
from sentinel.engine.intelligence.validator import (
    parse_version,
    validate_definition_entry,
    validate_sha256,
    validate_yara_rule,
)

__all__ = [
    "DefinitionManifest",
    "DefinitionStore",
    "DefinitionUpdater",
    "HashDefinition",
    "UpdateResult",
    "YaraRuleDefinition",
    "parse_version",
    "validate_definition_entry",
    "validate_sha256",
    "validate_yara_rule",
]
