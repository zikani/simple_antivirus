"""Generation-safe process lineage graph and user-mode image identity resolver.

Every live and recently exited process node is keyed by ``(pid, create_time_100ns)``
so PID reuse never merges unrelated process histories and stale exit events cannot
remove a newer generation. Protected or inaccessible processes explicitly record
``IdentityConfidence.PROTECTED_INACCESSIBLE`` / ``"unknown"`` instead of fake data.

Note: Intentionally avoids collecting full process command lines to prevent leaking
credentials or secrets into telemetry/timelines.

Strictly independent of PyQt6 and sentinel.ui.
"""

from __future__ import annotations

import hashlib
import os
import threading
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from sentinel.engine.integrations.event_normalizer import IdentityConfidence


@dataclass(frozen=True)
class ImageIdentityMetadata:
    """Resolved on-disk executable identity & signature status (never stores cmdline)."""

    image_path: str = "unknown"
    sha256: str = ""
    signer_status: str = "unknown"  # "signed_verified", "unsigned", "protected_inaccessible", "unknown"
    signer_name: str = ""
    identity_confidence: IdentityConfidence = IdentityConfidence.UNKNOWN
    error: Optional[str] = None


ImageIdentityResolver = Callable[[int, str], ImageIdentityMetadata]


def default_image_identity_resolver(pid: int, image_path_hint: str = "") -> ImageIdentityMetadata:
    """Resolve user-mode image path and bounded SHA-256 safely without reading secrets."""
    resolved_path = image_path_hint.strip() if isinstance(image_path_hint, str) else ""
    if (not resolved_path or resolved_path == "unknown") and pid > 0:
        proc_exe = Path(f"/proc/{pid}/exe")
        try:
            if proc_exe.exists() or proc_exe.is_symlink():
                resolved_path = os.readlink(proc_exe)
        except PermissionError as exc:
            return ImageIdentityMetadata(
                image_path="unknown",
                signer_status="protected_inaccessible",
                identity_confidence=IdentityConfidence.PROTECTED_INACCESSIBLE,
                error=str(exc),
            )
        except OSError as exc:
            return ImageIdentityMetadata(
                image_path="unknown",
                signer_status="unknown",
                identity_confidence=IdentityConfidence.UNKNOWN,
                error=str(exc),
            )

    if not resolved_path or resolved_path == "unknown":
        return ImageIdentityMetadata(
            image_path="unknown",
            signer_status="unknown",
            identity_confidence=IdentityConfidence.UNKNOWN,
        )

    sha256 = ""
    p = Path(resolved_path)
    try:
        if p.is_file() and not p.is_symlink() and p.stat().st_size <= 64 * 1024 * 1024:
            h = hashlib.sha256()
            with p.open("rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
            sha256 = h.hexdigest().lower()
            conf = IdentityConfidence.OS_VERIFIED
        else:
            conf = IdentityConfidence.INFERRED
    except PermissionError as exc:
        return ImageIdentityMetadata(
            image_path=resolved_path[:1024],
            signer_status="protected_inaccessible",
            identity_confidence=IdentityConfidence.PROTECTED_INACCESSIBLE,
            error=str(exc),
        )
    except OSError as exc:
        return ImageIdentityMetadata(
            image_path=resolved_path[:1024],
            signer_status="unknown",
            identity_confidence=IdentityConfidence.INFERRED,
            error=str(exc),
        )

    return ImageIdentityMetadata(
        image_path=resolved_path[:1024],
        sha256=sha256,
        signer_status="unknown",
        identity_confidence=conf,
    )


@dataclass(frozen=True)
class ProcessNode:
    """Immutable snapshot of a process generation node inside ProcessGraph."""

    process_id: int
    create_time_100ns: int
    image_path: str
    parent_process_id: int
    parent_create_time_100ns: Optional[int]
    first_seen_utc_ns: int
    last_seen_utc_ns: int
    exited: bool = False
    exited_utc_ns: Optional[int] = None
    signer_status: str = "unknown"
    signer_name: str = ""
    sha256: str = ""
    identity_confidence: IdentityConfidence = IdentityConfidence.KERNEL_VERIFIED
    children: tuple[tuple[int, int], ...] = ()
    image_loads: tuple[str, ...] = ()
    file_events: tuple[str, ...] = ()
    registry_events: tuple[str, ...] = ()
    network_events: tuple[str, ...] = ()

    @property
    def generation_key(self) -> tuple[int, int]:
        return (self.process_id, self.create_time_100ns)

    def to_dict(self) -> dict[str, Any]:
        return {
            "process_id": self.process_id,
            "create_time_100ns": self.create_time_100ns,
            "image_path": self.image_path,
            "parent_process_id": self.parent_process_id,
            "parent_create_time_100ns": self.parent_create_time_100ns,
            "first_seen_utc_ns": self.first_seen_utc_ns,
            "last_seen_utc_ns": self.last_seen_utc_ns,
            "exited": self.exited,
            "exited_utc_ns": self.exited_utc_ns,
            "signer_status": self.signer_status,
            "signer_name": self.signer_name,
            "sha256": self.sha256,
            "identity_confidence": self.identity_confidence.value,
            "children": [list(c) for c in self.children],
            "image_loads": list(self.image_loads),
            "file_events": list(self.file_events),
            "registry_events": list(self.registry_events),
            "network_events": list(self.network_events),
        }


class ProcessGraph:
    """Thread-safe, bounded process graph keyed strictly by ``(pid, create_time_100ns)``."""

    def __init__(
        self,
        *,
        max_active: int = 4096,
        max_exited: int = 2048,
        max_events_per_node: int = 64,
        identity_resolver: Optional[ImageIdentityResolver] = None,
    ) -> None:
        self.max_active = max(1, int(max_active))
        self.max_exited = max(1, int(max_exited))
        self.max_events_per_node = max(1, int(max_events_per_node))
        self._resolver = identity_resolver
        self._lock = threading.RLock()
        self._nodes: dict[tuple[int, int], ProcessNode] = {}
        self._active_by_pid: dict[int, tuple[int, int]] = {}
        self._exited_order: OrderedDict[tuple[int, int], ProcessNode] = OrderedDict()

    @staticmethod
    def _valid_pid(val: object) -> bool:
        return isinstance(val, int) and not isinstance(val, bool) and 0 < val <= 0xFFFFFFFF

    @staticmethod
    def _valid_create_time(val: object) -> bool:
        return isinstance(val, int) and not isinstance(val, bool) and val > 0

    def record_create(
        self,
        *,
        process_id: int,
        create_time_100ns: int,
        image_path: str,
        parent_process_id: int = 0,
        parent_create_time_100ns: Optional[int] = None,
        timestamp_utc_ns: Optional[int] = None,
        signer_status: Optional[str] = None,
        signer_name: str = "",
        sha256: str = "",
        identity_confidence: IdentityConfidence = IdentityConfidence.KERNEL_VERIFIED,
    ) -> ProcessNode:
        if not self._valid_pid(process_id) or not self._valid_create_time(create_time_100ns):
            raise ValueError("process_id and create_time_100ns must identify a real process generation")
        if not isinstance(image_path, str) or not image_path or "\x00" in image_path:
            raise ValueError("image_path must be a non-empty string without NUL bytes")
        if not isinstance(parent_process_id, int) or isinstance(parent_process_id, bool) or parent_process_id < 0:
            raise ValueError("parent_process_id must be a non-negative integer")
        now = timestamp_utc_ns or time.time_ns()
        if not isinstance(now, int) or isinstance(now, bool) or now <= 0:
            raise ValueError("timestamp_utc_ns must be positive")

        eff_path = image_path[:1024]
        eff_signer_status = signer_status or "unknown"
        eff_signer_name = signer_name
        eff_sha = sha256
        eff_conf = identity_confidence
        if self._resolver is not None:
            try:
                meta = self._resolver(process_id, eff_path)
                if meta.image_path and meta.image_path != "unknown":
                    eff_path = meta.image_path[:1024]
                if not eff_sha and meta.sha256:
                    eff_sha = meta.sha256
                if eff_signer_status == "unknown" and meta.signer_status:
                    eff_signer_status = meta.signer_status
                if not eff_signer_name and meta.signer_name:
                    eff_signer_name = meta.signer_name
                if meta.identity_confidence != IdentityConfidence.UNKNOWN and eff_conf == IdentityConfidence.UNKNOWN:
                    eff_conf = meta.identity_confidence
            except Exception:
                pass

        key = (process_id, create_time_100ns)
        with self._lock:
            # Resolve active parent generation if not explicitly provided
            parent_key: Optional[tuple[int, int]] = None
            resolved_parent_ct = parent_create_time_100ns
            if parent_process_id > 0:
                if resolved_parent_ct is not None and (parent_process_id, resolved_parent_ct) in self._nodes:
                    parent_key = (parent_process_id, resolved_parent_ct)
                else:
                    active_pk = self._active_by_pid.get(parent_process_id)
                    if active_pk is not None and active_pk in self._nodes:
                        parent_key = active_pk
                        resolved_parent_ct = active_pk[1]

            # If PID existed previously, retire the old generation cleanly rather than overwriting history
            old_key = self._active_by_pid.get(process_id)
            if old_key is not None and old_key != key and old_key in self._nodes:
                self._retire_locked(old_key, exited_utc_ns=now)

            if len(self._active_by_pid) >= self.max_active and key not in self._nodes:
                oldest_key = min(
                    self._active_by_pid.values(),
                    key=lambda gk: self._nodes[gk].last_seen_utc_ns,
                )
                self._retire_locked(oldest_key, exited_utc_ns=now)

            node = ProcessNode(
                process_id=process_id,
                create_time_100ns=create_time_100ns,
                image_path=eff_path,
                parent_process_id=parent_process_id,
                parent_create_time_100ns=resolved_parent_ct,
                first_seen_utc_ns=now,
                last_seen_utc_ns=now,
                signer_status=eff_signer_status,
                signer_name=eff_signer_name,
                sha256=eff_sha,
                identity_confidence=eff_conf,
            )
            self._nodes[key] = node
            self._active_by_pid[process_id] = key

            if parent_key is not None and parent_key in self._nodes:
                pnode = self._nodes[parent_key]
                if key not in pnode.children:
                    children = (*pnode.children, key)[-self.max_events_per_node:]
                    self._nodes[parent_key] = self._clone(pnode, children=children, last_seen_utc_ns=now)
            return node

    def _clone(self, node: ProcessNode, **updates: Any) -> ProcessNode:
        data = {
            "process_id": node.process_id,
            "create_time_100ns": node.create_time_100ns,
            "image_path": node.image_path,
            "parent_process_id": node.parent_process_id,
            "parent_create_time_100ns": node.parent_create_time_100ns,
            "first_seen_utc_ns": node.first_seen_utc_ns,
            "last_seen_utc_ns": node.last_seen_utc_ns,
            "exited": node.exited,
            "exited_utc_ns": node.exited_utc_ns,
            "signer_status": node.signer_status,
            "signer_name": node.signer_name,
            "sha256": node.sha256,
            "identity_confidence": node.identity_confidence,
            "children": node.children,
            "image_loads": node.image_loads,
            "file_events": node.file_events,
            "registry_events": node.registry_events,
            "network_events": node.network_events,
        }
        data.update(updates)
        return ProcessNode(**data)

    def _retire_locked(self, key: tuple[int, int], *, exited_utc_ns: int) -> None:
        node = self._nodes.pop(key, None)
        if node is None:
            return
        if self._active_by_pid.get(node.process_id) == key:
            self._active_by_pid.pop(node.process_id, None)
        retired = self._clone(node, exited=True, exited_utc_ns=exited_utc_ns, last_seen_utc_ns=exited_utc_ns)
        self._exited_order[key] = retired
        self._exited_order.move_to_end(key)
        while len(self._exited_order) > self.max_exited:
            self._exited_order.popitem(last=False)

    def _resolve_active_key(
        self, process_id: int, create_time_100ns: Optional[int]
    ) -> Optional[tuple[int, int]]:
        if not self._valid_pid(process_id):
            return None
        key = self._active_by_pid.get(process_id)
        if key is None or key not in self._nodes:
            return None
        if create_time_100ns is not None and create_time_100ns != key[1]:
            return None
        return key

    def attach_image_load(
        self,
        *,
        process_id: int,
        image_path: str,
        create_time_100ns: Optional[int] = None,
        timestamp_utc_ns: Optional[int] = None,
    ) -> Optional[ProcessNode]:
        if not isinstance(image_path, str) or not image_path or "\x00" in image_path:
            return None
        now = timestamp_utc_ns or time.time_ns()
        with self._lock:
            key = self._resolve_active_key(process_id, create_time_100ns)
            if key is None:
                return None
            cur = self._nodes[key]
            loads = (*cur.image_loads, image_path[:1024])[-self.max_events_per_node:]
            updated = self._clone(cur, image_loads=loads, last_seen_utc_ns=now)
            self._nodes[key] = updated
            return updated

    def attach_file_event(
        self,
        *,
        process_id: int,
        create_time_100ns: int,
        path: str,
        timestamp_utc_ns: Optional[int] = None,
    ) -> Optional[ProcessNode]:
        if not self._valid_create_time(create_time_100ns) or not isinstance(path, str) or not path or "\x00" in path:
            return None
        now = timestamp_utc_ns or time.time_ns()
        with self._lock:
            key = self._resolve_active_key(process_id, create_time_100ns)
            if key is None:
                return None
            cur = self._nodes[key]
            events = (*cur.file_events, path[:1024])[-self.max_events_per_node:]
            updated = self._clone(cur, file_events=events, last_seen_utc_ns=now)
            self._nodes[key] = updated
            return updated

    def attach_registry_event(
        self,
        *,
        process_id: int,
        key_path: str,
        create_time_100ns: Optional[int] = None,
        timestamp_utc_ns: Optional[int] = None,
    ) -> Optional[ProcessNode]:
        if not isinstance(key_path, str) or not key_path:
            return None
        now = timestamp_utc_ns or time.time_ns()
        with self._lock:
            key = self._resolve_active_key(process_id, create_time_100ns)
            if key is None:
                return None
            cur = self._nodes[key]
            regs = (*cur.registry_events, key_path[:1024])[-self.max_events_per_node:]
            updated = self._clone(cur, registry_events=regs, last_seen_utc_ns=now)
            self._nodes[key] = updated
            return updated

    def attach_network_event(
        self,
        *,
        process_id: int,
        endpoint: str,
        create_time_100ns: Optional[int] = None,
        timestamp_utc_ns: Optional[int] = None,
    ) -> Optional[ProcessNode]:
        if not isinstance(endpoint, str) or not endpoint:
            return None
        now = timestamp_utc_ns or time.time_ns()
        with self._lock:
            key = self._resolve_active_key(process_id, create_time_100ns)
            if key is None:
                return None
            cur = self._nodes[key]
            nets = (*cur.network_events, endpoint[:256])[-self.max_events_per_node:]
            updated = self._clone(cur, network_events=nets, last_seen_utc_ns=now)
            self._nodes[key] = updated
            return updated

    def record_exit(
        self,
        *,
        process_id: int,
        create_time_100ns: int,
        timestamp_utc_ns: Optional[int] = None,
    ) -> bool:
        if not self._valid_pid(process_id) or not self._valid_create_time(create_time_100ns):
            return False
        now = timestamp_utc_ns or time.time_ns()
        with self._lock:
            key = (process_id, create_time_100ns)
            if key not in self._nodes:
                return False
            self._retire_locked(key, exited_utc_ns=now)
            return True

    def get_active(self, process_id: int) -> Optional[ProcessNode]:
        with self._lock:
            key = self._active_by_pid.get(process_id)
            return self._nodes.get(key) if key is not None else None

    def get_by_generation(
        self, process_id: int, create_time_100ns: int, *, include_exited: bool = True
    ) -> Optional[ProcessNode]:
        key = (process_id, create_time_100ns)
        with self._lock:
            node = self._nodes.get(key)
            if node is not None:
                return node
            if include_exited:
                return self._exited_order.get(key)
            return None

    def lineage(
        self, process_id: int, create_time_100ns: int, *, max_depth: int = 16
    ) -> list[ProcessNode]:
        """Walk parent chain bounded by max_depth, including recently exited ancestors."""
        chain: list[ProcessNode] = []
        seen: set[tuple[int, int]] = set()
        with self._lock:
            cur = self.get_by_generation(process_id, create_time_100ns, include_exited=True)
            while cur is not None and len(chain) < max_depth:
                if cur.generation_key in seen:
                    break
                seen.add(cur.generation_key)
                chain.append(cur)
                if cur.parent_process_id <= 0 or cur.parent_create_time_100ns is None:
                    break
                cur = self.get_by_generation(
                    cur.parent_process_id, cur.parent_create_time_100ns, include_exited=True
                )
        return chain

    def active_snapshot(self) -> tuple[ProcessNode, ...]:
        with self._lock:
            return tuple(self._nodes.values())

    def exited_snapshot(self) -> tuple[ProcessNode, ...]:
        with self._lock:
            return tuple(self._exited_order.values())

    def evaluate_behavioral_chains(
        self, process_id: int, create_time_100ns: int
    ) -> list[dict[str, Any]]:
        """Detect correlated multi-stage behavioral patterns on a verified process generation."""
        node = self.get_by_generation(process_id, create_time_100ns, include_exited=True)
        if node is None:
            return []

        lineage_nodes = self.lineage(process_id, create_time_100ns, max_depth=8)
        image_lower = node.image_path.replace("/", "\\").lower()
        base_name = image_lower.rsplit("\\", 1)[-1]
        script_or_lolbin = base_name in {
            "powershell.exe",
            "pwsh.exe",
            "wscript.exe",
            "cscript.exe",
            "mshta.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "cmd.exe",
            "sh",
            "bash",
        }
        temp_origin = any(
            marker in image_lower
            for marker in ("\\temp\\", "\\appdata\\local\\temp\\", "\\users\\public\\", "/tmp/")  # nosec B108 - path indicators only
        )
        parent_script = any(
            anc.image_path.replace("/", "\\").lower().rsplit("\\", 1)[-1]
            in {"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "cmd.exe"}
            for anc in lineage_nodes[1:]
        )

        chains: list[dict[str, Any]] = []
        if (script_or_lolbin or temp_origin or parent_script) and node.registry_events and (
            node.file_events or node.network_events
        ):
            chains.append(
                {
                    "chain_id": "CHAIN_PERSISTENCE_FROM_TEMP_OR_SCRIPT",
                    "severity": "high",
                    "process_id": node.process_id,
                    "create_time_100ns": node.create_time_100ns,
                    "image_path": node.image_path,
                    "registry_count": len(node.registry_events),
                    "file_count": len(node.file_events),
                    "network_count": len(node.network_events),
                    "summary": (
                        f"Generation ({node.process_id}, {node.create_time_100ns}) {node.image_path} "
                        "combined script/temp execution context with registry modification and file/network activity."
                    ),
                }
            )

        if node.file_events and node.registry_events and node.network_events:
            chains.append(
                {
                    "chain_id": "CHAIN_MULTI_VECTOR_STAGING",
                    "severity": "high" if not (node.signer_status == "signed_verified") else "medium",
                    "process_id": node.process_id,
                    "create_time_100ns": node.create_time_100ns,
                    "image_path": node.image_path,
                    "registry_count": len(node.registry_events),
                    "file_count": len(node.file_events),
                    "network_count": len(node.network_events),
                    "summary": (
                        f"Generation ({node.process_id}, {node.create_time_100ns}) {node.image_path} "
                        "exhibited file, registry, and outbound network telemetry within one generation."
                    ),
                }
            )
        return chains

    def evaluate_all_chains(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for node in self.active_snapshot():
            results.extend(self.evaluate_behavioral_chains(node.process_id, node.create_time_100ns))
        return results

    def evaluate_reputation(
        self,
        process_id: int,
        create_time_100ns: int,
        *,
        policy_provenance: str = "sentinel-engine",
    ) -> Optional["ProcessReputation"]:
        """Evaluate signer, canonical path, hash identity, and parent-chain reputation for one generation."""
        node = self.get_by_generation(process_id, create_time_100ns, include_exited=True)
        if node is None:
            return None
        parent: Optional[ProcessNode] = None
        if node.parent_process_id > 0 and node.parent_create_time_100ns is not None:
            parent = self.get_by_generation(
                node.parent_process_id, node.parent_create_time_100ns, include_exited=True
            )
        return evaluate_process_reputation(
            node, parent_node=parent, policy_provenance=policy_provenance
        )


_PROTECTED_SYSTEM_BASENAMES = frozenset(
    {
        "services.exe",
        "svchost.exe",
        "lsass.exe",
        "csrss.exe",
        "smss.exe",
        "wininit.exe",
        "winlogon.exe",
        "trustedinstaller.exe",
        "tiworker.exe",
        "sentinelservice.exe",
        "sentinel.exe",
    }
)

_TRUSTED_INSTALL_PREFIXES = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\windows\\servicing\\",
    "\\windows\\system32\\",
    "\\windows\\syswow64\\",
    "\\windows\\servicing\\",
    "c:\\program files\\sentinel\\",
    "c:\\program files (x86)\\sentinel\\",
    "\\program files\\sentinel\\",
    "\\program files (x86)\\sentinel\\",
)

_TRUSTED_UNIX_INSTALL_PREFIXES = (
    "/opt/sentinel/",
    "/usr/libexec/sentinel/",
    "/usr/sbin/",
    "/usr/bin/",
)

_UNTRUSTED_REPUTATION_MARKERS = (
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\local\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "/tmp/",  # nosec B108 - reputation indicator, not a temp-file destination
)

_RISKY_PARENT_BASENAMES = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "cmd.exe",
    }
)


def _normalize_canonical_path(image_path: str) -> str:
    norm = (image_path or "").replace("/", "\\").strip().lower()
    for prefix in ("\\\\?\\", "\\??\\"):
        if norm.startswith(prefix):
            norm = norm[len(prefix) :]
    return norm


@dataclass(frozen=True)
class ProcessReputation:
    """Multi-signal process reputation combining signer, canonical path, hash, and lineage."""

    process_id: int
    create_time_100ns: int
    image_path: str
    trust_tier: str
    score: int
    attribution_strong: bool
    signer_status: str
    signer_name: str
    has_sha256: bool
    parent_image_path: str
    policy_provenance: str
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["reasons"] = list(self.reasons)
        return data


def evaluate_process_reputation(
    node: ProcessNode,
    *,
    parent_node: Optional[ProcessNode] = None,
    policy_provenance: str = "sentinel-engine",
) -> ProcessReputation:
    """Score process trust without ever granting reputation on basename alone."""
    norm_win = _normalize_canonical_path(node.image_path)
    norm_unix = (node.image_path or "").replace("\\", "/").strip().lower()
    base = norm_win.rsplit("\\", 1)[-1] if norm_win else ""
    signer_status = (node.signer_status or "unknown").strip().lower()
    has_sha256 = bool((node.sha256 or "").strip())
    in_untrusted_dir = bool(norm_win) and any(
        marker in norm_win for marker in _UNTRUSTED_REPUTATION_MARKERS
    )
    in_trusted_dir = bool(norm_win) and (
        any(norm_win.startswith(prefix) for prefix in _TRUSTED_INSTALL_PREFIXES)
        or any(norm_unix.startswith(prefix) for prefix in _TRUSTED_UNIX_INSTALL_PREFIXES)
    )
    is_system_basename = base in _PROTECTED_SYSTEM_BASENAMES
    parent_path = parent_node.image_path if parent_node is not None else ""
    parent_norm = _normalize_canonical_path(parent_path)
    parent_base = parent_norm.rsplit("\\", 1)[-1] if parent_norm else ""
    parent_risky = bool(
        parent_base in _RISKY_PARENT_BASENAMES
        or any(marker in parent_norm for marker in _UNTRUSTED_REPUTATION_MARKERS)
    )

    score = 50
    reasons: list[str] = []
    if signer_status == "signed_verified":
        score += 30
        reasons.append("signer_verified")
    elif signer_status in ("unsigned", "invalid", "revoked", "tampered"):
        score -= 30
        reasons.append(f"signer_{signer_status}")
    else:
        reasons.append("signer_unknown")

    if has_sha256:
        score += 10
        reasons.append("sha256_bound")
    else:
        score -= 5
        reasons.append("sha256_missing")

    spoofed_protected = False
    if is_system_basename and (in_untrusted_dir or not in_trusted_dir or signer_status != "signed_verified"):
        spoofed_protected = True
        score -= 35
        if in_untrusted_dir or not in_trusted_dir:
            reasons.append("protected_basename_outside_trusted_path")
        if signer_status != "signed_verified":
            reasons.append("protected_basename_unverified_signer")
    elif in_trusted_dir and not in_untrusted_dir:
        score += 10
        reasons.append("trusted_install_path")
    elif in_untrusted_dir:
        score -= 25
        reasons.append("untrusted_staging_path")

    if parent_risky:
        score -= 15
        reasons.append("risky_parent_chain")

    raw_conf = node.identity_confidence
    conf_val = str(getattr(raw_conf, "value", raw_conf) or "unknown").strip().lower()
    score = max(0, min(100, score))
    if spoofed_protected:
        trust_tier = "untrusted_protected_path"
        attribution_strong = False
    elif (
        signer_status == "signed_verified"
        and in_trusted_dir
        and not in_untrusted_dir
        and not parent_risky
        and (has_sha256 or conf_val in ("os_verified", "kernel_verified"))
    ):
        trust_tier = "trusted_verified"
        attribution_strong = True
    elif in_untrusted_dir or parent_risky or signer_status in ("invalid", "revoked", "tampered"):
        trust_tier = "suspicious_context"
        attribution_strong = False
    else:
        trust_tier = "neutral_unknown"
        attribution_strong = bool(
            node.create_time_100ns > 0
            and has_sha256
            and conf_val in ("os_verified", "kernel_verified")
        )

    return ProcessReputation(
        process_id=node.process_id,
        create_time_100ns=node.create_time_100ns,
        image_path=node.image_path,
        trust_tier=trust_tier,
        score=score,
        attribution_strong=attribution_strong,
        signer_status=signer_status,
        signer_name=node.signer_name,
        has_sha256=has_sha256,
        parent_image_path=parent_path,
        policy_provenance=str(policy_provenance or "sentinel-engine"),
        reasons=tuple(reasons),
    )


__all__ = [
    "ImageIdentityMetadata",
    "ImageIdentityResolver",
    "ProcessGraph",
    "ProcessNode",
    "ProcessReputation",
    "default_image_identity_resolver",
    "evaluate_process_reputation",
]
