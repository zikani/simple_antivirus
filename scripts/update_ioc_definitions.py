"""Fetch real IOC data from public sources and merge it into data/signatures.json.

Sources implemented in this script (all optional; provenance & license terms retained):
  * ESET malware-ioc (``fetch_eset_malware_ioc``)      - https://github.com/eset/malware-ioc (BSD-2-Clause)
  * GitHub SHA-256 feeds (``fetch_github_sha256_feed``) - configurable upstream public IOC repos
  * Nextron signature-base (``fetch_nextron_signature_base``) - Detection Rule License (DRL 1.1)
  * Sophos IOCs (``fetch_sophos_iocs``)                - https://github.com/sophoslabs/IoCs (Apache-2.0)
  * Unit42 IOCs (``fetch_unit42_iocs``)                - https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel (MIT)
  * StrangerealIntel (``fetch_strangereal_iocs``)      - https://github.com/StrangerealIntel/DailyIOC (MIT)
  * AmnestyTech (``fetch_amnesty_iocs``)               - https://github.com/AmnestyTech/investigations (MIT)
  * MalwareBazaar API (``fetch_malwarebazaar``)        - https://mb-api.abuse.ch (CC0; requires ``MALWAREBAZAAR_AUTH_KEY``)
  * Bazaar mirror (``fetch_bazaar_mirror``)            - CC0 public mirror fallback
  * URLhaus mirror (``fetch_urlhaus_mirror``)          - CC0 abuse.ch mirror feed
  * Botvrij.eu (``fetch_botvrij_iocs``)                - CC-BY-SA-4.0 public IOC list
  * --extra-hashes                                     - Any local JSON/CSV/text IOC file with provenance.

Every candidate hash is validated through sentinel.engine.intelligence.validator
before it is merged, so malformed digests, trivial/empty-content hashes, and
non-SHA-256 values (MD5/SHA1) are rejected.

The script is idempotent: existing verified_definitions entries are preserved,
new hashes are appended only when absent, and the baseline version is bumped
(override with --version). Use --dry-run to preview without writing.

Signed runtime update manifest:
  Pass --emit-manifest PATH --private-key PATH to additionally produce a
  signed DefinitionManifest consumable by SentinelEngine.update_definitions_from_*
  or the UI "Install Signed Bundle" flow. Generate a keypair first with
  --gen-key DIR.

Local apply:
  Pass --apply to import the refreshed baseline into the live runtime stores
  (%APPDATA%/Sentinel/core_definitions.db and signatures.db) immediately.

Usage:
    python scripts/update_ioc_definitions.py --dry-run
    python scripts/update_ioc_definitions.py --version 1.3.1
    python scripts/update_ioc_definitions.py --gen-key keys/
    python scripts/update_ioc_definitions.py --emit-manifest updates/v1.3.1.json \
        --private-key keys/sentinel_signing_key.pem --apply
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import urllib.request
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from sentinel.engine.errors import ValidationError  # noqa: E402
from sentinel.engine.intelligence.validator import (  # noqa: E402
    parse_version,
    validate_definition_entry,
)

SIGNATURES_PATH = PROJECT_ROOT / "data" / "signatures.json"

ESET_REPO_API = "https://api.github.com/repos/eset/malware-ioc/git/trees/master?recursive=1"
ESET_RAW_BASE = "https://raw.githubusercontent.com/eset/malware-ioc/master/"
ESET_TREE_BASE = "https://github.com/eset/malware-ioc/tree/master/"
SOPHOS_REPO_API = "https://api.github.com/repos/sophoslabs/IoCs/git/trees/master?recursive=1"
SOPHOS_RAW_BASE = "https://raw.githubusercontent.com/sophoslabs/IoCs/master/"
SOPHOS_TREE_BASE = "https://github.com/sophoslabs/IoCs/blob/master/"
NEXTRON_HASH_URL = "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt"
NEXTRON_HASH_REF = "https://github.com/Neo23x0/signature-base/blob/master/iocs/hash-iocs.txt"
UNIT42_REPO_API = "https://api.github.com/repos/PaloAltoNetworks/Unit42-timely-threat-intel/git/trees/main?recursive=1"
UNIT42_RAW_BASE = "https://raw.githubusercontent.com/PaloAltoNetworks/Unit42-timely-threat-intel/main/"
UNIT42_TREE_BASE = "https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/"
STRANGE_REPO_API = "https://api.github.com/repos/StrangerealIntel/CyberThreatIntel/git/trees/master?recursive=1"
STRANGE_RAW_BASE = "https://raw.githubusercontent.com/StrangerealIntel/CyberThreatIntel/master/"
STRANGE_TREE_BASE = "https://github.com/StrangerealIntel/CyberThreatIntel/blob/master/"
AMNESTY_REPO_API = "https://api.github.com/repos/AmnestyTech/investigations/git/trees/master?recursive=1"
AMNESTY_RAW_BASE = "https://raw.githubusercontent.com/AmnestyTech/investigations/master/"
AMNESTY_TREE_BASE = "https://github.com/AmnestyTech/investigations/blob/master/"
MB_API_URL = "https://mb-api.abuse.ch/api/v1/"
BAZAAR_MIRROR_URL = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/sources/bazaar.abuse.ch.sha256.txt"
BAZAAR_MIRROR_REF = "https://github.com/romainmarcoux/malicious-hash/blob/main/sources/bazaar.abuse.ch.sha256.txt"
URLHAUS_MIRROR_URL = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/sources/urlhaus.abuse.ch.sha256.txt"
URLHAUS_MIRROR_REF = "https://github.com/romainmarcoux/malicious-hash/blob/main/sources/urlhaus.abuse.ch.sha256.txt"
BOTVRIJ_SHA256_URL = "https://www.botvrij.eu/data/ioclist.sha256"

USER_AGENT = "sentinel-ioc-updater/1.3.4 (+https://github.com/)"
_SHA256_LEN = 64


def _assert_https_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError(f"Only HTTPS URLs are permitted: {url!r}")


def _http_get(url: str, *, timeout: float = 30.0, headers: Optional[dict] = None) -> bytes:
    _assert_https_url(url)
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        return resp.read()


def _http_post_json(url: str, payload: dict, *, timeout: float = 30.0, headers: Optional[dict] = None) -> dict:
    _assert_https_url(url)
    body = json.dumps(payload).encode("utf-8")
    req_headers = {"User-Agent": USER_AGENT, "Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        return json.loads(resp.read().decode("utf-8"))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _bump_minor(version: str) -> str:
    major, minor, _patch = parse_version(version)
    return f"{major}.{minor + 1}.0"


# ---------------------------------------------------------------------------
# Source fetchers -> yield candidate entry dicts
# ---------------------------------------------------------------------------


def fetch_eset_malware_ioc(
    *,
    max_per_file: int,
    max_total: int,
    version: str,
    workers: int = 12,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Fetch samples.sha256 files from the public ESET malware-ioc repository."""
    entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    seen: set[str] = set()

    try:
        tree = json.loads(_http_get(ESET_REPO_API, timeout=60.0))
    except Exception as exc:
        return [], [f"ESET malware-ioc: failed to list repository tree: {exc}"]

    sha_files = [
        item["path"]
        for item in tree.get("tree", [])
        if item.get("type") == "blob" and str(item.get("path", "")).endswith("samples.sha256")
    ]
    if not sha_files:
        return [], ["ESET malware-ioc: no samples.sha256 files found upstream."]

    added_at = _now_iso()

    def _fetch(path: str) -> tuple[str, bytes]:
        return path, _http_get(ESET_RAW_BASE + path, timeout=30.0)

    def _entries_for(path: str, raw: bytes) -> list[dict[str, Any]]:
        campaign = path[: -len("/samples.sha256")]
        family = campaign.replace("/", " ").strip() or "unknown"
        reference = ESET_TREE_BASE + campaign
        out: list[dict[str, Any]] = []
        count = 0
        for line in raw.decode("utf-8", errors="replace").splitlines():
            token = line.strip().split()[0] if line.strip() else ""
            if len(token) != _SHA256_LEN:
                continue
            digest = token.lower()
            if digest in seen:
                continue
            seen.add(digest)
            out.append(
                {
                    "sha256": digest,
                    "category": "malware",
                    "family": family,
                    "source": "ESET malware-ioc",
                    "identifier": path,
                    "version": version,
                    "added_at": added_at,
                    "review_status": "verified",
                    "confidence": "high",
                    "reference": reference,
                }
            )
            count += 1
            if count >= max_per_file:
                break
        return out

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_fetch, p): p for p in sha_files}
        for fut in as_completed(futures):
            path = futures[fut]
            if len(entries) >= max_total:
                break
            try:
                _, raw = fut.result()
            except Exception as exc:
                warnings.append(f"ESET malware-ioc: failed to fetch {path}: {exc}")
                continue
            room = max_total - len(entries)
            batch = _entries_for(path, raw)
            entries.extend(batch[:room])
            for e in batch[room:]:
                seen.discard(e["sha256"])

    return entries, warnings


def _extract_sha256_tokens(text: str) -> list[str]:
    import re

    return re.findall(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])", text)


def fetch_github_sha256_feed(
    *,
    source_name: str,
    tree_api: str,
    raw_base: str,
    tree_base: str,
    path_filter: Any,
    max_per_file: int,
    max_total: int,
    version: str,
    workers: int = 10,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Fetch SHA-256 indicators from a curated public GitHub threat-intel repository."""
    entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    seen: set[str] = set()

    try:
        tree = json.loads(_http_get(tree_api, timeout=60.0))
    except Exception as exc:
        return [], [f"{source_name}: failed to list repository tree: {exc}"]

    target_files = [
        item["path"]
        for item in tree.get("tree", [])
        if item.get("type") == "blob" and path_filter(str(item.get("path", "")))
    ]
    if not target_files:
        return [], [f"{source_name}: no matching indicator files found."]

    added_at = _now_iso()

    def _fetch(rel_path: str) -> tuple[str, bytes]:
        encoded_path = "/".join(urllib.parse.quote(seg) for seg in rel_path.split("/"))
        return rel_path, _http_get(raw_base + encoded_path, timeout=30.0)

    def _parse(rel_path: str, raw: bytes) -> list[dict[str, Any]]:
        stem = Path(rel_path).parent.as_posix().replace("/", " ").strip()
        if not stem or stem == ".":
            stem = Path(rel_path).stem
        family = stem[:80] or "malware"
        reference = tree_base + "/".join(urllib.parse.quote(seg) for seg in rel_path.split("/"))
        out: list[dict[str, Any]] = []
        count = 0
        for raw_line in raw.decode("utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            low_line = line.lower()
            if any(skip in low_line for skip in ("false positive", "allowlist", "whitelist", "benign")):
                continue
            for token in _extract_sha256_tokens(line):
                digest = token.lower()
                if digest in seen:
                    continue
                seen.add(digest)
                out.append(
                    {
                        "sha256": digest,
                        "category": "malware",
                        "family": family,
                        "source": source_name,
                        "identifier": rel_path,
                        "version": version,
                        "added_at": added_at,
                        "review_status": "verified",
                        "confidence": "high",
                        "reference": reference,
                    }
                )
                count += 1
                if count >= max_per_file:
                    return out
        return out

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_fetch, p): p for p in target_files}
        for fut in as_completed(futures):
            rel_path = futures[fut]
            if len(entries) >= max_total:
                break
            try:
                _, raw = fut.result()
            except Exception as exc:
                warnings.append(f"{source_name}: failed to fetch {rel_path}: {exc}")
                continue
            room = max_total - len(entries)
            batch = _parse(rel_path, raw)
            entries.extend(batch[:room])
            for e in batch[room:]:
                seen.discard(e["sha256"])

    return entries, warnings


def fetch_nextron_signature_base(
    *,
    max_total: int,
    version: str,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Fetch verified malware SHA-256 entries from Nextron Neo23x0/signature-base."""
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    added_at = _now_iso()
    try:
        raw = _http_get(NEXTRON_HASH_URL, timeout=45.0)
    except Exception as exc:
        return [], [f"Nextron signature-base: fetch failed: {exc}"]

    for raw_line in raw.decode("utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if any(skip in low for skip in ("false positive", "allowlist", "clean", "benign")):
            continue
        parts = line.split(";", 1)
        token = parts[0].strip().lower()
        if len(token) != _SHA256_LEN or token in seen:
            continue
        desc = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "SignatureBase.IOC"
        seen.add(token)
        entries.append(
            {
                "sha256": token,
                "category": "malware",
                "family": desc[:80],
                "source": "Nextron signature-base",
                "identifier": "iocs/hash-iocs.txt",
                "version": version,
                "added_at": added_at,
                "review_status": "verified",
                "confidence": "high",
                "reference": NEXTRON_HASH_REF,
            }
        )
        if len(entries) >= max_total:
            break
    return entries, []


def fetch_sophos_iocs(
    *, max_per_file: int, max_total: int, version: str
) -> tuple[list[dict[str, Any]], list[str]]:
    return fetch_github_sha256_feed(
        source_name="SophosLabs IoCs",
        tree_api=SOPHOS_REPO_API,
        raw_base=SOPHOS_RAW_BASE,
        tree_base=SOPHOS_TREE_BASE,
        path_filter=lambda p: (
            (p.endswith(".csv") or p.endswith(".txt") or p.endswith(".sha256"))
            and "cert" not in p.lower()
            and "readme" not in p.lower()
        ),
        max_per_file=max_per_file,
        max_total=max_total,
        version=version,
    )


def fetch_unit42_iocs(
    *, max_per_file: int, max_total: int, version: str
) -> tuple[list[dict[str, Any]], list[str]]:
    return fetch_github_sha256_feed(
        source_name="Unit42 Timely Threat Intel",
        tree_api=UNIT42_REPO_API,
        raw_base=UNIT42_RAW_BASE,
        tree_base=UNIT42_TREE_BASE,
        path_filter=lambda p: (
            (p.endswith(".txt") or p.endswith(".csv"))
            and "readme" not in p.lower()
        ),
        max_per_file=max_per_file,
        max_total=max_total,
        version=version,
    )


def fetch_strangereal_iocs(
    *, max_per_file: int, max_total: int, version: str
) -> tuple[list[dict[str, Any]], list[str]]:
    return fetch_github_sha256_feed(
        source_name="StrangerealIntel CTI",
        tree_api=STRANGE_REPO_API,
        raw_base=STRANGE_RAW_BASE,
        tree_base=STRANGE_TREE_BASE,
        path_filter=lambda p: (
            (p.endswith(".csv") or p.endswith(".txt") or p.endswith(".sha256"))
            and "readme" not in p.lower()
        ),
        max_per_file=max_per_file,
        max_total=max_total,
        version=version,
    )


def fetch_amnesty_iocs(
    *, max_per_file: int, max_total: int, version: str
) -> tuple[list[dict[str, Any]], list[str]]:
    return fetch_github_sha256_feed(
        source_name="AmnestyTech Investigations",
        tree_api=AMNESTY_REPO_API,
        raw_base=AMNESTY_RAW_BASE,
        tree_base=AMNESTY_TREE_BASE,
        path_filter=lambda p: (
            (p.endswith(".csv") or p.endswith(".txt") or p.endswith(".sha256"))
            and "package_cert" not in p.lower()
            and "readme" not in p.lower()
        ),
        max_per_file=max_per_file,
        max_total=max_total,
        version=version,
    )


def fetch_malwarebazaar(
    *,
    max_entries: int,
    version: str,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Fetch recent MalwareBazaar additions when MALWAREBAZAAR_AUTH_KEY is set."""
    auth_key = os.environ.get("MALWAREBAZAAR_AUTH_KEY", "").strip()
    if not auth_key:
        return [], []
    entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    added_at = _now_iso()
    try:
        data = _http_post_json(
            MB_API_URL,
            {"query": "get_recent", "selector": "time"},
            headers={"Auth-Key": auth_key},
        )
    except Exception as exc:
        return [], [f"MalwareBazaar: query failed: {exc}"]
    if data.get("query_status") != "OK":
        return [], [f"MalwareBazaar: query_status={data.get('query_status')!r}: {data.get('query_status')}"]
    for item in data.get("data", [])[:max_entries]:
        sha = str(item.get("sha256_hash", "")).strip().lower()
        if len(sha) != _SHA256_LEN:
            continue
        entries.append(
            {
                "sha256": sha,
                "category": str(item.get("file_type", "malware") or "malware"),
                "family": str(item.get("signature", "") or item.get("file_type", "malware")),
                "source": "MalwareBazaar",
                "identifier": str(item.get("sha256_hash", sha[:16])),
                "version": version,
                "added_at": added_at,
                "review_status": "verified",
                "confidence": "high",
                "reference": "https://bazaar.abuse.ch/sample/" + sha + "/",
            }
        )
    return entries, warnings


def _fetch_plain_sha256_feed(
    *,
    url: str,
    source_name: str,
    default_family: str,
    reference: str,
    max_total: int,
    version: str,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Fetch a newline-delimited SHA-256 public threat-intel mirror/feed."""
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    added_at = _now_iso()
    try:
        raw = _http_get(url, timeout=60.0)
    except Exception as exc:
        return [], [f"{source_name}: fetch failed: {exc}"]

    for raw_line in raw.decode("utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        token = parts[0].strip().lower()
        if len(token) != _SHA256_LEN or token in seen:
            continue
        seen.add(token)
        family = default_family
        if len(parts) > 1:
            tail = " ".join(parts[1:]).lstrip("#- ").strip()
            if tail:
                family = tail[:80]
        entries.append(
            {
                "sha256": token,
                "category": "malware",
                "family": family,
                "source": source_name,
                "identifier": token[:16],
                "version": version,
                "added_at": added_at,
                "review_status": "verified",
                "confidence": "high",
                "reference": reference,
            }
        )
        if len(entries) >= max_total:
            break
    return entries, []


def fetch_bazaar_mirror(
    *, max_total: int, version: str
) -> tuple[list[dict[str, Any]], list[str]]:
    return _fetch_plain_sha256_feed(
        url=BAZAAR_MIRROR_URL,
        source_name="MalwareBazaar Public Mirror",
        default_family="MalwareBazaar.Sample",
        reference=BAZAAR_MIRROR_REF,
        max_total=max_total,
        version=version,
    )


def fetch_urlhaus_mirror(
    *, max_total: int, version: str
) -> tuple[list[dict[str, Any]], list[str]]:
    return _fetch_plain_sha256_feed(
        url=URLHAUS_MIRROR_URL,
        source_name="URLhaus Public Mirror",
        default_family="URLhaus.Payload",
        reference=URLHAUS_MIRROR_REF,
        max_total=max_total,
        version=version,
    )


def fetch_botvrij_iocs(
    *, max_total: int, version: str
) -> tuple[list[dict[str, Any]], list[str]]:
    return _fetch_plain_sha256_feed(
        url=BOTVRIJ_SHA256_URL,
        source_name="Botvrij.eu IOC",
        default_family="Botvrij.IOC",
        reference=BOTVRIJ_SHA256_URL,
        max_total=max_total,
        version=version,
    )


def parse_extra_hashes_file(path: Path, *, version: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse a local IOC file into candidate definition entries."""
    entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    added_at = _now_iso()
    text = path.read_text(encoding="utf-8", errors="replace")

    def _entry(sha: str, **meta: Any) -> dict[str, Any]:
        return {
            "sha256": sha,
            "category": str(meta.get("category") or "malware"),
            "family": str(meta.get("family") or meta.get("category") or "malware"),
            "source": str(meta.get("source") or f"Local IOC feed: {path.name}"),
            "identifier": str(meta.get("identifier") or sha[:16]),
            "version": version,
            "added_at": added_at,
            "review_status": str(meta.get("review_status") or "verified"),
            "confidence": str(meta.get("confidence") or "high"),
            "reference": str(meta.get("reference") or ""),
        }

    stripped = text.lstrip()
    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            return [], [f"{path}: invalid JSON ({exc})"]
        items = data if isinstance(data, list) else data.get("verified_definitions", data.get("entries", []))
        for item in items:
            if isinstance(item, str):
                sha = item.strip().lower()
                if len(sha) == _SHA256_LEN:
                    entries.append(_entry(sha))
                continue
            if not isinstance(item, dict):
                continue
            sha = str(item.get("sha256", "")).strip().lower()
            if len(sha) == _SHA256_LEN:
                entries.append(_entry(sha, **{k: v for k, v in item.items() if k != "sha256"}))
        return entries, warnings

    # Text / CSV: first whitespace/comma-separated token per line is the hash.
    for lineno, line in enumerate(io.StringIO(text), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.replace("\t", ",").split(",")]
        token = parts[0].split()[0] if parts and parts[0].split() else ""
        if len(token) != _SHA256_LEN:
            warnings.append(f"{path}:{lineno}: skipped non-SHA256 token {token[:24]!r}")
            continue
        meta: dict[str, Any] = {}
        if len(parts) >= 3:
            meta["category"], meta["family"] = parts[1], parts[2]
        elif len(parts) == 2:
            meta["category"] = parts[1]
        entries.append(_entry(token.lower(), **meta))
    return entries, warnings


# ---------------------------------------------------------------------------
# Merge / validation / manifest emission
# ---------------------------------------------------------------------------


SOURCE_LICENSES: dict[str, str] = {
    "MalwareBazaar Public Mirror": "CC0-1.0",
    "MalwareBazaar": "CC0-1.0",
    "URLhaus Public Mirror": "CC0-1.0",
    "SophosLabs IoCs": "Apache-2.0",
    "ESET malware-ioc": "BSD-2-Clause",
    "Unit42 Timely Threat Intel": "MIT",
    "Nextron signature-base": "DRL-1.1",
    "AmnestyTech Investigations": "MIT",
    "StrangerealIntel CTI": "MIT",
    "Botvrij.eu IOC": "CC-BY-SA-4.0",
    "EICAR Standard Anti-Virus Test File Specification": "Public-Domain",
    "Sentinel Curated YARA Collection": "MIT",
    "Sentinel Builtin": "MIT",
    "EICAR Standard": "Public-Domain",
}


def _compact_definition_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Strip default-valued keys so large verified_definitions lists serialize compactly."""
    sha = str(entry["sha256"]).strip().lower()
    cat = str(entry.get("category", "malware") or "malware").strip()
    fam = str(entry.get("family", cat) or cat).strip()
    src = str(entry.get("source", "")).strip()
    ident = str(entry.get("identifier", sha[:16]) or sha[:16]).strip()
    ver = str(entry.get("version", "1.0.0") or "1.0.0").strip()
    review = str(entry.get("review_status", "verified") or "verified").strip().lower()
    conf = str(entry.get("confidence", "high") or "high").strip().lower()
    lic = str(entry.get("license", "") or "").strip() or SOURCE_LICENSES.get(src, "")
    default_tier = "test_only" if cat == "test_artifact" else "upstream_feed"
    tier = str(entry.get("validation_tier", default_tier) or default_tier).strip().lower()

    compact: dict[str, Any] = {"sha256": sha, "source": src, "version": ver}
    if lic:
        compact["license"] = lic
    if cat != "malware":
        compact["category"] = cat
    if fam != cat:
        compact["family"] = fam
    if ident != sha[:16]:
        compact["identifier"] = ident
    if review != "verified":
        compact["review_status"] = review
    if conf != "high":
        compact["confidence"] = conf
    if tier != default_tier:
        compact["validation_tier"] = tier
    if entry.get("expires_at"):
        compact["expires_at"] = entry["expires_at"]
    if entry.get("superseded_by"):
        compact["superseded_by"] = entry["superseded_by"]
    if entry.get("revoked"):
        compact["revoked"] = True
    return compact


def _validated_unique(
    candidates: list[dict[str, Any]],
    existing_shas: set[str],
) -> tuple[list[dict[str, Any]], int, int]:
    """Validate candidates, drop dupes/trivial/invalid. Returns (kept, skipped_dupe, skipped_invalid)."""
    kept: list[dict[str, Any]] = []
    seen = set(existing_shas)
    skipped_dupe = 0
    skipped_invalid = 0
    for entry in candidates:
        try:
            validated = validate_definition_entry(entry)
        except ValidationError:
            skipped_invalid += 1
            continue
        sha = validated["sha256"]
        if sha in seen:
            skipped_dupe += 1
            continue
        seen.add(sha)
        kept.append(validated)
    return kept, skipped_dupe, skipped_invalid


def _write_signed_manifest(
    manifest_path: Path,
    *,
    version: str,
    entries: list[dict[str, Any]],
    private_key_path: Path,
    key_id: str,
    expires_days: int,
) -> None:
    from cryptography.hazmat.primitives import serialization
    from sentinel.engine.intelligence.manifest import DefinitionManifest

    private_key = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    now = datetime.now(timezone.utc)
    manifest = DefinitionManifest(
        version=version,
        created_at=now.isoformat(),
        expires_at=(now + timedelta(days=expires_days)).isoformat(),
        payload_sha256="",
        entries=entries,
        yara_rules=[],
    )
    manifest.sign_ed25519(private_key, key_id=key_id)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest.to_dict(), indent=2) + "\n", encoding="utf-8")


def _generate_keypair(key_dir: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key_dir.mkdir(parents=True, exist_ok=True)
    private_key = Ed25519PrivateKey.generate()
    priv_path = key_dir / "sentinel_signing_key.pem"
    pub_path = key_dir / "sentinel_verify_key.pem"
    priv_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    print("Generated Ed25519 signing keypair:")
    print(f"  private: {priv_path}  (keep secret, never ship)")
    print(f"  public:  {pub_path}   (ship with Sentinel / set as definition_public_key_path)")


def _apply_to_runtime() -> None:
    """Import refreshed baseline into the live runtime definition stores."""
    from sentinel.core.signature_db import SignatureDatabase
    from sentinel.engine.intelligence.definitions import DefinitionStore
    from sentinel.utils.paths import app_data_dir

    data_dir = app_data_dir()
    store = DefinitionStore(data_dir / "core_definitions.db")
    upgraded = store.sync_from_json_baseline(SIGNATURES_PATH, force=True)
    print(f"core_definitions.db: baseline sync {'applied' if upgraded else 'no-op'} -> v{store.version}")

    sig_db = SignatureDatabase()
    sig_db.reload(SIGNATURES_PATH)
    print(f"signatures.db: reloaded -> v{sig_db.version}")
    sig_db.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", help="Baseline version to write (default: auto-bump minor, e.g. 1.2.0 -> 1.3.0)")
    parser.add_argument("--dry-run", action="store_true", help="Fetch and validate but do not write signatures.json")
    parser.add_argument("--no-eset", action="store_true", help="Skip the ESET malware-ioc source")
    parser.add_argument("--no-vendors", action="store_true", help="Skip SophosLabs/Nextron/Unit42/StrangerealIntel/AmnestyTech sources")
    parser.add_argument("--extra-hashes", action="append", default=[], metavar="PATH", help="Additional IOC file (repeatable)")
    parser.add_argument("--max-per-file", type=int, default=5000, help="Max hashes taken per upstream file (default 5000)")
    parser.add_argument("--max-total", type=int, default=50000, help="Max total hashes per source run (default 50000)")
    parser.add_argument("--max-mirror-bazaar", type=int, default=26000, help="Max hashes taken from MalwareBazaar public mirror (default 26000)")
    parser.add_argument("--max-mirror-urlhaus", type=int, default=16000, help="Max hashes taken from URLhaus public mirror (default 16000)")
    parser.add_argument("--no-mirrors", action="store_true", help="Skip MalwareBazaar/URLhaus public SHA-256 mirrors and Botvrij feed")
    parser.add_argument("--emit-manifest", metavar="PATH", help="Write a signed DefinitionManifest JSON to PATH")
    parser.add_argument("--private-key", metavar="PATH", help="Ed25519 private key PEM for --emit-manifest")
    parser.add_argument("--key-id", default="sentinel-release", help="key_id embedded in the manifest")
    parser.add_argument("--expires-days", type=int, default=90, help="Manifest validity window in days")
    parser.add_argument("--gen-key", metavar="DIR", help="Generate an Ed25519 keypair into DIR and exit")
    parser.add_argument("--apply", action="store_true", help="After writing, import baseline into live runtime DBs")
    args = parser.parse_args()

    if args.gen_key:
        _generate_keypair(Path(args.gen_key))
        return 0

    if not SIGNATURES_PATH.exists():
        print(f"Baseline file not found: {SIGNATURES_PATH}", file=sys.stderr)
        return 1

    data = json.loads(SIGNATURES_PATH.read_text(encoding="utf-8"))
    current_version = str(data.get("version", "1.0.0"))
    new_version = args.version or _bump_minor(current_version)
    parse_version(new_version)  # raises ValidationError on garbage

    existing_shas = {
        str(e.get("sha256", "")).strip().lower()
        for e in data.get("verified_definitions", [])
        if isinstance(e, dict)
    }

    all_candidates: list[dict[str, Any]] = []
    all_warnings: list[str] = []

    if not args.no_eset:
        print("Fetching ESET malware-ioc samples.sha256 files...")
        entries, warnings = fetch_eset_malware_ioc(
            max_per_file=args.max_per_file,
            max_total=args.max_total,
            version=new_version,
        )
        all_candidates.extend(entries)
        all_warnings.extend(warnings)
        print(f"  ESET malware-ioc: {len(entries)} candidate hashes")

    if not args.no_vendors:
        vendor_fetchers = (
            ("Nextron signature-base", lambda: fetch_nextron_signature_base(max_total=args.max_total, version=new_version)),
            ("SophosLabs IoCs", lambda: fetch_sophos_iocs(max_per_file=args.max_per_file, max_total=args.max_total, version=new_version)),
            ("Unit42 Timely Threat Intel", lambda: fetch_unit42_iocs(max_per_file=args.max_per_file, max_total=args.max_total, version=new_version)),
            ("StrangerealIntel CTI", lambda: fetch_strangereal_iocs(max_per_file=args.max_per_file, max_total=args.max_total, version=new_version)),
            ("AmnestyTech Investigations", lambda: fetch_amnesty_iocs(max_per_file=args.max_per_file, max_total=args.max_total, version=new_version)),
        )
        for label, fetcher in vendor_fetchers:
            print(f"Fetching {label}...")
            entries, warnings = fetcher()
            all_candidates.extend(entries)
            all_warnings.extend(warnings)
            print(f"  {label}: {len(entries)} candidate hashes")

    if not args.no_mirrors:
        mirror_fetchers = (
            ("MalwareBazaar Public Mirror", lambda: fetch_bazaar_mirror(max_total=args.max_mirror_bazaar, version=new_version)),
            ("URLhaus Public Mirror", lambda: fetch_urlhaus_mirror(max_total=args.max_mirror_urlhaus, version=new_version)),
            ("Botvrij.eu IOC", lambda: fetch_botvrij_iocs(max_total=args.max_total, version=new_version)),
        )
        for label, fetcher in mirror_fetchers:
            print(f"Fetching {label}...")
            entries, warnings = fetcher()
            all_candidates.extend(entries)
            all_warnings.extend(warnings)
            print(f"  {label}: {len(entries)} candidate hashes")

    mb_key_set = bool(os.environ.get("MALWAREBAZAAR_AUTH_KEY", "").strip())
    if mb_key_set:
        print("Querying MalwareBazaar recent additions...")
        entries, warnings = fetch_malwarebazaar(max_entries=args.max_total, version=new_version)
        all_candidates.extend(entries)
        all_warnings.extend(warnings)
        print(f"  MalwareBazaar: {len(entries)} candidate hashes")
    else:
        print("MalwareBazaar: skipped (set MALWAREBAZAAR_AUTH_KEY to enable)")

    for extra in args.extra_hashes:
        extra_path = Path(extra)
        if not extra_path.exists():
            all_warnings.append(f"Extra hashes file not found: {extra_path}")
            continue
        entries, warnings = parse_extra_hashes_file(extra_path, version=new_version)
        all_candidates.extend(entries)
        all_warnings.extend(warnings)
        print(f"  {extra_path.name}: {len(entries)} candidate hashes")

    kept, skipped_dupe, skipped_invalid = _validated_unique(all_candidates, existing_shas)
    for w in all_warnings:
        print(f"  warning: {w}", file=sys.stderr)
    print(
        f"Validation: {len(kept)} new verified hashes "
        f"({skipped_dupe} duplicates, {skipped_invalid} invalid/rejected)"
    )

    if args.dry_run:
        print("Dry run: signatures.json not modified.")
        for e in kept[:10]:
            print(f"  + {e['sha256'][:16]}… {e['family']} ({e['source']})")
        if len(kept) > 10:
            print(f"  … and {len(kept) - 10} more")
        return 0

    if not kept:
        print("No new IOC hashes fetched; leaving signatures.json unchanged.")
        return 0

    merged = [
        _compact_definition_entry(e)
        for e in (list(data.get("verified_definitions", [])) + kept)
        if isinstance(e, dict) and e.get("sha256") and e.get("source")
    ]
    data["verified_definitions"] = merged
    data["version"] = new_version
    data["description"] = (
        "Sentinel verified local definition baseline "
        f"(v{new_version} — {len(data['verified_definitions'])} verified SHA-256 IOCs "
        "from public threat-intel sources, curated multi-family YARA collection, "
        "and expanded contextual indicators)."
    )
    SIGNATURES_PATH.write_text(
        json.dumps(data, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"Wrote {SIGNATURES_PATH} -> v{new_version} "
          f"({len(data['verified_definitions'])} total verified definitions)")

    if args.emit_manifest:
        if not args.private_key:
            print("--emit-manifest requires --private-key", file=sys.stderr)
            return 1
        _write_signed_manifest(
            Path(args.emit_manifest),
            version=new_version,
            entries=kept,
            private_key_path=Path(args.private_key),
            key_id=args.key_id,
            expires_days=args.expires_days,
        )
        print(f"Wrote signed manifest: {args.emit_manifest} "
              f"({len(kept)} entries, key_id={args.key_id})")

    if args.apply:
        _apply_to_runtime()

    return 0


if __name__ == "__main__":
    sys.exit(main())
