"""ClamAV (.hdb, .hsb, .ndb, .ldb, .fp, .cvd/.cld) signature parser and importer."""

from __future__ import annotations

import gzip
import io
import re
import tarfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from sentinel.engine.errors import ValidationError
from sentinel.engine.intelligence.definitions import DefinitionStore
from sentinel.engine.intelligence.validator import validate_definition_entry

_CVD_HEADER_SIZE = 512
_MAX_CVD_MEMBERS = 64
_MAX_CVD_MEMBER_BYTES = 64 * 1024 * 1024
_HEX_RE = re.compile(r"^[0-9a-fA-F?]+$")


@dataclass(frozen=True)
class ClamAVHashSignature:
    name: str
    digest: str
    algorithm: str  # "md5", "sha1", "sha256"
    size_bytes: Optional[int] = None


@dataclass(frozen=True)
class ClamAVHexSignature:
    name: str
    target_type: int
    offset: str
    pattern_hex: str
    compiled_regex: Optional[re.Pattern[bytes]] = None


@dataclass(frozen=True)
class ClamAVLogicalSignature:
    name: str
    target_type: int
    logical_expr: str
    subsignatures: tuple[tuple[str, Optional[re.Pattern[bytes]]], ...]


@dataclass
class ClamAVSignatureSet:
    """In-memory collection of parsed ClamAV hash, hex (.ndb), logical (.ldb), and allowlist (.fp) rules."""

    version: str = "0"
    sha256_hashes: dict[str, ClamAVHashSignature] = field(default_factory=dict)
    md5_hashes: dict[str, ClamAVHashSignature] = field(default_factory=dict)
    sha1_hashes: dict[str, ClamAVHashSignature] = field(default_factory=dict)
    false_positives: set[str] = field(default_factory=set)
    ndb_signatures: list[ClamAVHexSignature] = field(default_factory=list)
    ldb_signatures: list[ClamAVLogicalSignature] = field(default_factory=list)
    skipped_lines: int = 0

    @property
    def total_signatures(self) -> int:
        return (
            len(self.sha256_hashes)
            + len(self.md5_hashes)
            + len(self.sha1_hashes)
            + len(self.ndb_signatures)
            + len(self.ldb_signatures)
        )


def compile_clamav_hex_pattern(hex_expr: str) -> Optional[re.Pattern[bytes]]:
    """
    Convert a bounded ClamAV hex sub-signature (supports literal hex, '??', '*')
    into a compiled Python bytes regular expression.
    """
    cleaned = hex_expr.strip()
    if not cleaned or len(cleaned) > 4096:
        return None
    # Skip complex ClamAV sub-expressions we don't translate blindly
    if any(ch in cleaned for ch in "[](){}!"):
        return None

    parts: list[str] = []
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if ch == "*":
            parts.append(b".{0,4096}".decode("ascii"))
            i += 1
            continue
        if i + 1 >= n:
            return None
        pair = cleaned[i : i + 2]
        if not _HEX_RE.match(pair):
            return None
        if pair == "??":
            parts.append(".")
        elif "?" in pair:
            # Nibble wildcard (rare) -> accept single byte
            parts.append(".")
        else:
            val = int(pair, 16)
            parts.append(f"\\x{val:02x}")
        i += 2

    if not parts:
        return None
    try:
        return re.compile("".join(parts).encode("ascii"), re.DOTALL)
    except re.error:
        return None


def parse_clamav_hdb_hsb_lines(
    lines: Iterable[str],
    sig_set: Optional[ClamAVSignatureSet] = None,
    *,
    is_fp: bool = False,
) -> ClamAVSignatureSet:
    """Parse ClamAV .hdb (MD5:size:name), .hsb (SHA1/SHA256:size:name), and .fp lines."""
    out = sig_set or ClamAVSignatureSet()
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 2:
            out.skipped_lines += 1
            continue
        digest = parts[0].strip().lower()
        raw_size = parts[1].strip() if len(parts) >= 2 else "*"
        name = parts[2].strip() if len(parts) >= 3 else "ClamAV.Signature"

        size_bytes: Optional[int] = None
        if raw_size and raw_size != "*":
            try:
                size_bytes = int(raw_size)
            except ValueError:
                out.skipped_lines += 1
                continue

        if is_fp:
            if len(digest) in (32, 40, 64) and all(c in "0123456789abcdef" for c in digest):
                out.false_positives.add(digest)
            else:
                out.skipped_lines += 1
            continue

        if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
            out.sha256_hashes[digest] = ClamAVHashSignature(
                name=name, digest=digest, algorithm="sha256", size_bytes=size_bytes
            )
        elif len(digest) == 40 and all(c in "0123456789abcdef" for c in digest):
            out.sha1_hashes[digest] = ClamAVHashSignature(
                name=name, digest=digest, algorithm="sha1", size_bytes=size_bytes
            )
        elif len(digest) == 32 and all(c in "0123456789abcdef" for c in digest):
            out.md5_hashes[digest] = ClamAVHashSignature(
                name=name, digest=digest, algorithm="md5", size_bytes=size_bytes
            )
        else:
            out.skipped_lines += 1
    return out


def parse_clamav_ndb_lines(
    lines: Iterable[str],
    sig_set: Optional[ClamAVSignatureSet] = None,
) -> ClamAVSignatureSet:
    """Parse ClamAV .ndb lines: SignatureName:TargetType:Offset:HexSignature[:MinFL[:MaxFL]]."""
    out = sig_set or ClamAVSignatureSet()
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 4:
            out.skipped_lines += 1
            continue
        name = parts[0].strip()
        try:
            target_type = int(parts[1].strip())
        except ValueError:
            out.skipped_lines += 1
            continue
        offset = parts[2].strip() or "*"
        pattern_hex = parts[3].strip()
        compiled = compile_clamav_hex_pattern(pattern_hex)
        if compiled is None:
            out.skipped_lines += 1
            continue
        out.ndb_signatures.append(
            ClamAVHexSignature(
                name=name,
                target_type=target_type,
                offset=offset,
                pattern_hex=pattern_hex,
                compiled_regex=compiled,
            )
        )
    return out


def parse_clamav_ldb_lines(
    lines: Iterable[str],
    sig_set: Optional[ClamAVSignatureSet] = None,
) -> ClamAVSignatureSet:
    """Parse ClamAV .ldb logical signatures: Name;Engine;Target;LogicalExpr;SubSig0;SubSig1..."""
    out = sig_set or ClamAVSignatureSet()
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(";")
        if len(parts) < 5:
            out.skipped_lines += 1
            continue
        name = parts[0].strip()
        target_type = 0
        logical_expr = ""
        sub_start_idx = 3
        for idx, tok in enumerate(parts[1:], start=1):
            if tok.startswith("Target:"):
                try:
                    target_type = int(tok.split(":", 1)[1].strip())
                except ValueError:
                    target_type = 0
            elif any(op in tok for op in ("&", "|", "=", ">", "<")) or tok.isdigit():
                # First non-metadata clause before hex subsignatures is logical expression
                if not tok.startswith(("Engine:", "Target:", "Container:", "Intermediates:")):
                    logical_expr = tok.strip()
                    sub_start_idx = idx + 1
                    break
        if not logical_expr:
            logical_expr = parts[2].strip() if len(parts) > 3 else "0"
            sub_start_idx = 3

        sub_items: list[tuple[str, Optional[re.Pattern[bytes]]]] = []
        valid_all = True
        for raw_sub in parts[sub_start_idx:]:
            sub_str = raw_sub.strip()
            if not sub_str:
                continue
            # Strip trailing modifiers like ::i or offset prefix Offset:Hex
            hex_part = sub_str.split("::")[0]
            if ":" in hex_part:
                hex_part = hex_part.rsplit(":", 1)[1]
            regex = compile_clamav_hex_pattern(hex_part)
            if regex is None:
                valid_all = False
                break
            sub_items.append((hex_part, regex))

        if not valid_all or not sub_items:
            out.skipped_lines += 1
            continue
        out.ldb_signatures.append(
            ClamAVLogicalSignature(
                name=name,
                target_type=target_type,
                logical_expr=logical_expr,
                subsignatures=tuple(sub_items),
            )
        )
    return out


class ClamAVSignatureImporter:
    """Safely imports ClamAV database files (.hdb, .hsb, .ndb, .ldb, .fp, .cvd/.cld)."""

    def load_file(
        self,
        path: Path,
        sig_set: Optional[ClamAVSignatureSet] = None,
    ) -> ClamAVSignatureSet:
        out = sig_set or ClamAVSignatureSet()
        ext = path.suffix.lower()
        if ext in (".cvd", ".cld"):
            return self.load_cvd(path, out)
        text = path.read_text(encoding="utf-8", errors="replace").splitlines()
        if ext in (".hdb", ".hsb", ".mdb", ".msb"):
            return parse_clamav_hdb_hsb_lines(text, out)
        if ext == ".fp":
            return parse_clamav_hdb_hsb_lines(text, out, is_fp=True)
        if ext == ".ndb":
            return parse_clamav_ndb_lines(text, out)
        if ext == ".ldb":
            return parse_clamav_ldb_lines(text, out)
        raise ValueError(f"Unsupported ClamAV database extension: {path.suffix}")

    def load_cvd(
        self,
        cvd_path: Path,
        sig_set: Optional[ClamAVSignatureSet] = None,
    ) -> ClamAVSignatureSet:
        out = sig_set or ClamAVSignatureSet()
        raw = cvd_path.read_bytes()
        if len(raw) <= _CVD_HEADER_SIZE or not raw.startswith(b"ClamAV-VDB:"):
            raise ValueError(f"Invalid ClamAV CVD/CLD header in {cvd_path}")

        header_str = raw[:_CVD_HEADER_SIZE].rstrip(b"\x00 ").decode("ascii", errors="replace")
        header_fields = header_str.split(":")
        if len(header_fields) >= 3 and header_fields[2].strip():
            out.version = header_fields[2].strip()

        payload = raw[_CVD_HEADER_SIZE:]
        with gzip.GzipFile(fileobj=io.BytesIO(payload)) as gz:
            tar_bytes = gz.read(_MAX_CVD_MEMBER_BYTES + 1)
        if len(tar_bytes) > _MAX_CVD_MEMBER_BYTES:
            raise ValueError("CVD inner payload exceeds safety limit.")

        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            members = [m for m in tf.getmembers() if m.isfile()][:_MAX_CVD_MEMBERS]
            for member in members:
                if member.size > _MAX_CVD_MEMBER_BYTES:
                    continue
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                content = extracted.read(_MAX_CVD_MEMBER_BYTES).decode("utf-8", errors="replace").splitlines()
                lower_name = member.name.lower()
                if lower_name.endswith((".hdb", ".hsb", ".mdb", ".msb")):
                    parse_clamav_hdb_hsb_lines(content, out)
                elif lower_name.endswith(".fp"):
                    parse_clamav_hdb_hsb_lines(content, out, is_fp=True)
                elif lower_name.endswith(".ndb"):
                    parse_clamav_ndb_hsb_dispatch(content, lower_name, out)
                elif lower_name.endswith(".ldb"):
                    parse_clamav_ldb_lines(content, out)
        return out

    def import_sha256_to_store(
        self,
        sig_set: ClamAVSignatureSet,
        store: DefinitionStore,
        *,
        source: str = "ClamAV VDB",
    ) -> dict[str, int]:
        """Validate & upsert SHA-256 signatures from a ClamAVSignatureSet into DefinitionStore."""
        imported = 0
        skipped = 0
        added_at = datetime.now(timezone.utc).isoformat()
        target_version = store.version
        for digest, rec in sig_set.sha256_hashes.items():
            if digest in sig_set.false_positives:
                skipped += 1
                continue
            try:
                validate_definition_entry(
                    {
                        "sha256": digest,
                        "category": "malware",
                        "family": rec.name,
                        "source": source,
                        "identifier": rec.name,
                        "version": target_version,
                        "added_at": added_at,
                        "review_status": "verified",
                        "confidence": "high",
                        "validation_tier": "upstream_feed",
                    }
                )
                store.add_sha256_definition(
                    {
                        "sha256": digest,
                        "category": "malware",
                        "family": rec.name,
                        "source": source,
                        "identifier": rec.name,
                        "version": target_version,
                        "added_at": added_at,
                        "review_status": "verified",
                        "confidence": "high",
                        "validation_tier": "upstream_feed",
                    }
                )
                imported += 1
            except ValidationError:
                skipped += 1
        return {"imported_sha256": imported, "skipped": skipped}


def parse_clamav_ndb_hsb_dispatch(
    lines: list[str], filename: str, sig_set: ClamAVSignatureSet
) -> None:
    if filename.endswith(".ndb"):
        parse_clamav_ndb_lines(lines, sig_set)
    else:
        parse_clamav_hdb_hsb_lines(lines, sig_set)
