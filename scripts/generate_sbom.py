"""Generate a CycloneDX 1.5 JSON SBOM and run dependency/license supply-chain checks."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from sentinel.version import __version__  # noqa: E402

_REQ_NAME_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(.*)$")


def parse_requirement_file(req_path: Path, scope: str) -> list[dict[str, str]]:
    """Parse pip requirement entries from a requirements file while checking URL/pinning hygiene."""
    entries: list[dict[str, str]] = []
    if not req_path.exists():
        return entries

    for lineno, raw in enumerate(req_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        if "git+http://" in line.lower() or "http://" in line.lower():
            raise ValueError(f"{req_path.name}:{lineno} uses insecure plaintext URL: {line}")

        spec_part, _, marker = line.partition(";")
        spec_part = spec_part.strip()
        m = _REQ_NAME_RE.match(spec_part)
        if not m:
            raise ValueError(f"{req_path.name}:{lineno} could not parse requirement: {line}")
        name = m.group(1).strip()
        constraint = m.group(2).strip()
        if constraint in ("*", "==*"):
            raise ValueError(f"{req_path.name}:{lineno} uses forbidden wildcard version constraint")
        entries.append(
            {
                "name": name,
                "constraint": constraint or "unspecified",
                "marker": marker.strip(),
                "scope": scope,
                "source_file": req_path.relative_to(PROJECT_ROOT).as_posix(),
            }
        )
    return entries


def _lookup_installed_metadata(pkg_name: str) -> tuple[str, str]:
    """Return (installed_version, license_label) from importlib.metadata when available."""
    try:
        dist = importlib.metadata.distribution(pkg_name)
    except importlib.metadata.PackageNotFoundError:
        return "", "declared"
    version = str(dist.version or "")
    meta = dist.metadata
    lic = str(meta.get("License") or "").strip()
    if not lic or lic.upper() == "UNKNOWN":
        classifiers = meta.get_all("Classifier") or []
        lic_cls = [c.split(" :: ")[-1].strip() for c in classifiers if c.startswith("License ::")]
        lic = lic_cls[0] if lic_cls else "declared"
    # Keep license summary compact
    lic = lic.splitlines()[0][:80]
    return version, lic


def build_cyclonedx_sbom(
    *,
    requirement_files: tuple[tuple[Path, str], ...] = (
        (PROJECT_ROOT / "requirements.txt", "required"),
        (PROJECT_ROOT / "packaging" / "requirements-build.txt", "optional"),
    ),
) -> dict[str, Any]:
    """Build a CycloneDX 1.5 JSON SBOM covering application, engine, and dependencies."""
    declared: list[dict[str, str]] = []
    for path, scope in requirement_files:
        declared.extend(parse_requirement_file(path, scope))

    components: list[dict[str, Any]] = []
    for item in declared:
        installed_ver, lic_label = _lookup_installed_metadata(item["name"])
        comp_version = installed_ver or item["constraint"]
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": f"pkg:pypi/{item['name'].lower()}@{comp_version}",
            "name": item["name"],
            "version": comp_version,
            "scope": item["scope"],
            "properties": [
                {"name": "sentinel:constraint", "value": item["constraint"]},
                {"name": "sentinel:source_file", "value": item["source_file"]},
                {"name": "sentinel:license", "value": lic_label},
            ],
        }
        if item["marker"]:
            comp["properties"].append({"name": "sentinel:marker", "value": item["marker"]})
        if installed_ver:
            comp["purl"] = f"pkg:pypi/{item['name'].lower()}@{installed_ver}"
        if lic_label and lic_label != "declared":
            comp["licenses"] = [{"license": {"name": lic_label}}]
        components.append(comp)

    sig_path = PROJECT_ROOT / "data" / "signatures.json"
    if sig_path.exists():
        h = hashlib.sha256()
        with sig_path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        sig_sha = h.hexdigest()
        with sig_path.open("r", encoding="utf-8") as fh:
            sig_ver = json.load(fh).get("version", __version__)
        components.append(
            {
                "type": "data",
                "bom-ref": f"sentinel:definitions@{sig_ver}",
                "name": "sentinel-baseline-definitions",
                "version": str(sig_ver),
                "hashes": [{"alg": "SHA-256", "content": sig_sha}],
                "licenses": [{"license": {"id": "GPL-3.0-or-later"}}],
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "bom-ref": f"sentinel-security-suite@{__version__}",
                "name": "Sentinel Security Suite",
                "version": __version__,
                "licenses": [{"license": {"id": "GPL-3.0-or-later"}}],
            },
        },
        "components": components,
    }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_checksum_manifest(
    *,
    sbom_path: Path,
    extra_paths: tuple[Path, ...] = (
        PROJECT_ROOT / "data" / "signatures.json",
        PROJECT_ROOT / "protocol" / "driver_messages.schema.json",
        PROJECT_ROOT / "protocol" / "policy.schema.json",
        PROJECT_ROOT / "native" / "sentinel_minifilter" / "package" / "sentinel_minifilter.inf.in",
    ),
) -> dict[str, Any]:
    """Build a deterministic SHA-256 checksum manifest for release inputs and SBOM."""
    entries: list[dict[str, Any]] = []
    targets = [sbom_path, *extra_paths]
    for path in targets:
        if not path.is_file():
            continue
        try:
            rel = path.resolve().relative_to(PROJECT_ROOT).as_posix()
        except ValueError:
            rel = path.name
        entries.append(
            {
                "path": rel,
                "size_bytes": path.stat().st_size,
                "sha256": _sha256_file(path),
            }
        )
    entries.sort(key=lambda item: str(item["path"]))
    return {
        "schema_version": "1.0.0",
        "app_version": __version__,
        "algorithm": "sha256",
        "artifacts": entries,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default=str(PROJECT_ROOT / "sbom-cyclonedx.json"),
        help="Destination path for CycloneDX 1.5 JSON SBOM.",
    )
    parser.add_argument(
        "--checksums",
        default="",
        help="Optional destination path for deterministic SHA-256 checksum manifest JSON.",
    )
    args = parser.parse_args(argv)

    sbom = build_cyclonedx_sbom()
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(
        f"Generated CycloneDX {sbom['specVersion']} SBOM at {out_path} "
        f"({len(sbom['components'])} components, app v{__version__})"
    )
    if args.checksums:
        chk_path = Path(args.checksums)
        chk_path.parent.mkdir(parents=True, exist_ok=True)
        manifest = generate_checksum_manifest(sbom_path=out_path)
        chk_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(
            f"Generated SHA-256 checksum manifest at {chk_path} "
            f"({len(manifest['artifacts'])} artifacts)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

