#!/usr/bin/env python3
"""Orchestrate asset generation, Nuitka build, Inno Setup installer, and SHA-256 sums."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess  # nosec B404
import sys
from typing import Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.build_nuitka import (  # noqa: E402
    APP_VERSION,
    detect_platform,
    resolve_targets,
    run_build,
)

DEFAULT_ISS_PATH = REPO_ROOT / "packaging" / "installer" / "sentinel_setup.iss"


def locate_iscc(explicit_path: str | None = None) -> Path | None:
    if explicit_path:
        candidate = Path(explicit_path).expanduser().resolve()
        return candidate if candidate.is_file() else None

    for env_key in ("ISCC_PATH", "INNO_SETUP_ISCC"):
        val = os.environ.get(env_key, "").strip()
        if val:
            candidate = Path(val).expanduser().resolve()
            if candidate.is_file():
                return candidate

    found = shutil.which("ISCC") or shutil.which("iscc") or shutil.which("ISCC.exe")
    if found:
        return Path(found).resolve()

    if sys.platform.startswith("win"):
        for base in (
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("LOCALAPPDATA", ""),
        ):
            if not base:
                continue
            for rel in (
                Path(base) / "Inno Setup 6" / "ISCC.exe",
                Path(base) / "Programs" / "Inno Setup 6" / "ISCC.exe",
            ):
                if rel.is_file():
                    return rel
    return None


def build_iscc_command(
    iscc_exe: Path | str,
    *,
    iss_path: Path = DEFAULT_ISS_PATH,
    version: str = APP_VERSION,
    source_dir: Path,
    output_dir: Path,
    icon_file: Path = REPO_ROOT / "assets" / "icons" / "sentinel.ico",
    license_file: Path = REPO_ROOT / "packaging" / "installer" / "EULA.txt",
) -> list[str]:
    return [
        str(iscc_exe),
        f"/DMyAppVersion={version}",
        f"/DSourceDir={source_dir.resolve()}",
        f"/DOutputDir={output_dir.resolve()}",
        f"/DIconFile={icon_file.resolve()}",
        f"/DLicenseFile={license_file.resolve()}",
        str(iss_path.resolve()),
    ]


def write_sha256_manifest(directory: Path, output_file: Path | None = None) -> Path:
    manifest = output_file or (directory / "SHA256SUMS.txt")
    lines: list[str] = []
    for item in sorted(directory.iterdir()):
        if not item.is_file() or item.name == manifest.name:
            continue
        digest = hashlib.sha256()
        with item.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {item.name}")
    manifest.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return manifest


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build Sentinel Nuitka bundle and Inno Setup installer.")
    parser.add_argument(
        "--targets",
        default="all",
        help="Nuitka targets to package (default: all -> gui,cli,service).",
    )
    parser.add_argument(
        "--nuitka-dir",
        default=str(REPO_ROOT / "dist" / "nuitka"),
        help="Nuitka build output root.",
    )
    parser.add_argument(
        "--stage-dir",
        default=str(REPO_ROOT / "dist" / "installer_staging"),
        help="Unified staging directory consumed by Inno Setup.",
    )
    parser.add_argument(
        "--output-dir",
        default=str(REPO_ROOT / "dist" / "installer"),
        help="Directory where the Inno Setup installer EXE is written.",
    )
    parser.add_argument(
        "--iss-path",
        default=str(DEFAULT_ISS_PATH),
        help="Path to sentinel_setup.iss.",
    )
    parser.add_argument(
        "--iscc-path",
        default=None,
        help="Explicit path to ISCC.exe.",
    )
    parser.add_argument(
        "--version",
        default=APP_VERSION,
        help=f"Installer version label (default: {APP_VERSION}).",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=None,
        help="Parallel C compile jobs passed to Nuitka.",
    )
    parser.add_argument(
        "--compiler",
        default="auto",
        choices=["auto", "msvc", "mingw64"],
        help="Windows C compiler choice passed to Nuitka.",
    )
    parser.add_argument(
        "--skip-assets",
        action="store_true",
        help="Skip running asset_generator.py before compiling.",
    )
    parser.add_argument(
        "--skip-nuitka",
        action="store_true",
        help="Skip Nuitka build and use existing staging directory.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned Nuitka and ISCC commands without executing them.",
    )
    parser.add_argument(
        "--native-service-bin",
        default=None,
        help="Optional prebuilt native SentinelService.exe path to stage.",
    )
    parser.add_argument(
        "--driver-package-dir",
        default=None,
        help="Optional prebuilt WDK driver package folder to stage under driver_lab/package.",
    )
    parser.add_argument(
        "--wfp-package-dir",
        default=None,
        help="Optional prebuilt WDK WFP driver package folder to stage under driver_lab/wfp/package.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    platform_name = detect_platform("windows" if args.dry_run and not sys.platform.startswith("win") else None)
    stage_dir = Path(args.stage_dir)
    output_dir = Path(args.output_dir)
    iss_path = Path(args.iss_path)

    if not iss_path.is_file():
        raise FileNotFoundError(f"Inno Setup script not found: {iss_path}")

    if not args.skip_assets:
        asset_cmd = [sys.executable, str(REPO_ROOT / "asset_generator.py")]
        print("[installer] assets:", " ".join(asset_cmd))
        if not args.dry_run:
            env = os.environ.copy()
            env.setdefault("QT_QPA_PLATFORM", "offscreen")
            subprocess.run(asset_cmd, cwd=REPO_ROOT, env=env, check=True, shell=False)  # nosec B603

    if not args.skip_nuitka:
        native_service_bin = Path(args.native_service_bin) if args.native_service_bin else None
        driver_package_dir = Path(args.driver_package_dir) if args.driver_package_dir else None
        wfp_package_dir = Path(args.wfp_package_dir) if args.wfp_package_dir else None
        run_build(
            targets=resolve_targets(args.targets),
            platform_name=platform_name,
            mode="auto",
            output_dir=Path(args.nuitka_dir),
            stage_dir=stage_dir,
            dry_run=args.dry_run,
            jobs=args.jobs,
            compiler=args.compiler,
            skip_assets_check=args.dry_run,
            native_service_bin=native_service_bin,
            driver_package_dir=driver_package_dir,
            wfp_package_dir=wfp_package_dir,
            repo_root=REPO_ROOT,
        )

    iscc = locate_iscc(args.iscc_path)
    if iscc is None:
        if args.dry_run:
            iscc = Path("ISCC.exe")
        else:
            raise FileNotFoundError(
                "Inno Setup compiler (ISCC.exe) not found. Install Inno Setup 6 or pass --iscc-path."
            )

    iscc_cmd = build_iscc_command(
        iscc,
        iss_path=iss_path,
        version=args.version,
        source_dir=stage_dir,
        output_dir=output_dir,
    )
    print("[installer] iscc:", " ".join(iscc_cmd))
    if not args.dry_run:
        output_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(iscc_cmd, cwd=REPO_ROOT, check=True, shell=False)  # nosec B603
        manifest = write_sha256_manifest(output_dir)
        print(f"[installer] Wrote checksums: {manifest}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
