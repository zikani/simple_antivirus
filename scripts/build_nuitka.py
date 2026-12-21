#!/usr/bin/env python3
"""Nuitka build driver and installer payload staging for Sentinel Security Suite."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess  # nosec B404
import sys
from typing import Iterable, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent


def _read_app_version() -> str:
    version_file = REPO_ROOT / "sentinel" / "version.py"
    text = version_file.read_text(encoding="utf-8")
    match = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', text)
    if not match:
        raise RuntimeError(f"Could not determine __version__ from {version_file}")
    return match.group(1)


APP_VERSION = _read_app_version()
COMPANY_NAME = "Sentinel Security"
PRODUCT_NAME = "Sentinel Security Suite"


def detect_platform(explicit: str | None = None) -> str:
    if explicit:
        norm = explicit.strip().lower()
        if norm in {"windows", "win32", "win"}:
            return "windows"
        if norm in {"linux"}:
            return "linux"
        if norm in {"darwin", "macos", "mac"}:
            return "darwin"
        raise ValueError(f"Unsupported platform: {explicit!r}")
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "darwin"
    return "linux"


def parse_numeric_version(version: str) -> str:
    """Convert semver like '1.2.3-rc1' into 4-part Windows PE version '1.2.3.0'."""
    core = version.split("-", 1)[0].split("+", 1)[0]
    parts = [int(p) for p in re.findall(r"\d+", core)[:4]]
    while len(parts) < 4:
        parts.append(0)
    return ".".join(str(p) for p in parts[:4])


@dataclass(frozen=True)
class BuildTarget:
    key: str
    entrypoint: str
    output_stem: str
    description: str
    gui: bool = False
    include_qt: bool = True
    default_mode: str = "standalone"


TARGETS: dict[str, BuildTarget] = {
    "gui": BuildTarget(
        key="gui",
        entrypoint="main.py",
        output_stem="Sentinel",
        description="Sentinel Desktop Antivirus & Real-Time Protection",
        gui=True,
        include_qt=True,
        default_mode="standalone",
    ),
    "cli": BuildTarget(
        key="cli",
        entrypoint="sentinel/cli/__main__.py",
        output_stem="sentinel-cli",
        description="Sentinel Headless Scanner CLI",
        gui=False,
        include_qt=False,
        default_mode="onefile",
    ),
    "service": BuildTarget(
        key="service",
        entrypoint="sentinel/service/__main__.py",
        output_stem="sentinel-service",
        description="Sentinel Local API Service Daemon",
        gui=False,
        include_qt=False,
        default_mode="onefile",
    ),
}


@dataclass(frozen=True)
class NuitkaBuildConfig:
    target: BuildTarget
    platform_name: str
    mode: str  # "standalone" or "onefile"
    output_dir: Path
    version: str = APP_VERSION
    python_executable: str = sys.executable
    repo_root: Path = REPO_ROOT
    jobs: int | None = None
    compiler: str = "auto"  # "auto", "msvc", "mingw64"
    enable_lto: bool = False

    @property
    def binary_name(self) -> str:
        if self.platform_name == "windows":
            return f"{self.target.output_stem}.exe"
        if self.target.key == "gui" and self.platform_name == "linux":
            return "sentinel"
        return self.target.output_stem

    @property
    def dist_dir(self) -> Path:
        stem = Path(self.target.entrypoint).stem
        return self.output_dir / f"{stem}.dist"

    @property
    def expected_binary_path(self) -> Path:
        if self.mode == "onefile":
            return self.output_dir / self.binary_name
        return self.dist_dir / self.binary_name


def resolve_mode(target: BuildTarget, requested_mode: str) -> str:
    norm = requested_mode.strip().lower()
    if norm == "auto":
        return target.default_mode
    if norm in {"standalone", "onefile"}:
        return norm
    raise ValueError(f"Unsupported Nuitka mode: {requested_mode!r}")


def build_nuitka_command(cfg: NuitkaBuildConfig) -> list[str]:
    mode = resolve_mode(cfg.target, cfg.mode)
    numeric_ver = parse_numeric_version(cfg.version)
    cmd: list[str] = [
        cfg.python_executable,
        "-m",
        "nuitka",
        f"--mode={mode}",
        "--assume-yes-for-downloads",
        f"--output-dir={cfg.output_dir}",
        f"--output-filename={cfg.binary_name}",
        "--include-package=sentinel",
        "--include-module=yara",
        f"--include-data-dir={cfg.repo_root / 'config'}=config",
        f"--include-data-dir={cfg.repo_root / 'data'}=data",
        "--nofollow-import-to=pytest",
        "--nofollow-import-to=tests",
    ]

    if cfg.target.include_qt:
        cmd.append("--enable-plugin=pyqt6")
        cmd.append(f"--include-data-dir={cfg.repo_root / 'assets'}=assets")
    else:
        cmd.append("--nofollow-import-to=PyQt6")

    if cfg.jobs and cfg.jobs > 0:
        cmd.append(f"--jobs={cfg.jobs}")

    if cfg.enable_lto:
        cmd.append("--lto=yes")
    else:
        cmd.append("--lto=no")

    if cfg.platform_name == "windows":
        if cfg.compiler == "msvc":
            cmd.append("--msvc=latest")
        elif cfg.compiler == "mingw64":
            cmd.append("--mingw64")

        if cfg.target.gui:
            cmd.append("--windows-console-mode=disable")
        else:
            cmd.append("--windows-console-mode=force")

        ico_path = cfg.repo_root / "assets" / "icons" / "sentinel.ico"
        cmd.append(f"--windows-icon-from-ico={ico_path}")
        cmd.extend(
            [
                f"--windows-company-name={COMPANY_NAME}",
                f"--windows-product-name={PRODUCT_NAME}",
                f"--windows-file-version={numeric_ver}",
                f"--windows-product-version={numeric_ver}",
                f"--windows-file-description={cfg.target.description}",
            ]
        )

    cmd.append(str(cfg.repo_root / cfg.target.entrypoint))
    return cmd


def validate_build_prerequisites(
    repo_root: Path,
    platform_name: str,
    check_assets: bool = True,
) -> list[str]:
    missing: list[str] = []
    for rel in ("main.py", "config/default_config.json", "data/signatures.json"):
        if not (repo_root / rel).exists():
            missing.append(rel)
    if check_assets:
        for rel in ("assets/manifest.json", "assets/icons_loader.py"):
            if not (repo_root / rel).exists():
                missing.append(rel)
        if platform_name == "windows" and not (repo_root / "assets" / "icons" / "sentinel.ico").exists():
            missing.append("assets/icons/sentinel.ico")
    return missing


def stage_installer_payload(
    built_configs: Sequence[NuitkaBuildConfig],
    stage_dir: Path,
    repo_root: Path = REPO_ROOT,
    *,
    native_service_bin: Path | None = None,
    driver_package_dir: Path | None = None,
    wfp_package_dir: Path | None = None,
) -> Path:
    """Assemble clean installer staging directory from Nuitka target outputs."""
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    gui_cfg = next((c for c in built_configs if c.target.key == "gui"), None)
    if gui_cfg is not None:
        if gui_cfg.mode == "standalone":
            if not gui_cfg.dist_dir.is_dir():
                raise FileNotFoundError(f"Expected Nuitka standalone dir missing: {gui_cfg.dist_dir}")
            shutil.copytree(gui_cfg.dist_dir, stage_dir, dirs_exist_ok=True)
        else:
            if not gui_cfg.expected_binary_path.is_file():
                raise FileNotFoundError(f"Expected GUI binary missing: {gui_cfg.expected_binary_path}")
            shutil.copy2(gui_cfg.expected_binary_path, stage_dir / gui_cfg.binary_name)

    for cfg in built_configs:
        if cfg.target.key == "gui":
            continue
        if cfg.mode == "onefile":
            if not cfg.expected_binary_path.is_file():
                raise FileNotFoundError(f"Expected binary missing: {cfg.expected_binary_path}")
            shutil.copy2(cfg.expected_binary_path, stage_dir / cfg.binary_name)
        else:
            sub_dir = stage_dir / cfg.target.output_stem
            shutil.copytree(cfg.dist_dir, sub_dir, dirs_exist_ok=True)

    # Guarantee complete external resource directories exist alongside staged executables
    for folder in ("config", "data", "assets"):
        src = repo_root / folder
        dst = stage_dir / folder
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True)

    for extra_file in ("README.md", "LICENSE", "NOTICE"):
        src = repo_root / extra_file
        if src.is_file():
            shutil.copy2(src, stage_dir / extra_file)

    eula = repo_root / "packaging" / "installer" / "EULA.txt"
    if eula.is_file():
        shutil.copy2(eula, stage_dir / "LICENSE.txt")

    docs_src = repo_root / "docs"
    if docs_src.is_dir():
        shutil.copytree(docs_src, stage_dir / "docs", dirs_exist_ok=True)

<<<<<<< HEAD
    native_kernel = repo_root / "dist" / "native_kernel"
    if native_kernel.is_dir():
        shutil.copytree(native_kernel, stage_dir / "kernel", dirs_exist_ok=True)
    kernel_dir = stage_dir / "kernel"
    kernel_dir.mkdir(parents=True, exist_ok=True)
    if not any(p.is_file() for p in kernel_dir.iterdir()):
        (kernel_dir / "README.txt").write_text(
            "Native Windows kernel components are produced by scripts/build_native_kernel.py on a WDK-enabled Windows builder.\n",
            encoding="utf-8",
        )
=======
    svc_candidate = native_service_bin
    if svc_candidate is None:
        default_svc = repo_root / "build_svc" / "Release" / "SentinelService.exe"
        if default_svc.is_file():
            svc_candidate = default_svc
    if svc_candidate is not None and Path(svc_candidate).is_file():
        shutil.copy2(svc_candidate, stage_dir / "SentinelService.exe")

    mf_pkg_src = repo_root / "native" / "sentinel_minifilter" / "package"
    if mf_pkg_src.is_dir():
        driver_lab_dir = stage_dir / "driver_lab"
        driver_lab_dir.mkdir(parents=True, exist_ok=True)
        for rel_name in (
            "sentinel_minifilter.inf.in",
            "sign_and_stage_test_driver.ps1",
            "lab_vm_verify.ps1",
        ):
            src_helper = mf_pkg_src / rel_name
            if src_helper.is_file():
                shutil.copy2(src_helper, driver_lab_dir / rel_name)

        pkg_candidate = driver_package_dir
        if pkg_candidate is None:
            default_pkg = repo_root / "native" / "sentinel_minifilter" / "out" / "x64" / "Release" / "package"
            if default_pkg.is_dir():
                pkg_candidate = default_pkg
        if pkg_candidate is not None and Path(pkg_candidate).is_dir():
            shutil.copytree(pkg_candidate, driver_lab_dir / "package", dirs_exist_ok=True)

    wfp_pkg_src = repo_root / "native" / "sentinel_wfp" / "package"
    if wfp_pkg_src.is_dir():
        wfp_lab_dir = stage_dir / "driver_lab" / "wfp"
        wfp_lab_dir.mkdir(parents=True, exist_ok=True)
        for rel_name in (
            "sentinel_wfp.inf.in",
            "sign_and_stage_wfp_driver.ps1",
            "wfp_lab_verify.ps1",
        ):
            src_helper = wfp_pkg_src / rel_name
            if src_helper.is_file():
                shutil.copy2(src_helper, wfp_lab_dir / rel_name)

        wfp_candidate = wfp_package_dir
        if wfp_candidate is None:
            default_wfp = repo_root / "native" / "sentinel_wfp" / "out" / "x64" / "Release" / "package"
            if default_wfp.is_dir():
                wfp_candidate = default_wfp
        if wfp_candidate is not None and Path(wfp_candidate).is_dir():
            shutil.copytree(wfp_candidate, wfp_lab_dir / "package", dirs_exist_ok=True)
>>>>>>> a32b8baea47474d91d9a4a947bf06758d5cb1c9c

    return stage_dir


def resolve_targets(raw_targets: str) -> list[BuildTarget]:
    if raw_targets.strip().lower() == "all":
        return [TARGETS["gui"], TARGETS["cli"], TARGETS["service"]]
    selected: list[BuildTarget] = []
    for item in raw_targets.split(","):
        key = item.strip().lower()
        if not key:
            continue
        if key not in TARGETS:
            raise ValueError(f"Unknown target {key!r}. Valid options: all, {', '.join(TARGETS)}")
        if TARGETS[key] not in selected:
            selected.append(TARGETS[key])
    if not selected:
        raise ValueError("No valid build targets selected.")
    return selected


def run_build(
    targets: Iterable[BuildTarget],
    platform_name: str,
    mode: str,
    output_dir: Path,
    *,
    stage_dir: Path | None = None,
    dry_run: bool = False,
    jobs: int | None = None,
    compiler: str = "auto",
    enable_lto: bool = False,
    skip_assets_check: bool = False,
    native_service_bin: Path | None = None,
    driver_package_dir: Path | None = None,
    wfp_package_dir: Path | None = None,
    repo_root: Path = REPO_ROOT,
) -> list[NuitkaBuildConfig]:
    missing = validate_build_prerequisites(
        repo_root=repo_root,
        platform_name=platform_name,
        check_assets=not skip_assets_check,
    )
    if missing:
        raise FileNotFoundError(
            "Missing build prerequisites: "
            + ", ".join(missing)
            + ". Run `python asset_generator.py` first if assets/icons are missing."
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    configs: list[NuitkaBuildConfig] = []

    for target in targets:
        target_mode = resolve_mode(target, mode)
        target_out = output_dir / target.key
        cfg = NuitkaBuildConfig(
            target=target,
            platform_name=platform_name,
            mode=target_mode,
            output_dir=target_out,
            repo_root=repo_root,
            jobs=jobs,
            compiler=compiler,
            enable_lto=enable_lto,
        )
        cmd = build_nuitka_command(cfg)
        print(f"[nuitka] target={target.key} mode={target_mode} output={cfg.expected_binary_path}")
        print("[nuitka] cmd:", " ".join(cmd))
        if not dry_run:
            target_out.mkdir(parents=True, exist_ok=True)
            env = os.environ.copy()
            env.setdefault("QT_QPA_PLATFORM", "offscreen")
            subprocess.run(cmd, cwd=repo_root, env=env, check=True, shell=False)  # nosec B603
            if not cfg.expected_binary_path.exists():
                raise FileNotFoundError(f"Expected Nuitka output missing: {cfg.expected_binary_path}")
        configs.append(cfg)

    if stage_dir is not None and not dry_run:
        staged = stage_installer_payload(
            configs,
            stage_dir=stage_dir,
            repo_root=repo_root,
            native_service_bin=native_service_bin,
            driver_package_dir=driver_package_dir,
            wfp_package_dir=wfp_package_dir,
        )
        print(f"[nuitka] Staged installer payload at {staged}")

    return configs


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build Sentinel executables with Nuitka.")
    parser.add_argument(
        "--targets",
        default="all",
        help="Comma-separated targets: gui, cli, service, or 'all' (default: all).",
    )
    parser.add_argument(
        "--mode",
        default="auto",
        choices=["auto", "standalone", "onefile"],
        help="Nuitka mode ('auto' uses standalone for GUI and onefile for CLI/service).",
    )
    parser.add_argument(
        "--platform",
        default=None,
        help="Target platform override (windows, linux, darwin). Defaults to host platform.",
    )
    parser.add_argument(
        "--output-dir",
        default=str(REPO_ROOT / "dist" / "nuitka"),
        help="Directory for Nuitka build outputs (default: dist/nuitka).",
    )
    parser.add_argument(
        "--stage-dir",
        default=None,
        help="Optional directory to assemble unified Inno Setup staging payload.",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=None,
        help="Parallel C compilation jobs passed to Nuitka (--jobs=N).",
    )
    parser.add_argument(
        "--compiler",
        default="auto",
        choices=["auto", "msvc", "mingw64"],
        help="Windows C compiler selection for Nuitka.",
    )
    parser.add_argument(
        "--lto",
        action="store_true",
        help="Enable link-time optimization (--lto=yes).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print Nuitka commands and validate inputs without running Nuitka.",
    )
    parser.add_argument(
        "--skip-assets-check",
        action="store_true",
        help="Skip generated icon/asset checks (useful during offline dry runs).",
    )
    parser.add_argument(
        "--native-service-bin",
        default=None,
        help="Optional prebuilt native SentinelService.exe path to bundle into staging.",
    )
    parser.add_argument(
        "--driver-package-dir",
        default=None,
        help="Optional prebuilt WDK driver package folder to bundle under driver_lab/package.",
    )
    parser.add_argument(
        "--wfp-package-dir",
        default=None,
        help="Optional prebuilt WDK WFP driver package folder to bundle under driver_lab/wfp/package.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    platform_name = detect_platform(args.platform)
    targets = resolve_targets(args.targets)
    stage_dir = Path(args.stage_dir) if args.stage_dir else None
    native_service_bin = Path(args.native_service_bin) if args.native_service_bin else None
    driver_package_dir = Path(args.driver_package_dir) if args.driver_package_dir else None
    wfp_package_dir = Path(args.wfp_package_dir) if args.wfp_package_dir else None
    run_build(
        targets=targets,
        platform_name=platform_name,
        mode=args.mode,
        output_dir=Path(args.output_dir),
        stage_dir=stage_dir,
        dry_run=args.dry_run,
        jobs=args.jobs,
        compiler=args.compiler,
        enable_lto=args.lto,
        skip_assets_check=args.skip_assets_check,
        native_service_bin=native_service_bin,
        driver_package_dir=driver_package_dir,
        wfp_package_dir=wfp_package_dir,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
