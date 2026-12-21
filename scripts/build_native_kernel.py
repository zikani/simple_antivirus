#!/usr/bin/env python3
"""Build and stage the native Windows kernel components for Sentinel.

Produces a versioned ``dist/native_kernel`` payload containing:
- ``SentinelService.exe`` (privileged Filter Manager / named-pipe host)
- ``sentinel_minifilter.sys`` (WDK minifilter, when the WDK toolchain is present)
- ``sentinel_minifilter.inf`` generated from the checked-in template
- optional ``sentinel_minifilter.cat`` and Authenticode signatures
"""

from __future__ import annotations

import argparse
import datetime as _dt
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVICE_SRC = REPO_ROOT / "native" / "sentinel_service"
FILTER_SRC = REPO_ROOT / "native" / "sentinel_minifilter"
DEFAULT_OUT = REPO_ROOT / "dist" / "native_kernel"
DEFAULT_ALTITUDE = "320100"


def _run(cmd: list[str], *, cwd: Path = REPO_ROOT, env: dict[str, str] | None = None) -> None:
    print("[native-kernel]", " ".join(str(c) for c in cmd))
    subprocess.run(cmd, cwd=cwd, env=env, check=True, shell=False)  # nosec B603


def _which(name: str) -> str | None:
    return shutil.which(name)


def build_service(out_dir: Path, *, config: str = "Release") -> Path:
    cmake = _which("cmake")
    if cmake is None:
        raise RuntimeError("cmake is required to build SentinelService.exe")
    build_dir = REPO_ROOT / "build_svc_native"
    _run([cmake, "-S", str(SERVICE_SRC), "-B", str(build_dir)])
    _run([cmake, "--build", str(build_dir), "--config", config])
    exe = build_dir / config / "SentinelService.exe"
    if not exe.is_file():
        exe = build_dir / "SentinelService.exe"
    if not exe.is_file():
        raise FileNotFoundError(f"SentinelService.exe not produced at {exe}")
    dest = out_dir / "SentinelService.exe"
    shutil.copy2(exe, dest)
    pdb = exe.with_suffix(".pdb")
    if pdb.is_file():
        shutil.copy2(pdb, out_dir / "SentinelService.pdb")
    return dest


def _msbuild_path() -> str | None:
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if vswhere.is_file():
        try:
            out = subprocess.check_output(  # nosec B603
                [str(vswhere), "-latest", "-requires", "Microsoft.Component.MSBuild", "-find", "MSBuild\\**\\Bin\\MSBuild.exe"],
                text=True,
            ).strip().splitlines()
            if out:
                return out[0]
        except (OSError, subprocess.CalledProcessError):
            pass
    return _which("MSBuild.exe") or _which("msbuild")


def restore_wdk_packages() -> None:
    nuget = _which("nuget")
    if nuget is None:
        nuget = shutil.which("nuget.exe")
    if nuget is None:
        raise RuntimeError("nuget is required to restore WDK/SDK packages for sentinel_minifilter")
    _run([nuget, "restore", str(FILTER_SRC / "packages.config"), f"-PackagesDirectory={FILTER_SRC / 'packages'}"])


def build_driver(out_dir: Path, *, config: str = "Release") -> tuple[Path | None, str]:
    msbuild = _msbuild_path()
    if msbuild is None:
        print("[native-kernel] MSBuild not found; skipping minifilter .sys build")
        return None, "MSBuild unavailable"
    restore_wdk_packages()
    _run(
        [
            msbuild,
            str(FILTER_SRC / "sentinel_minifilter.vcxproj"),
            "/t:Rebuild",
            "/m",
            f"/p:Configuration={config}",
            "/p:Platform=x64",
            "/p:SpectreMitigation=false",
            "/p:SignMode=Off",
        ]
    )
    sys_path = FILTER_SRC / "out" / "x64" / config / "sentinel_minifilter.sys"
    if not sys_path.is_file():
        raise FileNotFoundError(f"sentinel_minifilter.sys not produced at {sys_path}")
    dest = out_dir / "sentinel_minifilter.sys"
    shutil.copy2(sys_path, dest)
    pdb = sys_path.with_suffix(".pdb")
    if pdb.is_file():
        shutil.copy2(pdb, out_dir / "sentinel_minifilter.pdb")
    return dest, "built"


def _app_version() -> str:
    version_file = REPO_ROOT / "sentinel" / "version.py"
    text = version_file.read_text(encoding="utf-8")
    match = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', text)
    if not match:
        raise RuntimeError(f"Could not determine version from {version_file}")
    return match.group(1)


def generate_inf(out_dir: Path, *, altitude: str, version: str) -> Path:
    template = (FILTER_SRC / "package" / "sentinel_minifilter.inf.in").read_text(encoding="utf-8")
    if "TBD_MICROSOFT_ASSIGNED_ALTITUDE" not in template:
        raise RuntimeError("INF template altitude marker missing")
    inf = template.replace("TBD_MICROSOFT_ASSIGNED_ALTITUDE", altitude)
    inf = re.sub(
        r"DriverVer\s*=\s*[^\r\n]+",
        f"DriverVer   = {_dt.date.today().strftime('%m/%d/%Y')},{version}.0",
        inf,
        count=1,
    )
    dest = out_dir / "sentinel_minifilter.inf"
    dest.write_text(inf, encoding="utf-8")
    return dest


def sign_files(out_dir: Path, *, signtool: str | None, cert: str | None, password_env: str, timestamp: str) -> list[str]:
    if not signtool or not cert:
        return []
    password = os.environ.get(password_env, "")
    if not password:
        raise RuntimeError(f"Signing requested but {password_env} is empty")
    signed: list[str] = []
    for name in ("SentinelService.exe", "sentinel_minifilter.sys", "sentinel_minifilter.cat"):
        target = out_dir / name
        if target.is_file():
            _run([signtool, "sign", "/f", cert, "/p", password, "/fd", "SHA256", "/tr", timestamp, "/td", "SHA256", str(target)])
            signed.append(name)
    return signed


def stage_into_installer(out_dir: Path, stage_dir: Path) -> None:
    dest = stage_dir / "kernel"
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(out_dir, dest)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Build native Sentinel Windows kernel payload.")
    p.add_argument("--out-dir", default=str(DEFAULT_OUT))
    p.add_argument("--config", default="Release", choices=["Debug", "Release"])
    p.add_argument("--altitude", default=os.environ.get("SENTINEL_MF_ALTITUDE", DEFAULT_ALTITUDE))
    p.add_argument("--version", default=_app_version())
    p.add_argument("--stage-dir", default=None, help="Optional installer staging dir; copies payload to <stage>/kernel")
    p.add_argument("--signtool", default=os.environ.get("SIGNTOOL", None))
    p.add_argument("--cert", default=os.environ.get("SENTINEL_SIGN_CERT", None))
    p.add_argument("--password-env", default="SENTINEL_SIGN_PASSWORD")
    p.add_argument("--timestamp", default="http://timestamp.digicert.com")
    p.add_argument("--skip-driver", action="store_true", help="Build only SentinelService.exe + INF")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if sys.platform != "win32":
        print("[native-kernel] Windows-only build; skipping", file=sys.stderr)
        return 0
    out_dir = Path(args.out_dir)
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    service_exe = build_service(out_dir, config=args.config)
    driver_status = "skipped"
    if not args.skip_driver:
        _sys_path, driver_status = build_driver(out_dir, config=args.config)
    inf = generate_inf(out_dir, altitude=args.altitude, version=args.version)
    signed = sign_files(out_dir, signtool=args.signtool, cert=args.cert, password_env=args.password_env, timestamp=args.timestamp)

    if args.stage_dir:
        stage_into_installer(out_dir, Path(args.stage_dir))

    print(f"[native-kernel] staged {out_dir}")
    print(f"[native-kernel] service={service_exe.name} driver={driver_status} inf={inf.name} signed={','.join(signed) or 'none'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
