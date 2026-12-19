"""Tests for Nuitka compilation pipeline, frozen resource paths, and Inno Setup installer/uninstall wizard."""

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from scripts import build_installer, build_nuitka
from sentinel.utils import paths


def _create_resource_tree(root: Path) -> None:
    (root / "config").mkdir(parents=True, exist_ok=True)
    (root / "data").mkdir(parents=True, exist_ok=True)
    (root / "assets" / "icons").mkdir(parents=True, exist_ok=True)
    (root / "assets" / "png" / "mint" / "64").mkdir(parents=True, exist_ok=True)
    (root / "config" / "default_config.json").write_text("{}", encoding="utf-8")
    (root / "data" / "signatures.json").write_text("{}", encoding="utf-8")
    (root / "assets" / "manifest.json").write_text("{}", encoding="utf-8")
    (root / "assets" / "icons_loader.py").write_text("", encoding="utf-8")
    (root / "assets" / "icons" / "sentinel.ico").write_bytes(b"\x00\x00\x01\x00")
    (root / "assets" / "png" / "mint" / "64" / "shield_check.png").write_bytes(b"PNG")


def test_frozen_resource_resolution_for_nuitka(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bundle_dir = tmp_path / "SentinelDist"
    _create_resource_tree(bundle_dir)
    fake_exe = bundle_dir / "Sentinel.exe"
    fake_exe.write_bytes(b"MZ")

    monkeypatch.delenv("SENTINEL_RESOURCE_ROOT", raising=False)
    monkeypatch.setitem(paths.__dict__, "__compiled__", SimpleNamespace(containing_dir=str(bundle_dir)))
    monkeypatch.setattr(paths.sys, "executable", str(fake_exe))

    assert paths.is_frozen() is True
    assert paths.project_root() == bundle_dir.resolve()
    assert paths.assets_dir() == (bundle_dir / "assets").resolve()
    assert paths.signatures_path() == (bundle_dir / "data" / "signatures.json").resolve()
    assert paths.default_config_path() == (bundle_dir / "config" / "default_config.json").resolve()


def test_resource_root_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    custom_root = tmp_path / "custom_bundle"
    _create_resource_tree(custom_root)
    monkeypatch.setenv("SENTINEL_RESOURCE_ROOT", str(custom_root))

    assert paths.project_root() == custom_root.resolve()
    assert paths.assets_dir() == (custom_root / "assets").resolve()


def test_parse_numeric_version_and_targets() -> None:
    assert build_nuitka.parse_numeric_version("1.0.0") == "1.0.0.0"
    assert build_nuitka.parse_numeric_version("2.4.11-rc2") == "2.4.11.0"
    targets = build_nuitka.resolve_targets("all")
    assert [t.key for t in targets] == ["gui", "cli", "service"]


def test_build_nuitka_commands_windows(tmp_path: Path) -> None:
    gui_cfg = build_nuitka.NuitkaBuildConfig(
        target=build_nuitka.TARGETS["gui"],
        platform_name="windows",
        mode="standalone",
        output_dir=tmp_path / "gui",
        version="1.2.3",
    )
    gui_cmd = build_nuitka.build_nuitka_command(gui_cfg)
    assert "--mode=standalone" in gui_cmd
    assert "--enable-plugin=pyqt6" in gui_cmd
    assert "--windows-console-mode=disable" in gui_cmd
    assert "--output-filename=Sentinel.exe" in gui_cmd
    assert "--include-package=sentinel" in gui_cmd
    assert "--include-module=yara" in gui_cmd
    assert any(arg.startswith("--windows-icon-from-ico=") and arg.endswith("sentinel.ico") for arg in gui_cmd)
    assert "--windows-file-version=1.2.3.0" in gui_cmd
    assert gui_cmd[-1].endswith("main.py")

    cli_cfg = build_nuitka.NuitkaBuildConfig(
        target=build_nuitka.TARGETS["cli"],
        platform_name="windows",
        mode="onefile",
        output_dir=tmp_path / "cli",
        version="1.2.3",
    )
    cli_cmd = build_nuitka.build_nuitka_command(cli_cfg)
    assert "--mode=onefile" in cli_cmd
    assert "--nofollow-import-to=PyQt6" in cli_cmd
    assert "--windows-console-mode=force" in cli_cmd
    assert "--output-filename=sentinel-cli.exe" in cli_cmd


def test_stage_installer_payload_assembles_expected_layout(tmp_path: Path) -> None:
    fake_repo = tmp_path / "repo"
    _create_resource_tree(fake_repo)
    (fake_repo / "README.md").write_text("# Sentinel", encoding="utf-8")
    (fake_repo / "docs").mkdir(parents=True, exist_ok=True)
    (fake_repo / "docs" / "INSTALLATION.md").write_text("# Install", encoding="utf-8")
    (fake_repo / "packaging" / "installer").mkdir(parents=True, exist_ok=True)
    (fake_repo / "packaging" / "installer" / "EULA.txt").write_text("GPL-3.0", encoding="utf-8")

    out_root = tmp_path / "nuitka"
    gui_cfg = build_nuitka.NuitkaBuildConfig(
        target=build_nuitka.TARGETS["gui"],
        platform_name="windows",
        mode="standalone",
        output_dir=out_root / "gui",
        repo_root=fake_repo,
    )
    cli_cfg = build_nuitka.NuitkaBuildConfig(
        target=build_nuitka.TARGETS["cli"],
        platform_name="windows",
        mode="onefile",
        output_dir=out_root / "cli",
        repo_root=fake_repo,
    )
    svc_cfg = build_nuitka.NuitkaBuildConfig(
        target=build_nuitka.TARGETS["service"],
        platform_name="windows",
        mode="onefile",
        output_dir=out_root / "service",
        repo_root=fake_repo,
    )

    gui_cfg.dist_dir.mkdir(parents=True, exist_ok=True)
    (gui_cfg.dist_dir / "Sentinel.exe").write_bytes(b"MZ_GUI")
    (gui_cfg.dist_dir / "python311.dll").write_bytes(b"DLL")
    # Simulate a partial assets folder created during Nuitka bundling
    (gui_cfg.dist_dir / "assets").mkdir(parents=True, exist_ok=True)
    (gui_cfg.dist_dir / "assets" / "manifest.json").write_text("{}", encoding="utf-8")
    cli_cfg.output_dir.mkdir(parents=True, exist_ok=True)
    cli_cfg.expected_binary_path.write_bytes(b"MZ_CLI")
    svc_cfg.output_dir.mkdir(parents=True, exist_ok=True)
    svc_cfg.expected_binary_path.write_bytes(b"MZ_SVC")

    stage_dir = tmp_path / "staging"
    result_dir = build_nuitka.stage_installer_payload(
        [gui_cfg, cli_cfg, svc_cfg],
        stage_dir=stage_dir,
        repo_root=fake_repo,
    )

    assert (result_dir / "Sentinel.exe").is_file()
    assert (result_dir / "python311.dll").is_file()
    assert (result_dir / "sentinel-cli.exe").is_file()
    assert (result_dir / "sentinel-service.exe").is_file()
    assert (result_dir / "data" / "signatures.json").is_file()
    assert (result_dir / "config" / "default_config.json").is_file()
    assert (result_dir / "assets" / "icons" / "sentinel.ico").is_file()
    assert (result_dir / "assets" / "png" / "mint" / "64" / "shield_check.png").is_file()
    assert (result_dir / "LICENSE.txt").is_file()
    assert (result_dir / "docs" / "INSTALLATION.md").is_file()

    # Verify LICENSE, NOTICE, optional SentinelService.exe, and driver_lab staging
    (fake_repo / "LICENSE").write_text("GNU GPL v3", encoding="utf-8")
    (fake_repo / "NOTICE").write_text("MIT KicomAV attribution", encoding="utf-8")
    fake_native_svc = tmp_path / "SentinelService.exe"
    fake_native_svc.write_bytes(b"MZ_NATIVE_SVC")
    pkg_dir = fake_repo / "native" / "sentinel_minifilter" / "package"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "sentinel_minifilter.inf.in").write_text("[Version]\n", encoding="utf-8")
    (pkg_dir / "sign_and_stage_test_driver.ps1").write_text("# sign\n", encoding="utf-8")
    (pkg_dir / "lab_vm_verify.ps1").write_text("# verify\n", encoding="utf-8")
    dist_pkg = tmp_path / "drv_dist"
    dist_pkg.mkdir(parents=True, exist_ok=True)
    (dist_pkg / "sentinel_minifilter.sys").write_bytes(b"MZ_SYS")
    wfp_pkg_dir = fake_repo / "native" / "sentinel_wfp" / "package"
    wfp_pkg_dir.mkdir(parents=True, exist_ok=True)
    (wfp_pkg_dir / "sentinel_wfp.inf.in").write_text("[Version]\n", encoding="utf-8")
    (wfp_pkg_dir / "sign_and_stage_wfp_driver.ps1").write_text("# sign wfp\n", encoding="utf-8")
    (wfp_pkg_dir / "wfp_lab_verify.ps1").write_text("# verify wfp\n", encoding="utf-8")
    wfp_dist_pkg = tmp_path / "wfp_dist"
    wfp_dist_pkg.mkdir(parents=True, exist_ok=True)
    (wfp_dist_pkg / "sentinel_wfp.sys").write_bytes(b"MZ_WFP_SYS")

    result_full = build_nuitka.stage_installer_payload(
        [gui_cfg, cli_cfg, svc_cfg],
        stage_dir=tmp_path / "staging_full",
        repo_root=fake_repo,
        native_service_bin=fake_native_svc,
        driver_package_dir=dist_pkg,
        wfp_package_dir=wfp_dist_pkg,
    )
    assert (result_full / "LICENSE").is_file()
    assert (result_full / "NOTICE").is_file()
    assert (result_full / "SentinelService.exe").read_bytes() == b"MZ_NATIVE_SVC"
    assert (result_full / "driver_lab" / "sign_and_stage_test_driver.ps1").is_file()
    assert (result_full / "driver_lab" / "lab_vm_verify.ps1").is_file()
    assert (result_full / "driver_lab" / "sentinel_minifilter.inf.in").is_file()
    assert (result_full / "driver_lab" / "package" / "sentinel_minifilter.sys").read_bytes() == b"MZ_SYS"
    assert (result_full / "driver_lab" / "wfp" / "sign_and_stage_wfp_driver.ps1").is_file()
    assert (result_full / "driver_lab" / "wfp" / "wfp_lab_verify.ps1").is_file()
    assert (result_full / "driver_lab" / "wfp" / "sentinel_wfp.inf.in").is_file()
    assert (result_full / "driver_lab" / "wfp" / "package" / "sentinel_wfp.sys").read_bytes() == b"MZ_WFP_SYS"


def test_compiled_ui_icons_load_without_external_icons_loader(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, qapp: Any
) -> None:
    import sys
    from PyQt6.QtGui import QImage
    from sentinel.ui import icons as ui_icons

    install_dir = tmp_path / "InstalledSentinel"
    png_dir = install_dir / "assets" / "png" / "mint" / "64"
    icons_dir = install_dir / "assets" / "icons"
    png_dir.mkdir(parents=True, exist_ok=True)
    icons_dir.mkdir(parents=True, exist_ok=True)

    img = QImage(64, 64, QImage.Format.Format_ARGB32)
    img.fill(0xFF1FE3A8)
    assert img.save(str(png_dir / "shield_check.png"), "PNG")
    assert img.save(str(icons_dir / "sentinel_64.png"), "PNG")

    fake_exe = install_dir / "Sentinel.exe"
    fake_exe.write_bytes(b"MZ")

    monkeypatch.delenv("SENTINEL_RESOURCE_ROOT", raising=False)
    monkeypatch.setitem(sys.modules, "icons_loader", None)
    monkeypatch.setitem(paths.__dict__, "__compiled__", SimpleNamespace(containing_dir=str(install_dir)))
    monkeypatch.setattr(paths.sys, "executable", str(fake_exe))

    loaded_icon = ui_icons.get_icon("shield_check", "mint", 64)
    loaded_pix = ui_icons.get_pixmap("shield_check", "mint", 64)
    app_icon = ui_icons.load_app_icon()

    assert not loaded_icon.isNull()
    assert not loaded_pix.isNull()
    assert not app_icon.isNull()


def test_inno_setup_script_and_uninstall_wizard_contracts() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    iss_path = repo_root / "packaging" / "installer" / "sentinel_setup.iss"
    eula_path = repo_root / "packaging" / "installer" / "EULA.txt"

    assert iss_path.is_file()
    assert eula_path.is_file()
    iss_text = iss_path.read_text(encoding="utf-8")

    for section in (
        "[Setup]",
        "[Languages]",
        "[Types]",
        "[Components]",
        "[Tasks]",
        "[Files]",
        "[Icons]",
        "[Registry]",
        "[Run]",
        "[UninstallDelete]",
        "[Code]",
    ):
        assert section in iss_text, f"Missing Inno Setup section {section}"

    # Installer features & security expectations
    assert "OutputBaseFilename=SentinelAV-Setup-{#MyAppVersion}-x64" in iss_text
    assert "PrivilegesRequired=admin" in iss_text
    assert "PrivilegesRequiredOverridesAllowed=dialog" in iss_text
    assert "CloseApplications=yes" in iss_text
    assert "ChangesEnvironment=yes" in iss_text
    assert "Uninstallable=yes" in iss_text
    assert "ScanWithSentinel" in iss_text
    assert 'ValueName: "Sentinel"; ValueData: """{app}\\{#MyAppExeName}"" --tray"; Tasks: autostart' in iss_text
    # Phase 0: installer must never write protected Security Center provider keys or spoof registration
    assert "Security Center\\Provider" not in iss_text
    assert "avregistration" not in iss_text
    assert "windows register" not in iss_text
    assert "windows unregister" not in iss_text
    assert 'Source: "{#SourceDir}\\SentinelService.exe"' in iss_text
    assert 'Source: "{#SourceDir}\\driver_lab\\*"' in iss_text
    assert "skipifsourcedoesntexist" in iss_text

    # Dedicated Uninstall Wizard & quarantine preservation safety
    for symbol in (
        "function InitializeUninstall(): Boolean;",
        "function ShowUninstallWizardDialog(): Boolean;",
        "procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);",
        "procedure StopRunningSentinelProcesses();",
        "procedure CleanupUserAppData();",
        "procedure RemoveInstallDirFromPath(const DirPath: String);",
        "realtime_recovery.db",
        "core_definitions.db",
        "UninstallRemoveQuarantine := False;",
        "QuarantineCheck.Checked := False;",
        "MB_YESNO or MB_DEFBUTTON2",
    ):
        assert symbol in iss_text, f"Missing uninstall wizard element: {symbol}"


def test_build_installer_dry_run_and_checksums(tmp_path: Path) -> None:
    stage_dir = tmp_path / "stage"
    out_dir = tmp_path / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    sample = out_dir / "SentinelAV-Setup-1.0.0-x64.exe"
    sample.write_bytes(b"MZ_INSTALLER_PAYLOAD")

    manifest = build_installer.write_sha256_manifest(out_dir)
    expected_hash = hashlib.sha256(b"MZ_INSTALLER_PAYLOAD").hexdigest()
    assert manifest.read_text(encoding="utf-8").strip() == f"{expected_hash}  SentinelAV-Setup-1.0.0-x64.exe"

    exit_code = build_installer.main(
        [
            "--dry-run",
            "--skip-assets",
            "--stage-dir",
            str(stage_dir),
            "--output-dir",
            str(out_dir),
        ]
    )
    assert exit_code == 0


def _validate_workflow_file(workflow_path: Path, expected_jobs: tuple[str, ...]) -> str:
    text = workflow_path.read_text(encoding="utf-8")
    assert "\t" not in text, f"{workflow_path.name} contains illegal YAML tab indentation"
    lines = text.splitlines()
    for top_key in ("name:", "on:", "jobs:"):
        assert any(line.startswith(top_key) for line in lines), (
            f"{workflow_path.name} missing top-level key {top_key!r}"
        )
    for job_name in expected_jobs:
        assert any(line.startswith(f"  {job_name}:") for line in lines), (
            f"{workflow_path.name} missing job definition {job_name!r}"
        )

    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        yaml = None

    if yaml is not None:
        doc = yaml.safe_load(text)
        assert isinstance(doc, dict) and isinstance(doc.get("jobs"), dict)
        for job_name in expected_jobs:
            assert job_name in doc["jobs"], f"{workflow_path.name} YAML missing job {job_name!r}"

    return text


def test_readme_and_workflows_consistency() -> None:
    import json
    from sentinel.version import __version__

    assert __version__ == "1.3.3"
    repo_root = Path(__file__).resolve().parent.parent
    iss_text = (repo_root / "packaging" / "installer" / "sentinel_setup.iss").read_text(encoding="utf-8")
    assert '#define MyAppVersion "1.3.3"' in iss_text

    sig_meta = json.loads((repo_root / "data" / "signatures.json").read_text(encoding="utf-8"))
    assert sig_meta["version"] == "1.3.4"

    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    for expected in (
        "## Released Files",
        "| Platform | Package | Direct Release Asset | Checksums |",
        "Sentinel-windows-x64.exe",
        "Sentinel-windows-x64-portable.zip",
        "Sentinel-linux-x64.tar.gz",
        "SHA256SUMS.txt",
        "/releases/latest/download/",
        "/releases",
        "/issues",
        "/forks",
        "/fork",
        "/pulls",
        "/actions/workflows/ci.yml",
        "/actions/workflows/release.yml",
    ):
        assert expected in readme, f"README.md missing expected marker: {expected}"

    ci_text = _validate_workflow_file(
        repo_root / ".github" / "workflows" / "ci.yml",
        (
            "lint-and-security",
            "native-service-and-protocol",
            "wdk-driver-build",
            "test",
            "package-smoke",
        ),
    )
    assert "scripts/build_installer.py" in ci_text
    assert "scripts/build_nuitka.py" in ci_text
    assert "scripts/generate_sbom.py" in ci_text
    assert "native/sentinel_wfp" in ci_text
    assert "ilammy/msvc-dev-cmd@v1" in ci_text
    assert "SentinelAV-Setup-*.exe" in ci_text

    release_text = _validate_workflow_file(
        repo_root / ".github" / "workflows" / "release.yml",
        ("verify-release", "build-windows", "build-linux", "publish-release"),
    )
    assert 'default: "v1.3.3"' in release_text
    assert "SentinelAV-Setup-*.exe" in release_text
    assert "Sentinel-windows-x64.exe" in release_text
    assert "Sentinel-windows-x64-portable.zip" in release_text
    assert "Sentinel-linux-x64.tar.gz" in release_text
    assert "sha256sum Sentinel*" in release_text
    assert "${f}.sha256" in release_text
    assert "ilammy/msvc-dev-cmd@v1" in release_text


def test_workflow_validation_runs_without_pyyaml(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys

    monkeypatch.setitem(sys.modules, "yaml", None)
    test_readme_and_workflows_consistency()


def test_generate_sbom_cyclonedx(tmp_path: Path) -> None:
    import json
    from scripts import generate_sbom

    out_path = tmp_path / "sbom-cyclonedx.json"
    exit_code = generate_sbom.main(["--output", str(out_path)])
    assert exit_code == 0
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert payload["bomFormat"] == "CycloneDX"
    assert payload["specVersion"] == "1.5"
    assert payload["metadata"]["component"]["version"] == "1.3.3"
    names = {comp["name"] for comp in payload["components"]}
    assert "cryptography" in names
    assert "yara-python" in names
    assert "sentinel-baseline-definitions" in names


