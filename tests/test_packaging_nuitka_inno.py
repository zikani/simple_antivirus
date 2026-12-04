"""Tests for Nuitka compilation pipeline, frozen resource paths, and Inno Setup installer/uninstall wizard."""

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import build_installer, build_nuitka
from sentinel.utils import paths


def _create_resource_tree(root: Path) -> None:
    (root / "config").mkdir(parents=True, exist_ok=True)
    (root / "data").mkdir(parents=True, exist_ok=True)
    (root / "assets" / "icons").mkdir(parents=True, exist_ok=True)
    (root / "config" / "default_config.json").write_text("{}", encoding="utf-8")
    (root / "data" / "signatures.json").write_text("{}", encoding="utf-8")
    (root / "assets" / "manifest.json").write_text("{}", encoding="utf-8")
    (root / "assets" / "icons_loader.py").write_text("", encoding="utf-8")
    (root / "assets" / "icons" / "sentinel.ico").write_bytes(b"\x00\x00\x01\x00")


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
    assert (result_dir / "LICENSE.txt").is_file()
    assert (result_dir / "docs" / "INSTALLATION.md").is_file()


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


def test_readme_and_workflows_consistency() -> None:
    import yaml

    repo_root = Path(__file__).resolve().parent.parent
    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    for expected in (
        "## Released Files",
        "SentinelAV-Setup-<version>-x64.exe",
        "SentinelAV-windows-x64-portable.zip",
        "SentinelAV-linux-x64.tar.gz",
        "SHA256SUMS.txt",
        "/releases",
        "/issues",
        "/forks",
        "/pulls",
    ):
        assert expected in readme, f"README.md missing expected marker: {expected}"

    ci_doc = yaml.safe_load((repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    release_doc = yaml.safe_load((repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    assert "jobs" in ci_doc and "package-smoke" in ci_doc["jobs"]
    assert "jobs" in release_doc and "build-windows" in release_doc["jobs"] and "publish-release" in release_doc["jobs"]

    release_text = (repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "SentinelAV-Setup-*.exe" in release_text
    assert "SentinelAV-windows-x64-portable.zip" in release_text
    assert "SentinelAV-linux-x64.tar.gz" in release_text
    assert "sha256sum Sentinel*" in release_text
