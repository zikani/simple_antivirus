"""Regression tests for incomplete legacy archive termination."""

from __future__ import annotations

from pathlib import Path

from sentinel.engine.scanning.archive_scanner import ArchiveScanner


def _scan_arj(path: Path):
    header = path.read_bytes()[:32]
    return ArchiveScanner().scan_archive(
        path,
        "arj_archive",
        lambda _member: [],
        header=header,
    )


def test_arj_truncated_signature_is_not_reported_as_complete(tmp_path: Path) -> None:
    archive = tmp_path / "truncated-signature.arj"
    archive.write_bytes(b"\x60\xea\x01")

    outcome = _scan_arj(archive)

    assert outcome is not None
    assert outcome.partial_scan is True
    assert outcome.corrupt_error is not None
    assert "Truncated ARJ block signature" in outcome.corrupt_error


def test_arj_missing_end_marker_is_not_reported_as_complete(tmp_path: Path) -> None:
    archive = tmp_path / "missing-end-marker.arj"
    # One minimal main header with no following ARJ end marker.
    archive.write_bytes(b"\x60\xea\x01\x00\x00" + bytes(6))

    outcome = _scan_arj(archive)

    assert outcome is not None
    assert outcome.partial_scan is True
    assert outcome.corrupt_error == "ARJ archive is missing its end marker."



def test_lzh_truncated_header_is_not_reported_as_complete(tmp_path: Path) -> None:
    archive = tmp_path / "truncated-header.lzh"
    archive.write_bytes(bytes([21]) + b"-lh0-" + bytes(4))

    header = archive.read_bytes()
    outcome = ArchiveScanner().scan_archive(
        archive,
        "lzh_archive",
        lambda _member: [],
        header=header,
    )

    assert outcome is not None
    assert outcome.partial_scan is True
    assert outcome.corrupt_error == "Truncated LZH header; archive end is unverified."
