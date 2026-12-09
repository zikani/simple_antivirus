"""False-positive regression & curated YARA intelligence verification tests."""

from __future__ import annotations

import json
import struct
import zipfile
import zlib
from pathlib import Path

from sentinel.engine.api import SentinelEngine
from sentinel.engine.intelligence.validator import parse_yara_metadata, validate_yara_rule
from sentinel.engine.models import FileOutcome


def _make_benign_pe_bytes() -> bytes:
    """Construct a minimal valid benign 64-bit PE header with standard section & no RWX/packer traits."""
    buf = bytearray(2048)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    pe = 0x80
    buf[pe : pe + 4] = b"PE\x00\x00"
    # COFF: AMD64, 1 section, OptionalHeader=240
    struct.pack_into("<HHIIIHH", buf, pe + 4, 0x8664, 1, 1700000000, 0, 0, 240, 0x0022)
    opt = pe + 24
    # PE32+ magic 0x020B, entry point 0x1000, ImageBase, SectionAlign, FileAlign
    struct.pack_into("<H", buf, opt, 0x020B)
    struct.pack_into("<I", buf, opt + 16, 0x1000)  # AddressOfEntryPoint inside .text
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)
    struct.pack_into("<II", buf, opt + 32, 0x1000, 0x200)
    struct.pack_into("<I", buf, opt + 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<I", buf, opt + 108, 16)  # NumberOfRvaAndSizes
    # Section header (.text, VirtualSize=0x200, VirtualAddress=0x1000, RawSize=0x200, RawPtr=0x200, RX=0x60000020)
    sec = opt + 240
    buf[sec : sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", buf, sec + 36, 0x60000020)
    # Normal x86-64 ret + padding in .text
    buf[0x200 : 0x200 + 64] = b"\x48\x83\xEC\x28\x33\xC0\x48\x83\xC4\x28\xC3" + (b"\x90" * 53)
    return bytes(buf)


def _make_benign_elf_bytes() -> bytes:
    """Construct a minimal valid benign 64-bit little-endian ELF binary."""
    buf = bytearray(512)
    # e_ident: \x7fELF, ELFCLASS64(2), ELFDATA2LSB(1), EV_CURRENT(1)
    buf[0:16] = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    # e_type=ET_DYN(3), e_machine=EM_X86_64(62), e_version=1, e_entry=0x1000, e_phoff=64, e_shoff=0,
    # e_flags=0, e_ehsize=64, e_phentsize=56, e_phnum=1
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 3, 62, 1, 0x1000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    # PT_LOAD readable+executable (PF_R|PF_X = 5), not writable
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0, 0, 512, 512, 0x1000)
    buf[256:296] = b"/lib64/ld-linux-x86-64.so.2\x00Hello World!"
    return bytes(buf)


def _make_benign_pdf_bytes() -> bytes:
    stream_body = zlib.compress(b"BT /F1 12 Tf 72 720 Td (Quarterly Engineering Summary) Tj ET")
    return (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj\n"
        b"4 0 obj << /Length "
        + str(len(stream_body)).encode("ascii")
        + b" /Filter /FlateDecode >>\nstream\n"
        + stream_body
        + b"\nendstream\nendobj\n%%EOF\n"
    )


def _make_benign_docx(path: Path) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>',
        )
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello quarterly planning report.</w:t></w:r></w:p></w:body></w:document>',
        )


def test_all_shipped_yara_rules_have_verified_provenance_and_compile():
    from scripts.validate_definitions import check_or_sync_docs, validate_definitions_file

    report = validate_definitions_file(
        Path("data/signatures.json"),
        expected_version="1.3.4",
        min_hashes=57207,
        min_yara=483,
        min_contextual=433,
        compile_yara=True,
    )
    assert report.version == "1.3.4"
    assert report.verified_hashes >= 57207
    assert report.yara_rules >= 483
    assert report.contextual_indicators >= 433
    assert report.yara_batch_compiled is True
    assert check_or_sync_docs(report, sync=False) == []

    sig_data = json.loads(Path("data/signatures.json").read_text(encoding="utf-8"))
    rules = sig_data["yara_rules"]
    for idx, rule_text in enumerate(rules):
        meta = parse_yara_metadata(rule_text)
        name = rule_text.split()[1].rstrip("{")
        assert meta.get("family"), f"Rule {name} missing family metadata"
        assert meta.get("source"), f"Rule {name} missing source metadata"
        assert meta.get("rationale"), f"Rule {name} missing rationale metadata"
        validate_yara_rule(name or f"rule_{idx}", rule_text, require_provenance=True)


def test_false_positive_regression_on_benign_corpus(tmp_path: Path):
    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")

    corpus_dir = tmp_path / "benign_corpus"
    corpus_dir.mkdir()

    # 1. Clean business documents and PDF
    (corpus_dir / "notes.txt").write_text(
        "Quarterly report: backup schedule verified and bitcoin price news ignored.\n"
        "Use PowerShell Get-Process for normal diagnostics.\n",
        encoding="utf-8",
    )
    (corpus_dir / "report.pdf").write_bytes(_make_benign_pdf_bytes())
    _make_benign_docx(corpus_dir / "meeting_minutes.docx")

    # 2. Benign administration PowerShell, Python, and JavaScript
    (corpus_dir / "Get-Inventory.ps1").write_text(
        "param([string]$ComputerName = $env:COMPUTERNAME)\n"
        "Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object -First 10 Name\n",
        encoding="utf-8",
    )
    (corpus_dir / "service_helper.py").write_text(
        "import hashlib\nfrom pathlib import Path\n\n"
        "def digest_file(p: Path) -> str:\n    return hashlib.sha256(p.read_bytes()).hexdigest()\n",
        encoding="utf-8",
    )
    (corpus_dir / "frontend_widget.js").write_text(
        "export function renderBadge(label) {\n  return `<span>${String(label)}</span>`;\n}\n",
        encoding="utf-8",
    )

    # 3. Clean PE and ELF executables
    (corpus_dir / "benign_tool.exe").write_bytes(_make_benign_pe_bytes())
    (corpus_dir / "benign_daemon").write_bytes(_make_benign_elf_bytes())

    # 4. Clean ZIP archive containing clean docs
    with zipfile.ZipFile(corpus_dir / "archive.zip", "w") as zf:
        zf.writestr("readme.txt", "Clean archive payload for FP regression suite.")
        zf.writestr("app.js", "console.log('clean');")

    false_positives = []
    for artifact in sorted(corpus_dir.iterdir()):
        res = engine.scan_file(artifact, use_cache=False)
        if res.status != FileOutcome.CLEAN:
            false_positives.append((artifact.name, res.status.value, [e.identifier for e in res.evidence]))

    assert false_positives == [], f"Unexpected false positives on benign corpus: {false_positives}"


def test_curated_yara_family_rules_detect_controlled_patterns(tmp_path: Path):
    engine = SentinelEngine.default(definitions_db_path=tmp_path / "defs.db")

    sample = tmp_path / "ransom_note.txt"
    sample.write_text(
        "YOUR FILES HAVE BEEN ENCRYPTED! Read DECRYPT_INSTRUCTIONS and send bitcoin for private key.",
        encoding="utf-8",
    )
    res = engine.scan_file(sample, use_cache=False)
    assert res.status == FileOutcome.MALICIOUS
    assert any(e.identifier == "Ransom_Extortion_Note_Cluster" for e in res.evidence)
