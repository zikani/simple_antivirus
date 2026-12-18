# Security Policy & Vulnerability Disclosure

## Supported Versions

| Track | App Version | Definitions DB | Status |
|---|---|---|---|
| Active development (`main` / PR #12 track) | `1.3.x` | `1.3.4` (Schema `2.0`) | Supported (user-mode security fixes) |
| Native Windows Kernel (`native/`) | Pre-release | — | Experimental / requires external WDK/HLK validation |

## Reporting a Vulnerability

Please do not open public GitHub issues for unpatched vulnerabilities in scanning parsers, quarantine cryptography, definition signature verification, local HTTP API authentication, IPC validation, or kernel minifilter components.

When reporting a vulnerability privately via GitHub Security Advisories (`zikani/simple_antivirus`), include:

1. Affected module/component and exact commit or version (`python -m sentinel.cli version --json`).
2. Minimal reproduction steps, proof-of-concept artifact (avoid sending live destructive malware payloads unencrypted), or protocol frame trace.
3. Redacted diagnostics if helpful (`python -m sentinel.cli diagnostics --output diagnostics.json`).

## Disclosure & Response Commitments

- Support diagnostics (`sentinel diagnostics`, `GET /api/v1/diagnostics`, and UI diagnostics export) redact secrets, tokens, private keys, personal user directories, and sensitive content by default.
- Definition signing private keys must never reside in the repository, CI environment, or endpoint installations.
- Kernel enforcement modes remain opt-in (`enforce_mode=False` / audit-only by default) until Windows WDK Static Driver Verifier, Driver Verifier, HLK/WHQL attestation, and Microsoft MVI gates are independently completed.
