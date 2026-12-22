"""Headless Sentinel Core CLI (zero PyQt6 dependencies) with stable exit codes and JSON output."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from sentinel.engine.api import SentinelEngine
from sentinel.engine.config import ENGINE_VERSION
from sentinel.engine.models import ScanProfile, ScanProgress, ScanRequest
from sentinel.engine.response.quarantine import (
    QuarantineError,
    RecoverableQuarantineService,
)
from sentinel.engine.response.tamper import TamperLockError
from sentinel.engine.scanning.cache import ScanCache
from sentinel.utils.paths import quarantine_dir

EXIT_CLEAN = 0
EXIT_THREAT = 1
EXIT_INCOMPLETE = 2
EXIT_ERROR = 3

CLI_JSON_SCHEMA_VERSION = "1.0.0"
CLI_SCHEMA_ID = "sentinel.cli.output"


def _wrap_cli_json(
    payload: Any,
    *,
    command: str = "",
) -> Any:
    """Attach additive versioned CLI JSON envelope metadata without clobbering payload keys."""
    if not isinstance(payload, dict):
        return payload
    wrapped = dict(payload)
    wrapped.setdefault("cli_schema", CLI_SCHEMA_ID)
    wrapped.setdefault("cli_schema_version", CLI_JSON_SCHEMA_VERSION)
    if command:
        wrapped.setdefault("cli_command", command)
    return wrapped


def _emit_json(payload: Any, *, command: str = "") -> None:
    """Print versioned JSON output for headless CLI commands."""
    print(json.dumps(_wrap_cli_json(payload, command=command), indent=2))


def _build_engine(args: argparse.Namespace) -> SentinelEngine:
    defs_db = Path(args.definitions_db) if getattr(args, "definitions_db", None) else None
    cache = ScanCache(Path(args.cache_db)) if getattr(args, "cache_db", None) else None
    return SentinelEngine.default(definitions_db_path=defs_db, cache=cache)


def _load_ed25519_pubkey(pem_path: Path) -> Ed25519PublicKey:
    key = load_pem_public_key(pem_path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"Expected an Ed25519 public key in {pem_path}")
    return key


def _cmd_version(args: argparse.Namespace) -> int:
    engine = _build_engine(args)
    try:
        def_health = engine.get_definition_health()
        payload = {
            "engine_version": ENGINE_VERSION,
            "definition_version": def_health.get("version"),
            "sha256_count": def_health.get("sha256_count"),
            "yara_count": def_health.get("yara_count"),
        }
        if args.json:
            _emit_json(payload, command="version")
        else:
            print(
                f"Sentinel Core {payload['engine_version']} "
                f"(definitions {payload['definition_version']}, "
                f"{payload['sha256_count']} hashes, {payload['yara_count']} YARA rules)"
            )
        return EXIT_CLEAN
    finally:
        engine.shutdown()


def _cmd_status(args: argparse.Namespace) -> int:
    engine = _build_engine(args)
    try:
        detectors = [d.to_dict() for d in engine.get_detector_health()]
        def_health = engine.get_definition_health()
        protection_health = engine.get_protection_health().to_dict()
        update_history = engine.get_update_history(limit=10)
        audit = engine.audit_definitions()
        cache_stats = engine.get_cache_stats()

        vault_path = Path(args.vault_dir) if getattr(args, "vault_dir", None) else quarantine_dir()
        q_count = 0
        q_error: Optional[str] = None
        try:
            q_svc = RecoverableQuarantineService(vault_path)
            q_count = len(q_svc.list_entries(active_only=True))
        except Exception as exc:
            q_error = str(exc)

        freshness = def_health.get("freshness", "unknown")
        payload: dict[str, Any] = {
            "engine_version": ENGINE_VERSION,
            "protection_health": protection_health,
            "definitions": def_health,
            "definition_audit": audit,
            "update_history": update_history,
            "detectors": detectors,
            "cache": cache_stats,
            "quarantine_active_count": q_count,
            "quarantine_error": q_error,
        }
        if args.json:
            _emit_json(payload, command="status")
        else:
            print(f"Engine:      Sentinel Core {ENGINE_VERSION} (state={protection_health['state']})")
            print(f"Definitions: v{def_health['version']} (freshness={freshness})")
            print(f"Detectors:   {protection_health['detectors_ready']}/{protection_health['detectors_total']} ready")
            print(f"Cache:       {cache_stats['entries']} entries (hits={cache_stats['hits']}, misses={cache_stats['misses']})")
            if q_error:
                print(f"Quarantine:  ERROR ({q_error})")
            else:
                print(f"Quarantine:  {q_count} active item(s)")
        return EXIT_CLEAN
    finally:
        engine.shutdown()


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.exists():
        msg = {"error": f"Target path does not exist: {target}"}
        if args.json:
            _emit_json(msg, command="scan")
        else:
            print(f"Error: {msg['error']}", file=sys.stderr)
        return EXIT_ERROR

    profile = ScanProfile(args.profile)
    engine = _build_engine(args)
    try:
        req = ScanRequest(
            target=target,
            profile=profile,
            use_cache=not args.no_cache,
            scan_archives=not args.no_archives,
            yara_enabled=not args.no_yara,
            max_workers=max(1, int(args.max_workers)),
        )

        def on_progress(prog: ScanProgress) -> None:
            if not args.json and args.progress and prog.processed % 25 == 0:
                print(f"[{prog.percent:3d}%] scanned={prog.processed} file={prog.current_file}", file=sys.stderr)

        result = engine.scan(req, progress_callback=on_progress if args.progress else None)
        if args.json:
            _emit_json(result.to_dict(), command="scan")
        else:
            s = result.summary
            header = (
                "Scan cancelled"
                if result.cancelled or s.scan_cancelled
                else ("Scan incomplete" if not s.inspection_complete else "Scan completed")
            )
            print(
                f"{header} ({s.completeness.value}) in {s.duration_seconds:.3f}s: "
                f"seen={s.total_seen}, clean={s.clean}, "
                f"malicious={s.malicious}, suspicious={s.suspicious}, "
                f"test_artifact={s.test_artifact}, incomplete={s.incomplete}"
            )
            reason_counts = getattr(s, "incomplete_reason_counts", {}) or {}
            if reason_counts:
                top_reasons = ", ".join(
                    f"{k}={v}" for k, v in sorted(reason_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
                )
                print(f"  Incomplete reasons: {top_reasons}")
            for item in result.files:
                if item.verdict.value != "clean" or not item.inspection_complete:
                    reasons = ", ".join(item.incomplete_reasons) if item.incomplete_reasons else item.reason
                    print(
                        f"  [{item.status.value.upper()}] {item.path} "
                        f"(verdict={item.verdict.value}, complete={item.inspection_complete}) - {reasons}"
                    )

        if result.summary.threats_found > 0:
            return EXIT_THREAT
        if not result.summary.inspection_complete or result.cancelled:
            return EXIT_INCOMPLETE
        return EXIT_CLEAN
    finally:
        engine.shutdown()


def _cmd_scan_process(args: argparse.Namespace) -> int:
    engine = _build_engine(args)
    try:
        res = engine.scan_process_memory(
            int(args.pid),
            max_regions=int(args.max_regions),
            max_bytes_per_region=int(args.max_bytes_per_region),
            total_max_bytes=int(args.total_max_bytes),
            include_readonly=bool(args.include_readonly),
        )
        if args.json:
            _emit_json(res.to_dict(), command="scan-process")
        else:
            print(
                f"Process {res.pid} memory scan: status={res.status.value}, verdict={res.verdict.value}, "
                f"regions={res.regions_scanned}/{res.regions_total_candidate}, "
                f"inaccessible={res.regions_inaccessible}, skipped_protection={res.regions_skipped_protection}, "
                f"timed_out={res.regions_timed_out}, coverage={res.coverage_ratio:.0%}, "
                f"bytes={res.bytes_scanned}, complete={res.inspection_complete}, cancelled={res.cancelled}"
            )
            if res.reason:
                print(f"  reason: {res.reason}")
        if res.verdict.value in ("malicious", "suspicious", "test_artifact"):
            return EXIT_THREAT
        if not res.inspection_complete:
            return EXIT_INCOMPLETE
        return EXIT_CLEAN
    finally:
        engine.shutdown()


def _cmd_update(args: argparse.Namespace) -> int:
    engine = _build_engine(args)
    try:
        pubkey: Optional[Ed25519PublicKey] = None
        if args.pubkey:
            pubkey = _load_ed25519_pubkey(Path(args.pubkey))

        if getattr(args, "verify_only", False):
            if not args.file:
                raise ValueError("--verify-only currently requires --file <manifest.json>.")
            summary = engine.verify_update_manifest(
                Path(args.file),
                public_key=pubkey,
                allow_rollback=args.allow_rollback,
            )
            if args.json:
                _emit_json(summary, command="update")
            else:
                print(
                    f"Manifest VERIFIED (dry-run): {summary['previous_version']} -> "
                    f"v{summary['target_version']} (entries={summary['entries_count']}, "
                    f"yara={summary['yara_rules_count']}, key_id={summary['key_id']})"
                )
            return EXIT_CLEAN

        if args.file:
            res = engine.update_definitions_from_file(
                Path(args.file),
                public_key=pubkey,
                allow_rollback=args.allow_rollback,
            )
        elif args.url:
            res = engine.update_definitions_from_url(
                args.url,
                public_key=pubkey,
                allow_rollback=args.allow_rollback,
            )
        else:
            synced = engine.sync_baseline_definitions(force=args.force_sync)
            payload = {
                "updated": synced,
                "version": engine.definition_store.version,
                "mode": "baseline_sync",
            }
            if args.json:
                _emit_json(payload, command="update")
            else:
                print(f"Baseline definitions version: {payload['version']} (updated={synced})")
            return EXIT_CLEAN

        out = {
            "success": res.success,
            "previous_version": res.previous_version,
            "version": res.active_version,
            "source": res.source,
            "entries_applied": res.entries_applied,
            "yara_rules_applied": res.yara_rules_applied,
            "revocations_applied": res.revocations_applied,
            "message": res.message,
        }
        if args.json:
            _emit_json(out, command="update")
        else:
            print(
                f"Updated definitions {res.previous_version} -> v{res.active_version} "
                f"(entries={res.entries_applied}, yara={res.yara_rules_applied}, "
                f"revocations={res.revocations_applied})"
            )
        return EXIT_CLEAN if res.success else EXIT_ERROR
    except Exception as exc:
        if args.json:
            _emit_json({"error": str(exc)}, command="update")
        else:
            print(f"Update failed: {exc}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        engine.shutdown()


def _cmd_quarantine_list(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault_dir) if getattr(args, "vault_dir", None) else quarantine_dir()
    try:
        svc = RecoverableQuarantineService(vault_path)
        entries = svc.list_entries(active_only=not args.all)
        items = [
            {
                "entry_id": e.entry_id,
                "filename": e.filename,
                "original_path": e.original_path,
                "sha256": e.sha256,
                "size_bytes": e.size_bytes,
                "verdict": e.verdict,
                "reason": e.reason,
                "state": e.state.value,
                "created_at": e.created_at,
                "encrypted": e.encrypted,
            }
            for e in entries
        ]
        if args.json:
            _emit_json({"items": items, "count": len(items)}, command="quarantine-list")
        else:
            if not items:
                print("Quarantine vault is empty.")
            for it in items:
                print(
                    f"{it['entry_id']}  [{it['state']}]  {it['verdict']} ({it['reason']})  "
                    f"{it['original_path']} ({it['size_bytes']} B)"
                )
        return EXIT_CLEAN
    except Exception as exc:
        if args.json:
            _emit_json({"error": str(exc)}, command="quarantine-list")
        else:
            print(f"Quarantine list error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _cmd_quarantine_restore(args: argparse.Namespace) -> int:
    vault_path = Path(args.vault_dir) if getattr(args, "vault_dir", None) else quarantine_dir()
    try:
        svc = RecoverableQuarantineService(vault_path)
        if args.unverified:
            restored = svc.restore_unverified(
                args.entry_id,
                allow_unverified=True,
                overwrite=args.overwrite,
                destination_override=Path(args.dest) if args.dest else None,
            )
        else:
            restored = svc.restore(args.entry_id, overwrite=args.overwrite)
        payload = {
            "entry_id": args.entry_id,
            "restored_path": str(restored),
            "verified": not args.unverified,
        }
        if args.json:
            _emit_json(payload, command="quarantine-restore")
        else:
            print(f"Restored {args.entry_id} -> {restored}")
        return EXIT_CLEAN
    except QuarantineError as exc:
        if args.json:
            _emit_json({"error": str(exc)}, command="quarantine-restore")
        else:
            print(f"Restore failed: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:
        if args.json:
            _emit_json({"error": str(exc)}, command="quarantine-restore")
        else:
            print(f"Restore error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _cmd_cure(args: argparse.Namespace) -> int:
    engine = _build_engine(args)
    vault_path = Path(args.vault_dir) if getattr(args, "vault_dir", None) else quarantine_dir()
    try:
        rollback_entry = getattr(args, "rollback_entry", None)
        if rollback_entry:
            restored = engine.rollback_cure(
                rollback_entry,
                overwrite=bool(getattr(args, "overwrite", True)),
                vault_dir=vault_path,
            )
            payload = {
                "success": True,
                "rolled_back": True,
                "entry_id": rollback_entry,
                "restored_path": str(restored),
            }
            if args.json:
                _emit_json(payload, command="cure")
            else:
                print(f"Rolled back pre-cure backup {rollback_entry} -> {restored}")
            return EXIT_CLEAN

        raw_target = getattr(args, "target", None)
        if not raw_target:
            err = {"error": "Provide a target file path or --rollback-entry <entry_id>."}
            if args.json:
                _emit_json(err, command="cure")
            else:
                print(f"Error: {err['error']}", file=sys.stderr)
            return EXIT_ERROR

        target = Path(raw_target)
        res = engine.cure_file(
            target,
            reason=str(getattr(args, "reason", "CLI backup-first cure")),
            target_member=getattr(args, "member", None),
            vault_dir=vault_path,
            rescan=not bool(getattr(args, "no_rescan", False)),
        )
        if args.json:
            _emit_json(res.to_dict(), command="cure")
        else:
            status = "CURED" if res.cured else "FAILED"
            print(
                f"[{status}] {res.target_path} (plugin={res.plugin_id}, "
                f"removed={res.bytes_removed} B, backup_id={res.pre_cure_entry_id or '-'}): {res.message}"
            )
        return EXIT_CLEAN if res.success else EXIT_ERROR
    except Exception as exc:
        if args.json:
            _emit_json({"error": str(exc)}, command="cure")
        else:
            print(f"Cure error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        engine.shutdown()


def _cmd_usb_status(args: argparse.Namespace) -> int:
    engine = _build_engine(args)
    try:
        daemon = engine.create_usb_monitor()
        devices = [d.to_dict() for d in daemon.list_devices()]
        payload = {"connected_count": len(devices), "devices": devices}
        if args.json:
            _emit_json(payload, command="usb-status")
        else:
            print(f"Removable USB volumes: {len(devices)}")
            for d in devices:
                print(f"  {d['mount_path']}  [{d['device_id']}]  label={d['label'] or '-'}")
        return EXIT_CLEAN
    finally:
        engine.shutdown()


def _cmd_usb_scan(args: argparse.Namespace) -> int:
    from sentinel.engine.scanning.usb_monitor import USBDeviceInfo

    engine = _build_engine(args)
    try:
        daemon = engine.create_usb_monitor()
        devices = daemon.list_devices()
        target_arg = getattr(args, "target", None)
        if target_arg:
            tp = Path(target_arg)
            devices = [d for d in devices if d.mount_path == tp] or [
                USBDeviceInfo(device_id=f"manual:{tp}", mount_path=tp, label=tp.name)
            ]
        events = [daemon.scan_device(d) for d in devices]
        threats = sum(ev.threats_found for ev in events)
        errors = [ev.error for ev in events if ev.error]
        payload = {
            "scanned_devices": len(events),
            "threats_found": threats,
            "events": [ev.to_dict() for ev in events],
        }
        if args.json:
            _emit_json(payload, command="usb-scan")
        else:
            print(f"USB scan finished: devices={len(events)}, threats_found={threats}")
            for ev in events:
                if ev.error:
                    print(f"  [ERROR] {ev.device.mount_path}: {ev.error}")
        if threats > 0:
            return EXIT_THREAT
        if errors:
            return EXIT_ERROR
        return EXIT_CLEAN
    finally:
        engine.shutdown()


def _cmd_usb_watch(args: argparse.Namespace) -> int:
    engine = _build_engine(args)
    try:
        daemon = engine.create_usb_monitor(
            poll_interval_seconds=float(args.interval),
            auto_scan_on_connect=not args.no_auto_scan,
        )
        events = daemon.poll_once()
        if int(args.cycles) > 1:
            import time

            for _ in range(int(args.cycles) - 1):
                time.sleep(max(0.05, float(args.interval)))
                events.extend(daemon.poll_once())
        payload = {
            "status": daemon.status(),
            "events": [ev.to_dict() for ev in events],
        }
        if args.json:
            _emit_json(payload, command="usb-watch")
        else:
            print(f"USB monitor polled ({len(events)} event(s) observed).")
        return EXIT_THREAT if any(ev.threats_found > 0 for ev in events) else EXIT_CLEAN
    finally:
        engine.shutdown()


def _cmd_tamper(args: argparse.Namespace) -> int:
    engine = _build_engine(args)
    try:
        sub = getattr(args, "tamper_cmd", "status")
        passphrase = getattr(args, "passphrase", "") or ""
        if sub == "enable":
            engine.tamper_lock.enable(passphrase)
            payload = {"action": "enable", **engine.tamper_lock.status()}
        elif sub == "disable":
            engine.tamper_lock.disable(passphrase)
            payload = {"action": "disable", **engine.tamper_lock.status()}
        elif sub == "verify":
            sd = engine.get_self_defense_status()
            if args.json:
                _emit_json(sd, command="tamper")
            else:
                print(f"Self-defense healthy={sd['healthy']} tamper_enabled={sd['tamper_lock']['enabled']}")
            return EXIT_CLEAN if sd["healthy"] else EXIT_ERROR
        else:
            payload = engine.get_self_defense_status()

        if args.json:
            _emit_json(payload, command="tamper")
        else:
            _emit_json(payload, command="tamper")
        return EXIT_CLEAN
    except (TamperLockError, ValueError) as exc:
        if args.json:
            _emit_json({"error": str(exc)}, command="tamper")
        else:
            print(f"Tamper protection error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        engine.shutdown()


def _cmd_windows(args: argparse.Namespace) -> int:
    from sentinel.engine.integrations.windows_security_center import (
        SecurityCenterError,
        WindowsSecurityIntegration,
    )

    sub = getattr(args, "windows_cmd", "status")
    integration = WindowsSecurityIntegration()
    try:
        if sub == "status":
            status = integration.query_status()
            data = status.to_dict()
        elif sub == "capabilities":
            from sentinel.engine.integrations.capability_registry import CapabilityRegistry

            caps = integration.query_capabilities()
            data = caps.to_dict()
            data["capability_matrix"] = CapabilityRegistry.collect(
                include_windows_diagnostics=False
            ).to_dict()
        else:
            raise ValueError(f"Unknown windows subcommand: {sub}")
    except SecurityCenterError as exc:
        payload = {"error": str(exc), "windows_cmd": sub}
        if args.json:
            _emit_json(payload, command="windows")
        else:
            print(f"Windows diagnostics error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        _emit_json(data, command="windows")
    elif sub == "capabilities":
        print("Windows Security integration capabilities:")
        print(f"  Platform:              {data['platform']} (os_supported={data['os_supported']})")
        print(f"  OS build:              {data['os_build'] or 'unknown'}")
        print(f"  Elevated:              {data['is_elevated']}")
        print(f"  MVI enrolled:          {data['mvi_enrolled']}")
        print(f"  Signing verified:      {data['signing_verified']}")
        print(f"  WESP baseline:         {data['wesp_eligible']}")
        print(f"  Registration allowed:  {data['registration_supported']}")
        print(f"  Operating mode:        {data['mode']}")
        for reason in data["reasons"]:
            print(f"  note: {reason}")
    else:
        print("Windows Security Center diagnostics (read-only):")
        print(f"  Platform:              {data['platform']} (os_supported={data['os_supported']})")
        print(f"  Elevated:              {data['is_elevated']}")
        print(f"  Registration state:    {data['registration_state']}")
        print(f"  Registration allowed:  {data['registration_supported']}")
        print(f"  Primary AV confirmed:  {data['primary_av_confirmed']}")
        print(f"  Defender realtime:     {data['defender_realtime_state']}")
        tp = data["defender_tamper_protected"]
        print(f"  Defender tamper:       {tp if tp is not None else 'unknown'}")
        for note in data["diagnostics"]:
            print(f"  note: {note}")
        for p in data["products"]:
            print(
                f"  product: {p['display_name']} guid={p['instance_guid']} "
                f"state=0x{p['product_state']:X} enabled={p['enabled']}"
            )
    return EXIT_CLEAN


def _cmd_protection(args: argparse.Namespace) -> int:
    engine = _build_engine(args)
    try:
        sub = getattr(args, "protection_cmd", "health")
        if sub == "capabilities":
            payload = engine.get_capabilities(include_windows_diagnostics=False)
            if args.json:
                _emit_json(payload, command="protection")
            else:
                summary = payload["summary"]
                print(
                    f"Sentinel capability matrix ({payload['platform']}): "
                    f"implemented={summary['implemented']}/{summary['total']}, "
                    f"validated={summary['validated']}, unvalidated_or_blocked={summary['unvalidated_or_blocked']}"
                )
                for cap in payload["capabilities"]:
                    print(
                        f"  [{cap['mode']}] {cap['capability_id']}: "
                        f"impl={cap['implemented']} sup={cap['supported']} "
                        f"reg={cap['registered']} run={cap['running']} "
                        f"ok={cap['healthy']} val={cap['validated']}"
                    )
            return EXIT_CLEAN

        if sub == "timeline":
            limit = max(1, min(500, int(getattr(args, "limit", 100))))
            payload = engine.get_incident_timeline(limit=limit)
            if args.json:
                _emit_json(payload, command="protection")
            else:
                s = payload["summary"]
                print(
                    f"Incident timeline: total={s['total_recorded']}, retained={s['retained_entries']}"
                )
                for ev in payload["events"]:
                    print(
                        f"  [{ev['severity'].upper()}] #{ev['sequence']} {ev['event_type']} "
                        f"stage={ev['stage']} target={ev['target']} reason={ev['reason_code']}"
                    )
            return EXIT_CLEAN

        if sub == "audit-registry":
            payload = engine.simulate_registry_audit()
            if args.json:
                _emit_json(payload, command="protection")
            else:
                print(
                    f"Registry audit simulation (v{payload['policy_version']}, "
                    f"enforce_mode={payload['enforce_mode']}): "
                    f"cases={payload['total_cases']}, mismatches={payload['mismatches']}"
                )
                for r in payload["results"]:
                    d = r["decision"]
                    print(
                        f"  [{'PASS' if r['passed_expectation'] else 'FAIL'}] {r['case_id']}: "
                        f"matched={d['matched']} rule={d['rule_id'] or '-'} "
                        f"effective={d['effective_action']} would_block={d['audit_would_block']}"
                    )
            return EXIT_CLEAN if payload["mismatches"] == 0 else EXIT_ERROR

        if sub == "process-graph":
            payload = engine.get_process_graph_snapshot(include_exited=True)
            if args.json:
                _emit_json(payload, command="protection")
            else:
                print(
                    f"Process graph: active={payload['active_count']}, "
                    f"exited={payload['exited_count']}, "
                    f"chains={len(payload['behavioral_chains'])}"
                )
                for chain in payload["behavioral_chains"]:
                    print(
                        f"  [{chain['severity'].upper()}] {chain['chain_id']}: {chain['summary']}"
                    )
            return EXIT_CLEAN

        if sub == "registry-snapshots":
            snapshots = engine.get_registry_rollback_snapshots()
            payload = {"count": len(snapshots), "snapshots": snapshots}
            if args.json:
                _emit_json(payload, command="protection")
            else:
                print(f"Registry rollback snapshots: {len(snapshots)}")
                for snap in snapshots:
                    state = "restored" if snap.get("restored") else "pending"
                    print(
                        f"  [{state}] {snap['snapshot_id']} {snap['key_path']}"
                        + (f"\\{snap['value_name']}" if snap.get("value_name") else "")
                        + f" (rule={snap['rule_id']})"
                    )
            return EXIT_CLEAN

        if sub == "registry-contracts":
            contracts = engine.get_registry_operation_contracts()
            payload = {"count": len(contracts), "contracts": contracts}
            if args.json:
                _emit_json(payload, command="protection")
            else:
                print(f"Registry operation contracts: {len(contracts)}")
                for row in contracts:
                    print(
                        f"  {row['operation']}: pre={row['pre_notify_class']} "
                        f"post={row['post_notify_class']} mode={row['default_mode']} "
                        f"status={row['callback_validation_status']}"
                    )
            return EXIT_CLEAN

        if sub == "fs-contracts":
            contracts = engine.get_filesystem_operation_contracts()
            payload = {"count": len(contracts), "contracts": contracts}
            if args.json:
                _emit_json(payload, command="protection")
            else:
                print(f"File-system operation contracts: {len(contracts)}")
                for row in contracts:
                    print(
                        f"  {row['operation']}: irp={row['irp_major_function']} "
                        f"irql={row['irql_limit']} mode={row['default_mode']} "
                        f"status={row['callback_validation_status']}"
                    )
            return EXIT_CLEAN

        if sub == "rollback-registry":
            snap_id = str(getattr(args, "snapshot_id", "") or "").strip()
            payload = engine.rollback_registry_snapshot(snap_id)
            if args.json:
                _emit_json(payload, command="protection")
            else:
                if payload.get("restored"):
                    snap = payload["snapshot"]
                    print(
                        f"Rolled back registry snapshot {snap['snapshot_id']} "
                        f"({snap['key_path']}, prior={snap.get('prior_value_data')!r})"
                    )
                else:
                    print(f"Rollback failed: {payload.get('reason', 'unknown error')}", file=sys.stderr)
            return EXIT_CLEAN if payload.get("restored") else EXIT_ERROR

        if sub == "wfp-status":
            payload = engine.get_wfp_status()
            if args.json:
                _emit_json(payload, command="protection")
            else:
                print(
                    f"WFP bridge: mode={payload['active_mode']} "
                    f"policy_v={payload['policy_version']} "
                    f"rules={payload['rule_count']} "
                    f"inspected={payload['events_inspected']} "
                    f"blocked={payload['connections_blocked']} "
                    f"emergency_reverts={payload['emergency_reverts']} "
                    f"validated={payload['driver_validated']}"
                )
            return EXIT_CLEAN

        if sub == "wfp-add-rule":
            try:
                rule = engine.upsert_wfp_rule(
                    match_type=str(args.match_type),
                    value=str(args.value),
                    enabled=not bool(getattr(args, "disabled", False)),
                    rule_id=getattr(args, "rule_id", None),
                    label=str(getattr(args, "label", "") or ""),
                )
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return EXIT_ERROR
            payload = {"rule": rule, "status": engine.get_wfp_status()}
            if args.json:
                _emit_json(payload, command="protection")
            else:
                print(
                    f"Added WFP rule #{rule['rule_id']}: {rule['match_type']}={rule['value']} "
                    f"(enabled={rule['enabled']})"
                )
            return EXIT_CLEAN

        if sub == "wfp-remove-rule":
            rid = int(args.rule_id)
            removed = engine.remove_wfp_rule(rid)
            payload = {"removed": removed, "rule_id": rid}
            if args.json:
                _emit_json(payload, command="protection")
            else:
                if removed:
                    print(f"Removed WFP rule #{rid}.")
                else:
                    print(f"WFP rule #{rid} not found.", file=sys.stderr)
            return EXIT_CLEAN if removed else EXIT_ERROR

        if sub == "wfp-emergency-audit":
            payload = engine.emergency_revert_wfp_audit()
            if args.json:
                _emit_json(payload, command="protection")
            else:
                print(
                    f"WFP bridge reverted to {payload['active_mode']} "
                    f"(policy_v={payload['policy_version']}, "
                    f"emergency_reverts={payload['emergency_reverts']})"
                )
            return EXIT_CLEAN

        health = engine.get_protection_health().to_dict()
        unified = engine.get_unified_protection_status().to_dict()
        self_defense = engine.get_self_defense_status()
        payload = {
            "health": health,
            "unified_status": unified,
            "self_defense": self_defense,
        }
        if args.json:
            _emit_json(payload, command="protection")
        else:
            print("Sentinel protection health:")
            print(f"  State:                {unified['state']}")
            print(f"  Coverage scope:       {unified['coverage_scope']}")
            print(f"  System-wide coverage: {unified['system_wide_coverage']}")
            print(f"  Kernel mode verified: {unified['kernel_mode_verified']}")
            print(f"  Definitions loaded:   v{unified['definition_version']} ({unified['definition_freshness']})")
            print(f"  Detectors ready:      {unified['detectors_ready']}/{unified['detectors_total']}")
            print(f"  Self-defense healthy: {self_defense.get('healthy')}")
            if unified.get("reasons"):
                for reason in unified["reasons"]:
                    print(f"  reason: {reason}")
        return EXIT_CLEAN
    finally:
        engine.shutdown()


def _cmd_kernel(args: argparse.Namespace) -> int:
    from sentinel.engine.integrations.windows_service import (
        NativeComponentError,
        NativeComponentManager,
        SurfaceAction,
        SurfaceFlag,
        parse_surface_flag,
    )

    sub = getattr(args, "kernel_cmd", "status")
    sock_raw = getattr(args, "socket_path", None)
    socket_path = Path(sock_raw) if sock_raw else None
    mgr = NativeComponentManager(service_bin_path=getattr(args, "service_bin", None))

    if sub == "surface":
        enable_name = getattr(args, "enable", None)
        disable_name = getattr(args, "disable", None)
        rollback_name = getattr(args, "rollback", None)
        selected = [x for x in (enable_name, disable_name, rollback_name) if x]
        if len(selected) > 1:
            print("Specify only one of --enable, --disable, or --rollback.", file=sys.stderr)
            return EXIT_ERROR
        try:
            if not selected:
                payload = mgr.query_surface_status(socket_path=socket_path)
            else:
                if enable_name:
                    action, target = SurfaceAction.ENABLE, parse_surface_flag(enable_name)
                elif disable_name:
                    action, target = SurfaceAction.DISABLE, parse_surface_flag(disable_name)
                else:
                    action, target = SurfaceAction.ROLLBACK, parse_surface_flag(str(rollback_name))
                payload = mgr.apply_surface_command(
                    action=action,
                    surface=target,
                    policy_version=int(getattr(args, "policy_version", 2)),
                    socket_path=socket_path,
                )
        except (NativeComponentError, ValueError) as exc:
            err_payload = {"error": str(exc), "kernel_cmd": sub}
            if args.json:
                _emit_json(err_payload, command="kernel")
            else:
                print(f"Kernel surface error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        if args.json:
            _emit_json(payload, command="kernel")
        else:
            print(f"Kernel surface policy ({payload.get('implementation_status')}):")
            print(f"  Mode:              {payload.get('active_mode')}")
            print(f"  Enabled surfaces:  {', '.join(payload.get('active_surfaces') or []) or 'none'}")
            print(f"  Kill-switch:       {payload.get('kill_switch_active')}")
            print(f"  Policy version:    {payload.get('policy_version')}")
            print(f"  IPC connected:     {payload.get('ipc_connected')}")
            if payload.get("note"):
                print(f"  note: {payload['note']}")
        return EXIT_CLEAN

    if sub == "kill-switch":
        try:
            payload = mgr.engage_kill_switch(socket_path=socket_path)
        except NativeComponentError as exc:
            err_payload = {"error": str(exc), "kernel_cmd": sub}
            if args.json:
                _emit_json(err_payload, command="kernel")
            else:
                print(f"Kernel kill-switch error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        if args.json:
            _emit_json(payload, command="kernel")
        else:
            print("Kernel offline kill-switch engaged:")
            print(f"  Mode:              {payload.get('active_mode')}")
            print(f"  Enabled surfaces:  {', '.join(payload.get('active_surfaces') or []) or 'none'}")
            print(f"  Kill-switch:       {payload.get('kill_switch_active')}")
            print(f"  Activations:       {payload.get('kill_switch_activations')}")
        return EXIT_CLEAN

    try:
        if sub == "status":
            status = mgr.query_status()
        elif sub == "install":
            status = mgr.install(bin_path=getattr(args, "service_bin", None))
        elif sub == "uninstall":
            status = mgr.uninstall()
        elif sub == "start":
            status = mgr.start_service()
        elif sub == "stop":
            status = mgr.stop_service()
        elif sub == "load-driver":
            status = mgr.load_driver()
        elif sub == "unload-driver":
            status = mgr.unload_driver()
        else:
            raise ValueError(f"Unknown kernel subcommand: {sub}")
    except NativeComponentError as exc:
        payload = {"error": str(exc), "kernel_cmd": sub}
        if args.json:
            _emit_json(payload, command="kernel")
        else:
            print(f"Native component error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    data = status.to_dict()
    if sub == "status":
        data["surface_policy"] = mgr.query_surface_status(socket_path=socket_path)
    if args.json:
        _emit_json(data, command="kernel")
    else:
        print(f"Native components ({sub}):")
        print(f"  Platform:          {data['platform']} (windows={data['is_windows']})")
        print(f"  Elevated:          {data['is_elevated']}")
        print(f"  Service:           {data['service_name']} installed={data['service_installed']} state={data['service_state']} pid={data['service_pid']}")
        print(f"  Minifilter:        {data['driver_name']} loaded={data['driver_loaded']}")
        if "surface_policy" in data:
            sp = data["surface_policy"]
            print(
                f"  Surface policy:    mode={sp.get('active_mode')} "
                f"surfaces={','.join(sp.get('active_surfaces') or []) or 'none'} "
                f"kill_switch={sp.get('kill_switch_active')}"
            )
        for inst in data["driver_instances"]:
            print(f"    instance: {inst}")
        for note in data["notes"]:
            print(f"  note: {note}")
    return EXIT_CLEAN


def _cmd_diagnostics(args: argparse.Namespace) -> int:
    engine = _build_engine(args)
    try:
        timeline_limit = max(1, min(200, int(getattr(args, "timeline_limit", 25))))
        output_file = getattr(args, "output", None)
        if output_file:
            meta = engine.export_support_diagnostics(
                Path(output_file),
                timeline_limit=timeline_limit,
                include_windows_diagnostics=False,
                redact=True,
            )
            if args.json:
                _emit_json(meta, command="diagnostics")
            else:
                print(
                    f"Redacted support diagnostics written to {meta['output_path']} "
                    f"({meta['bytes_written']} bytes, schema={meta['schema_version']})"
                )
            return EXIT_CLEAN

        bundle = engine.get_support_diagnostics(
            timeline_limit=timeline_limit,
            include_windows_diagnostics=False,
            redact=True,
        )
        if args.json:
            _emit_json(bundle, command="diagnostics")
        else:
            caps = bundle.get("capabilities", {}).get("summary", {})
            prot = bundle.get("protection_health", {})
            ds = bundle.get("definition_sources", {})
            sp = bundle.get("kernel_surface_policy", {})
            print(f"Sentinel support diagnostics (schema={bundle['schema_version']}, redacted={bundle['redacted']}):")
            print(f"  App / Engine:   {bundle['app_version']} / {bundle['engine']['engine_version']}")
            print(f"  Platform:       {bundle['runtime']['system']} {bundle['runtime']['machine']} (Python {bundle['runtime']['python_version']})")
            print(f"  Protection:     {prot.get('state')} (scope={prot.get('coverage_scope')})")
            print(f"  Capabilities:   implemented={caps.get('implemented')}/{caps.get('total')}, validated={caps.get('validated')}")
            print(
                f"  Definitions:    entries={ds.get('total_entries', 0)} "
                f"unique={ds.get('unique_entries', 0)} "
                f"dupes={ds.get('duplicate_entries', 0)} "
                f"license_cov={ds.get('license_coverage_pct', 0.0)}%"
            )
            print(
                f"  Kernel surface: mode={sp.get('active_mode', 'telemetry_only')} "
                f"surfaces={','.join(sp.get('active_surfaces') or []) or 'none'} "
                f"kill_switch={sp.get('kill_switch_active', False)}"
            )
            print(f"  Detectors:      {len(bundle['engine'].get('detectors', []))}")
        return EXIT_CLEAN
    finally:
        engine.shutdown()


def _cmd_definitions(args: argparse.Namespace) -> int:
    from sentinel.engine.diagnostics import collect_definition_freshness_report

    sig_arg = getattr(args, "signatures", None)
    def_health: Optional[dict[str, object]] = None
    try:
        engine = _build_engine(args)
        try:
            def_health = engine.get_definition_health()
        finally:
            engine.shutdown()
    except Exception:
        def_health = None

    report = collect_definition_freshness_report(
        signatures_path=Path(sig_arg) if sig_arg else None,
        def_health=def_health,
    )
    if args.json:
        _emit_json(report, command="definitions")
        return EXIT_CLEAN

    print(f"Definition source freshness report ({report.get('signatures_path')}):")
    print(f"  Entries:         {report.get('total_entries', 0)} total, {report.get('unique_entries', 0)} unique, {report.get('duplicate_entries', 0)} duplicates")
    print(
        f"  License meta:    {report.get('license_present_entries', 0)} present / "
        f"{report.get('license_missing_entries', 0)} missing "
        f"({report.get('license_coverage_pct', 0.0)}%)"
    )
    print(
        f"  YARA rules:      {report.get('yara_rules', 0)} total "
        f"(license present={report.get('yara_license_present', 0)}, missing={report.get('yara_license_missing', 0)})"
    )
    for src, bucket in sorted((report.get("sources") or {}).items()):
        age = bucket.get("newest_age_days")
        age_str = f"{age:.1f}d" if isinstance(age, (int, float)) else "n/a"
        print(
            f"  - {src}: total={bucket.get('total', 0)} unique={bucket.get('unique', 0)} "
            f"dupes={bucket.get('duplicates', 0)} newest_age={age_str} license={bucket.get('has_license', 0)}"
        )
    return EXIT_CLEAN


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--definitions-db", default=argparse.SUPPRESS, help="Path to DefinitionStore SQLite database.")
    common.add_argument("--cache-db", default=argparse.SUPPRESS, help="Path to ScanCache SQLite database.")
    common.add_argument("--vault-dir", default=argparse.SUPPRESS, help="Path to Quarantine vault directory.")
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Emit machine-readable JSON output.")

    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Sentinel Core CLI — file/archive scanner, intelligence updater, and quarantine manager.",
        parents=[common],
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ver = sub.add_parser("version", parents=[common], help="Print engine and definition versions.")
    p_ver.set_defaults(func=_cmd_version)

    p_status = sub.add_parser("status", parents=[common], help="Report engine, definition, detector, and cache health.")
    p_status.set_defaults(func=_cmd_status)

    p_scan = sub.add_parser("scan", parents=[common], help="Scan a file or directory target.")
    p_scan.add_argument("target", help="File or directory path to scan.")
    p_scan.add_argument(
        "--profile",
        choices=[p.value for p in ScanProfile],
        default=ScanProfile.STANDARD.value,
        help="Scan profile to record in policy and cache keys.",
    )
    p_scan.add_argument("--no-cache", action="store_true", help="Bypass ScanCache lookups/stores.")
    p_scan.add_argument("--no-archives", action="store_true", help="Disable recursive archive inspection.")
    p_scan.add_argument("--no-yara", action="store_true", help="Disable YARA rules.")
    p_scan.add_argument("--max-workers", type=int, default=4, help="Bounded scanning worker threads.")
    p_scan.add_argument("--progress", action="store_true", help="Print scan progress to stderr.")
    p_scan.set_defaults(func=_cmd_scan)

    p_mscan = sub.add_parser("scan-process", parents=[common], help="Scan bounded readable memory regions of a running PID.")
    p_mscan.add_argument("pid", type=int, help="Target process ID.")
    p_mscan.add_argument("--max-regions", type=int, default=64, help="Maximum memory regions to inspect.")
    p_mscan.add_argument("--max-bytes-per-region", type=int, default=4 * 1024 * 1024, help="Maximum bytes read per region.")
    p_mscan.add_argument("--total-max-bytes", type=int, default=32 * 1024 * 1024, help="Maximum total bytes scanned.")
    p_mscan.add_argument("--include-readonly", action="store_true", help="Also scan read-only mapped regions.")
    p_mscan.set_defaults(func=_cmd_scan_process)

    p_upd = sub.add_parser("update", parents=[common], help="Verify and apply signed definition updates or baseline sync.")
    p_upd.add_argument("--file", help="Path to local signed definition manifest JSON.")
    p_upd.add_argument("--url", help="Remote HTTPS manifest URL.")
    p_upd.add_argument("--pubkey", help="Path to pinned Ed25519 public key PEM.")
    p_upd.add_argument("--verify-only", action="store_true", help="Cryptographically verify manifest without modifying definitions DB.")
    p_upd.add_argument("--allow-rollback", action="store_true", help="Allow same/older manifest version.")
    p_upd.add_argument("--force-sync", action="store_true", help="Force baseline sync when no file/url provided.")
    p_upd.set_defaults(func=_cmd_update)

    p_quar = sub.add_parser("quarantine", parents=[common], help="Manage encrypted recoverable quarantine items.")
    q_sub = p_quar.add_subparsers(dest="quarantine_cmd", required=True)

    p_qlist = q_sub.add_parser("list", parents=[common], help="List quarantined entries.")
    p_qlist.add_argument("--all", action="store_true", help="Include restored/deleted history.")
    p_qlist.set_defaults(func=_cmd_quarantine_list)

    p_qrest = q_sub.add_parser("restore", parents=[common], help="Verify and restore a quarantined item.")
    p_qrest.add_argument("entry_id", help="Quarantine entry ID.")
    p_qrest.add_argument("--overwrite", action="store_true", help="Overwrite existing destination file.")
    p_qrest.add_argument("--unverified", action="store_true", help="Explicitly bypass metadata HMAC for damaged recovery.")
    p_qrest.add_argument("--dest", help="Override destination path (used with --unverified).")
    p_qrest.set_defaults(func=_cmd_quarantine_restore)

    p_cure = sub.add_parser(
        "cure",
        parents=[common],
        help="Apply backup-first clean-room PE/script/ZIP cure with AEAD vault snapshot and rollback.",
    )
    p_cure.add_argument("target", nargs="?", help="File or ZIP archive to disinfect safely.")
    p_cure.add_argument("--member", help="Optional specific ZIP archive member path to remove.")
    p_cure.add_argument("--reason", default="CLI backup-first cure", help="Audit log reason.")
    p_cure.add_argument("--no-rescan", action="store_true", help="Skip post-cure re-scan verification gate.")
    p_cure.add_argument("--rollback-entry", help="Restore a pre-cure AEAD vault backup entry ID.")
    p_cure.add_argument("--overwrite", action="store_true", default=True, help="Overwrite destination on rollback.")
    p_cure.set_defaults(func=_cmd_cure)

    p_usb = sub.add_parser("usb", parents=[common], help="Monitor and scan USB removable storage devices.")
    usb_sub = p_usb.add_subparsers(dest="usb_cmd", required=True)

    p_usb_status = usb_sub.add_parser("status", parents=[common], help="List detected removable USB storage devices.")
    p_usb_status.set_defaults(func=_cmd_usb_status)

    p_usb_scan = usb_sub.add_parser("scan", parents=[common], help="Scan connected USB removable storage drives.")
    p_usb_scan.add_argument("--target", help="Specific USB mount path to scan.")
    p_usb_scan.set_defaults(func=_cmd_usb_scan)

    p_usb_watch = usb_sub.add_parser("watch", parents=[common], help="Poll USB arrival/removal events and auto-scan.")
    p_usb_watch.add_argument("--interval", type=float, default=1.0, help="Polling interval in seconds.")
    p_usb_watch.add_argument("--cycles", type=int, default=1, help="Number of polling cycles to execute.")
    p_usb_watch.add_argument("--no-auto-scan", action="store_true", help="Report USB events without scanning.")
    p_usb_watch.set_defaults(func=_cmd_usb_watch)

    p_tamper = sub.add_parser("tamper", parents=[common], help="Manage Sentinel AV self-defense & tamper protection lock.")
    t_sub = p_tamper.add_subparsers(dest="tamper_cmd", required=True)

    p_t_status = t_sub.add_parser("status", parents=[common], help="Inspect self-defense & tamper lock status.")
    p_t_status.set_defaults(func=_cmd_tamper)

    p_t_verify = t_sub.add_parser("verify", parents=[common], help="Verify Sentinel integrity, SDDL ACLs, and watchdog.")
    p_t_verify.set_defaults(func=_cmd_tamper)

    p_t_enable = t_sub.add_parser("enable", parents=[common], help="Enable tamper lock with admin passphrase.")
    p_t_enable.add_argument("--passphrase", required=True, help="Admin passphrase (min 8 chars).")
    p_t_enable.set_defaults(func=_cmd_tamper)

    p_t_disable = t_sub.add_parser("disable", parents=[common], help="Disable tamper lock after verifying passphrase.")
    p_t_disable.add_argument("--passphrase", required=True, help="Current admin passphrase.")
    p_t_disable.set_defaults(func=_cmd_tamper)

    p_win = sub.add_parser(
        "windows",
        parents=[common],
        help="Read-only Windows Security Center diagnostics and integration capabilities.",
    )
    w_sub = p_win.add_subparsers(dest="windows_cmd", required=True)

    p_w_status = w_sub.add_parser(
        "status",
        parents=[common],
        help="Query read-only Windows Security Center diagnostics.",
    )
    p_w_status.set_defaults(func=_cmd_windows)

    p_w_caps = w_sub.add_parser(
        "capabilities",
        parents=[common],
        help="Inspect OS/build support and MVI/signing registration eligibility.",
    )
    p_w_caps.set_defaults(func=_cmd_windows)

    p_prot = sub.add_parser(
        "protection",
        parents=[common],
        help="Inspect Sentinel protection, capabilities, timeline, and registry audit.",
    )
    prot_sub = p_prot.add_subparsers(dest="protection_cmd", required=True)
    p_prot_health = prot_sub.add_parser(
        "health",
        parents=[common],
        help="Report Sentinel engine, definition, detector, and kernel-mode health.",
    )
    p_prot_health.set_defaults(func=_cmd_protection)

    p_prot_caps = prot_sub.add_parser(
        "capabilities",
        parents=[common],
        help="Report truthful per-capability matrix (implemented/supported/running/validated).",
    )
    p_prot_caps.set_defaults(func=_cmd_protection)

    p_prot_tl = prot_sub.add_parser(
        "timeline",
        parents=[common],
        help="Inspect recent structured correlation and staged response timeline entries.",
    )
    p_prot_tl.add_argument("--limit", type=int, default=100, help="Maximum timeline events to return.")
    p_prot_tl.set_defaults(func=_cmd_protection)

    p_prot_reg = prot_sub.add_parser(
        "audit-registry",
        parents=[common],
        help="Run audit-only benign/malicious Windows registry policy simulation.",
    )
    p_prot_reg.set_defaults(func=_cmd_protection)

    p_prot_pg = prot_sub.add_parser(
        "process-graph",
        parents=[common],
        help="Inspect generation-keyed process graph and correlated behavioral chains.",
    )
    p_prot_pg.set_defaults(func=_cmd_protection)

    p_prot_rs = prot_sub.add_parser(
        "registry-snapshots",
        parents=[common],
        help="List captured reversible registry rollback snapshots.",
    )
    p_prot_rs.set_defaults(func=_cmd_protection)

    p_prot_rc = prot_sub.add_parser(
        "registry-contracts",
        parents=[common],
        help="Show the Windows CmRegisterCallbackEx operation-by-operation contract matrix.",
    )
    p_prot_rc.set_defaults(func=_cmd_protection)

    p_prot_fc = prot_sub.add_parser(
        "fs-contracts",
        parents=[common],
        help="Show the Windows minifilter file-system operation contract matrix.",
    )
    p_prot_fc.set_defaults(func=_cmd_protection)

    p_prot_rb = prot_sub.add_parser(
        "rollback-registry",
        parents=[common],
        help="Mark/apply rollback for a captured registry snapshot ID.",
    )
    p_prot_rb.add_argument("snapshot_id", help="Snapshot ID (e.g., regsnap-...).")
    p_prot_rb.set_defaults(func=_cmd_protection)

    p_prot_ws = prot_sub.add_parser(
        "wfp-status",
        parents=[common],
        help="Show live WFP network bridge status, counters, and rules.",
    )
    p_prot_ws.set_defaults(func=_cmd_protection)

    p_prot_wa = prot_sub.add_parser(
        "wfp-add-rule",
        parents=[common],
        help="Add or update a WFP indicator rule (port, ipv4, or ipv6).",
    )
    p_prot_wa.add_argument("match_type", choices=["port", "ipv4", "ipv6"], help="Rule match type.")
    p_prot_wa.add_argument("value", help="Port number (1-65535), IPv4 address, or IPv6 address.")
    p_prot_wa.add_argument("--rule-id", type=int, default=None, help="Optional numeric rule ID.")
    p_prot_wa.add_argument("--label", default="", help="Optional human-readable rule label.")
    p_prot_wa.add_argument("--disabled", action="store_true", help="Create the rule disabled.")
    p_prot_wa.set_defaults(func=_cmd_protection)

    p_prot_wr = prot_sub.add_parser(
        "wfp-remove-rule",
        parents=[common],
        help="Remove a WFP indicator rule by numeric ID.",
    )
    p_prot_wr.add_argument("rule_id", type=int, help="Numeric WFP rule ID to remove.")
    p_prot_wr.set_defaults(func=_cmd_protection)

    p_prot_we = prot_sub.add_parser(
        "wfp-emergency-audit",
        parents=[common],
        help="Immediately revert the WFP network bridge to audit_only mode.",
    )
    p_prot_we.set_defaults(func=_cmd_protection)

    p_ker = sub.add_parser(
        "kernel",
        parents=[common],
        help="Manage the native SentinelService and sentinel_minifilter driver (Windows, elevated).",
    )
    k_sub = p_ker.add_subparsers(dest="kernel_cmd", required=True)

    p_k_status = k_sub.add_parser("status", parents=[common], help="Query service and minifilter state.")
    p_k_status.add_argument("--socket-path", help="Optional Unix domain socket path for IPC testing.")
    p_k_status.set_defaults(func=_cmd_kernel)

    p_k_surface = k_sub.add_parser(
        "surface",
        parents=[common],
        help="Inspect or opt-in control independent kernel enforcement surfaces (CLI only).",
    )
    p_k_surface.add_argument("--enable", choices=["registry", "fileopen", "tamper_write"], help="Enable an enforcement surface.")
    p_k_surface.add_argument("--disable", choices=["registry", "fileopen", "tamper_write"], help="Disable an enforcement surface.")
    p_k_surface.add_argument("--rollback", choices=["registry", "fileopen", "tamper_write"], help="Roll back a single enforcement surface.")
    p_k_surface.add_argument("--policy-version", type=int, default=2, help="Monotonic policy version for enable/disable.")
    p_k_surface.add_argument("--socket-path", help="Optional Unix domain socket path for IPC testing.")
    p_k_surface.set_defaults(func=_cmd_kernel)

    p_k_kill = k_sub.add_parser(
        "kill-switch",
        parents=[common],
        help="Engage the offline kernel kill-switch (forces telemetry_only and disables all surfaces).",
    )
    p_k_kill.add_argument("--socket-path", help="Optional Unix domain socket path for IPC testing.")
    p_k_kill.set_defaults(func=_cmd_kernel)

    p_k_install = k_sub.add_parser("install", parents=[common], help="Create, start SentinelService and load the minifilter.")
    p_k_install.add_argument("--service-bin", help="Full path to SentinelService.exe.")
    p_k_install.set_defaults(func=_cmd_kernel)

    p_k_uninstall = k_sub.add_parser("uninstall", parents=[common], help="Stop service, unload driver, delete service.")
    p_k_uninstall.set_defaults(func=_cmd_kernel)

    p_k_start = k_sub.add_parser("start", parents=[common], help="Start SentinelService.")
    p_k_start.set_defaults(func=_cmd_kernel)

    p_k_stop = k_sub.add_parser("stop", parents=[common], help="Stop SentinelService.")
    p_k_stop.set_defaults(func=_cmd_kernel)

    p_k_load = k_sub.add_parser("load-driver", parents=[common], help="Load sentinel_minifilter via fltmc.")
    p_k_load.set_defaults(func=_cmd_kernel)

    p_k_unload = k_sub.add_parser("unload-driver", parents=[common], help="Unload sentinel_minifilter via fltmc.")
    p_k_unload.set_defaults(func=_cmd_kernel)

    p_diag = sub.add_parser(
        "diagnostics",
        parents=[common],
        help="Collect or export redacted support diagnostics (no secrets/personal paths).",
    )
    p_diag.add_argument("--output", help="Write redacted diagnostics JSON bundle to this file path.")
    p_diag.add_argument(
        "--timeline-limit",
        type=int,
        default=25,
        help="Maximum redacted incident timeline entries to include (1-200).",
    )
    p_diag.set_defaults(func=_cmd_diagnostics)

    p_defs = sub.add_parser(
        "definitions",
        parents=[common],
        help="Inspect definition source freshness, overlap, and license metadata.",
    )
    d_sub = p_defs.add_subparsers(dest="definitions_cmd", required=True)
    p_d_fresh = d_sub.add_parser(
        "freshness",
        parents=[common],
        help="Report per-source definition counts, duplicates, age, and license coverage.",
    )
    p_d_fresh.add_argument("--signatures", help="Path to signatures JSON file (default: data/signatures.json).")
    p_d_fresh.set_defaults(func=_cmd_definitions)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        if not hasattr(args, "json"):
            args.json = False
        return int(args.func(args))
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_ERROR
    except Exception as exc:
        print(f"Fatal error: {exc}", file=sys.stderr)
        return EXIT_ERROR
