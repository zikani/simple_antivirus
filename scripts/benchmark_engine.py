"""Reproducible scanning and cache benchmark runner for Sentinel Core."""

from __future__ import annotations

import json
import sys
import tempfile
import time
import tracemalloc
import zipfile
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sentinel.engine.api import SentinelEngine
from sentinel.engine.models import ScanProfile, ScanRequest
from sentinel.engine.scanning.cache import ScanCache


def _create_benchmark_tree(root: Path, *, small_files: int = 60) -> Path:
    tree = root / "corpus"
    tree.mkdir(parents=True, exist_ok=True)
    for i in range(small_files):
        (tree / f"doc_{i:04d}.txt").write_text(
            f"Routine diagnostic file #{i} - benign content payload.\n" * 4,
            encoding="utf-8",
        )
    # Large file (2 MB)
    (tree / "large_blob.bin").write_bytes(b"ABCD1234" * (256 * 1024))
    # Nested ZIP
    inner_path = tree / "nested_bundle.zip"
    with zipfile.ZipFile(inner_path, "w") as zf:
        for j in range(5):
            zf.writestr(f"inner_{j}.txt", f"clean nested entry {j}\n".encode("utf-8"))
    return tree


def run_benchmark(*, small_files: int = 60, max_workers: int = 4) -> dict[str, Any]:
    """Run reproducible cold-cache and warm-cache scan benchmarks in an isolated temp root."""
    with tempfile.TemporaryDirectory(prefix="sentinel_bench_") as tmp_dir:
        tmp = Path(tmp_dir)
        corpus = _create_benchmark_tree(tmp, small_files=small_files)
        cache = ScanCache(tmp / "cache.db")
        engine = SentinelEngine.default(
            definitions_db_path=tmp / "defs.db",
            cache=cache,
        )
        try:
            tracemalloc.start()
            t_cold0 = time.perf_counter()
            cold_res = engine.scan(
                ScanRequest(
                    target=corpus,
                    profile=ScanProfile.STANDARD,
                    use_cache=True,
                    max_workers=max_workers,
                )
            )
            cold_sec = max(1e-6, time.perf_counter() - t_cold0)
            _, peak_cold = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            tracemalloc.start()
            t_warm0 = time.perf_counter()
            warm_res = engine.scan(
                ScanRequest(
                    target=corpus,
                    profile=ScanProfile.STANDARD,
                    use_cache=True,
                    max_workers=max_workers,
                )
            )
            warm_sec = max(1e-6, time.perf_counter() - t_warm0)
            _, peak_warm = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            total_bytes = sum(f.size_bytes for f in cold_res.files)
            cache_stats = engine.get_cache_stats()
            detector_health = [
                {
                    "detector_id": d.detector_id,
                    "calls": d.calls,
                    "avg_latency_ms": d.avg_latency_ms,
                    "max_latency_ms": d.max_latency_ms,
                }
                for d in engine.get_detector_health()
            ]
            return {
                "files_scanned": cold_res.summary.total_seen,
                "total_bytes": total_bytes,
                "cold_seconds": round(cold_sec, 4),
                "warm_seconds": round(warm_sec, 4),
                "cold_files_per_sec": round(cold_res.summary.total_seen / cold_sec, 2),
                "warm_files_per_sec": round(warm_res.summary.total_seen / warm_sec, 2),
                "cold_bytes_per_sec": round(total_bytes / cold_sec, 2),
                "warm_cached_count": warm_res.summary.cached_hits,
                "incomplete_count": cold_res.summary.incomplete,
                "peak_memory_cold_kb": round(peak_cold / 1024.0, 1),
                "peak_memory_warm_kb": round(peak_warm / 1024.0, 1),
                "cache_stats": cache_stats,
                "detector_health": detector_health,
            }
        finally:
            engine.shutdown()


DEFAULT_PERFORMANCE_BUDGETS: dict[str, float | int] = {
    "max_cold_seconds": 30.0,
    "max_warm_seconds": 5.0,
    "min_cold_files_per_sec": 2.0,
    "min_warm_files_per_sec": 10.0,
    "max_peak_memory_cold_kb": 524288.0,  # 512 MiB
    "max_peak_memory_warm_kb": 262144.0,  # 256 MiB
    "max_incomplete_count": 0,
}


def evaluate_performance_budgets(
    results: dict[str, Any],
    budgets: dict[str, float | int] | None = None,
) -> dict[str, Any]:
    """Compare benchmark metrics against explicit regression thresholds (§20.6)."""
    limits = dict(DEFAULT_PERFORMANCE_BUDGETS if budgets is None else budgets)
    violations: list[str] = []
    if float(results.get("cold_seconds", 0.0)) > float(limits["max_cold_seconds"]):
        violations.append(
            f"cold_seconds={results.get('cold_seconds')} exceeds {limits['max_cold_seconds']}"
        )
    if float(results.get("warm_seconds", 0.0)) > float(limits["max_warm_seconds"]):
        violations.append(
            f"warm_seconds={results.get('warm_seconds')} exceeds {limits['max_warm_seconds']}"
        )
    if float(results.get("cold_files_per_sec", 0.0)) < float(limits["min_cold_files_per_sec"]):
        violations.append(
            f"cold_files_per_sec={results.get('cold_files_per_sec')} below {limits['min_cold_files_per_sec']}"
        )
    if float(results.get("warm_files_per_sec", 0.0)) < float(limits["min_warm_files_per_sec"]):
        violations.append(
            f"warm_files_per_sec={results.get('warm_files_per_sec')} below {limits['min_warm_files_per_sec']}"
        )
    if float(results.get("peak_memory_cold_kb", 0.0)) > float(limits["max_peak_memory_cold_kb"]):
        violations.append(
            f"peak_memory_cold_kb={results.get('peak_memory_cold_kb')} exceeds {limits['max_peak_memory_cold_kb']}"
        )
    if float(results.get("peak_memory_warm_kb", 0.0)) > float(limits["max_peak_memory_warm_kb"]):
        violations.append(
            f"peak_memory_warm_kb={results.get('peak_memory_warm_kb')} exceeds {limits['max_peak_memory_warm_kb']}"
        )
    if int(results.get("incomplete_count", 0)) > int(limits["max_incomplete_count"]):
        violations.append(
            f"incomplete_count={results.get('incomplete_count')} exceeds {limits['max_incomplete_count']}"
        )
    return {
        "passed": len(violations) == 0,
        "budgets": limits,
        "violations": violations,
    }


if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-budgets", action="store_true", help="Exit non-zero if a budget is violated.")
    parser.add_argument("--small-files", type=int, default=60)
    args = parser.parse_args()

    res = run_benchmark(small_files=args.small_files)
    res["budget_check"] = evaluate_performance_budgets(res)
    print(json.dumps(res, indent=2))
    if args.check_budgets and not res["budget_check"]["passed"]:
        sys.exit(1)

