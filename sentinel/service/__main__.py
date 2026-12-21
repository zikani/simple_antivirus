"""Module entrypoint enabling `python -m sentinel.service`."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from sentinel.service.server import SentinelLocalService


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Sentinel Core local API daemon.")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8765, help="Port to bind (default 8765).")
    parser.add_argument("--vault-dir", help="Optional Quarantine vault directory.")
    parser.add_argument(
        "--clamd-port",
        type=int,
        default=None,
        help="Optional loopback TCP port for clamd-compatible PING/VERSION/SCAN/INSTREAM daemon.",
    )
    args = parser.parse_args(argv)

    with SentinelLocalService(
        host=args.host,
        port=args.port,
        vault_dir=Path(args.vault_dir) if args.vault_dir else None,
        clamd_port=args.clamd_port,
    ) as svc:
        print(f"Sentinel daemon listening on http://{svc.host}:{svc.port}")
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
