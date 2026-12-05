"""Headless X11 + noVNC display bootstrap for Linux environments without a GUI display."""

from __future__ import annotations

import atexit
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

_CHILDREN: list[subprocess.Popen] = []

_NOVNC_INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Sentinel Antivirus — PyQt6 Desktop</title>
  <style>
    html, body {
      margin: 0;
      padding: 0;
      width: 100%;
      height: 100%;
      background-color: #0A1018;
      overflow: hidden;
      font-family: system-ui, -apple-system, sans-serif;
    }
    #screen {
      width: 100%;
      height: 100%;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    #status-banner {
      position: fixed;
      top: 12px;
      left: 50%;
      transform: translateX(-50%);
      background: rgba(15, 24, 38, 0.92);
      color: #8C9BB3;
      border: 1px solid rgba(148, 168, 196, 0.25);
      border-radius: 8px;
      padding: 6px 14px;
      font-size: 12px;
      z-index: 10;
      pointer-events: none;
      transition: opacity 0.25s ease;
    }
    #status-banner.hidden {
      opacity: 0;
    }
  </style>
</head>
<body>
  <div id="status-banner">Connecting to Sentinel PyQt6 Desktop...</div>
  <div id="screen"></div>
  <script type="module">
    import RFB from './core/rfb.js';

    const banner = document.getElementById('status-banner');
    const screen = document.getElementById('screen');
    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    const host = window.location.hostname;
    const port = window.location.port ? ':' + window.location.port : '';
    const url = `${proto}://${host}${port}/websockify`;

    let rfb = null;
    let retries = 0;

    function connect() {
      banner.textContent = 'Connecting to Sentinel PyQt6 Desktop...';
      banner.classList.remove('hidden');

      rfb = new RFB(screen, url);
      rfb.scaleViewport = true;
      rfb.resizeSession = false;

      rfb.addEventListener('connect', () => {
        retries = 0;
        banner.classList.add('hidden');
      });

      rfb.addEventListener('disconnect', () => {
        if (retries < 15) {
          retries += 1;
          banner.textContent = 'Reconnecting to Sentinel PyQt6 Desktop...';
          banner.classList.remove('hidden');
          setTimeout(connect, 1000);
        } else {
          banner.textContent = 'Disconnected from Sentinel Desktop';
          banner.classList.remove('hidden');
        }
      });
    }

    connect();
  </script>
</body>
</html>
"""


def _cleanup() -> None:
    for proc in reversed(_CHILDREN):
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
    deadline = time.monotonic() + 1.0
    for proc in reversed(_CHILDREN):
        if proc.poll() is None:
            remaining = max(0.05, deadline - time.monotonic())
            try:
                proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
    _CHILDREN.clear()


def _find_free_display() -> int:
    for num in range(99, 130):
        # Xorg standard display lock and X11 UNIX domain socket paths.
        lock_file = Path(f"/tmp/.X{num}-lock")  # nosec B108
        sock_file = Path(f"/tmp/.X11-unix/X{num}")  # nosec B108
        if not lock_file.exists() and not sock_file.exists():
            return num
    return 99


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_port(host: str, port: int, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.1)
            if s.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.05)
    return False


def ensure_display() -> bool:
    """Ensure an X11 display is available when running headless on Linux.

    Returns True if a virtual Xvfb display was started, False if a native
    display was already present or not applicable.
    """
    if not sys.platform.startswith("linux"):
        return False
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or os.environ.get("QT_QPA_PLATFORM"):
        return False

    xvfb_bin = shutil.which("Xvfb")
    if not xvfb_bin:
        return False

    atexit.register(_cleanup)

    display_num = _find_free_display()
    display_str = f":{display_num}"

    xvfb_proc = subprocess.Popen(
        [xvfb_bin, display_str, "-screen", "0", "1280x840x24", "-ac", "-nolisten", "tcp"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _CHILDREN.append(xvfb_proc)

    # Xorg standard X11 UNIX domain socket path.
    sock_file = Path(f"/tmp/.X11-unix/X{display_num}")  # nosec B108
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and not sock_file.exists():
        if xvfb_proc.poll() is not None:
            return False
        time.sleep(0.05)

    os.environ["DISPLAY"] = display_str

    env = os.environ.copy()
    openbox_bin = shutil.which("openbox")
    if openbox_bin:
        ob_proc = subprocess.Popen(
            [openbox_bin],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _CHILDREN.append(ob_proc)

    port_env = os.environ.get("PORT")
    x11vnc_bin = shutil.which("x11vnc")
    websockify_bin = shutil.which("websockify")
    novnc_dir = Path("/usr/share/novnc")

    if port_env and x11vnc_bin and websockify_bin and novnc_dir.exists():
        try:
            web_port = int(port_env)
        except ValueError:
            web_port = 0

        if web_port > 0:
            index_file = novnc_dir / "index.html"
            try:
                index_file.write_text(_NOVNC_INDEX_HTML, encoding="utf-8")
            except OSError:
                pass

            vnc_port = _find_free_port()
            vnc_proc = subprocess.Popen(
                [
                    x11vnc_bin,
                    "-display",
                    display_str,
                    "-nopw",
                    "-forever",
                    "-shared",
                    "-rfbport",
                    str(vnc_port),
                    "-listen",
                    "127.0.0.1",
                    "-noxdamage",
                    "-quiet",
                ],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            _CHILDREN.append(vnc_proc)
            _wait_for_port("127.0.0.1", vnc_port, timeout=1.5)

            bind_host = os.environ.get("SENTINEL_VNC_HOST", "0.0.0.0")  # nosec B104
            ws_proc = subprocess.Popen(
                [
                    websockify_bin,
                    f"--web={novnc_dir}",
                    f"{bind_host}:{web_port}",
                    f"127.0.0.1:{vnc_port}",
                ],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            _CHILDREN.append(ws_proc)
            _wait_for_port("127.0.0.1", web_port, timeout=1.5)

    return True
