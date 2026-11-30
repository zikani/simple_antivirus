#!/usr/bin/env bash
set -e

if ! python3 -c "import PyQt6, PyQt6.QtSvg, psutil, watchdog, yara, PIL" >/dev/null 2>&1 \
   || ! command -v Xvfb >/dev/null 2>&1 \
   || ! command -v websockify >/dev/null 2>&1 \
   || [ ! -d /usr/share/novnc ]; then
  if command -v apt-get >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
    APT_OPTS=(-o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 -o Acquire::Retries=1)
    if [ -f /etc/os-release ] && grep -q '^ID=debian' /etc/os-release && [ -f /etc/apt/sources.list.d/debian.sources ]; then
      APT_OPTS+=(-o Dir::Etc::sourcelist=/dev/null)
    fi
    DEBIAN_FRONTEND=noninteractive apt-get "${APT_OPTS[@]}" update -qq
    DEBIAN_FRONTEND=noninteractive apt-get "${APT_OPTS[@]}" install -y -qq --no-install-recommends \
      xvfb openbox x11vnc websockify novnc \
      python3-pyqt6 python3-pyqt6.qtsvg python3-psutil python3-watchdog python3-pil python3-pytest \
      python3-yara python3-magic python3-cryptography python3-dotenv python3-requests \
      libmagic1 libgl1 libegl1 libglib2.0-0 libxkbcommon-x11-0 libxcb-xinerama0 libxcb-cursor0
  fi
fi

if [ ! -d "assets/png/mint/64" ] || [ ! -f "assets/icons/sentinel_64.png" ]; then
  QT_QPA_PLATFORM=offscreen python3 asset_generator.py >/dev/null 2>&1 || true
fi

export PORT="${PORT:-3000}"
exec python3 main.py "$@"
