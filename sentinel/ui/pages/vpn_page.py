"""Network & VPN Inspector page - live host interfaces, tunnel detection, DNS, and config inspection."""

from __future__ import annotations

import shutil
import socket
from pathlib import Path

import psutil
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.constants import AMBER, BLUE, CORAL, FONT_DISPLAY, FONT_MONO, MINT, MINT_DIM, TEXT, TEXT_DIM, TEXT_FAINT
from sentinel.ui.widgets.common import make_icon_label

TUNNEL_PREFIXES = ("tun", "tap", "wg", "ppp", "utun", "nordlynx", "tailscale", "proton", "ipsec")


def _fmt_bytes(num_bytes: int) -> str:
    val = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0:
            return f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} PB"


class VPNPage(QWidget):
    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        scroll.setWidget(content)
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(36, 26, 36, 44)
        content_layout.setSpacing(0)

        content_layout.addLayout(self._build_topbar())
        content_layout.addSpacing(22)
        content_layout.addLayout(self._section_head("Tunnel & host network status"))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_connection_card())
        content_layout.addSpacing(30)
        content_layout.addLayout(self._section_head("Network interfaces"))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_interfaces_table())
        content_layout.addSpacing(30)
        content_layout.addLayout(self._section_head("Local VPN tools & configuration"))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_tools_card())
        content_layout.addStretch()

        layout.addWidget(scroll)
        self.refresh_data()

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Network & VPN Inspector")
        title.setObjectName("pageTitle")
        row.addWidget(title)
        row.addStretch()

        refresh_btn = QPushButton("Refresh")
        refresh_btn.setProperty("class", "secondaryBtn")
        refresh_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        refresh_btn.clicked.connect(self.refresh_data)
        row.addWidget(refresh_btn)
        return row

    def _section_head(self, title):
        row = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setObjectName("sectionHead")
        row.addWidget(lbl)
        row.addStretch()
        return row

    def _build_connection_card(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 24, 24, 24)
        card_layout.setSpacing(14)

        header = QHBoxLayout()
        header.setSpacing(12)
        icon = make_icon_label("shield_plain", "rgba(76,141,255,34)", BLUE, size=46, glyph_size=30)
        title = QLabel("VPN Tunnel Detection")
        title.setStyleSheet(
            f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 18px; color: {TEXT};"
        )

        self.status_badge = QLabel("Checking...")
        self.status_badge.setObjectName("vpnStatusBadge")

        header.addWidget(icon)
        header.addWidget(title)
        header.addStretch()
        header.addWidget(self.status_badge)

        desc = QLabel(
            "Inspects real host network adapters (tun/tap/wg/ppp/utun), DNS resolvers, "
            "and interface byte counters via psutil."
        )
        desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")
        desc.setWordWrap(True)

        info_row = QHBoxLayout()
        info_row.setSpacing(28)
        self.tunnel_lbl = self._build_info("Tunnel Interface", "None detected", info_row)
        self.ip_lbl = self._build_info("Primary Host IP", "Unknown", info_row)
        self.dns_lbl = self._build_info("DNS Servers", "Unknown", info_row)
        self.traffic_lbl = self._build_info("Total RX / TX", "0 B / 0 B", info_row)
        info_row.addStretch()

        card_layout.addLayout(header)
        card_layout.addWidget(desc)
        card_layout.addSpacing(8)
        card_layout.addLayout(info_row)

        return card

    def _build_info(self, label, value, parent_row):
        col = QVBoxLayout()
        col.setSpacing(4)
        val_lbl = QLabel(value)
        val_lbl.setStyleSheet(
            f"color: {TEXT}; font-family: '{FONT_MONO}'; font-size: 13px; font-weight: 600;"
        )
        lbl_lbl = QLabel(label)
        lbl_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 11px;")
        col.addWidget(val_lbl)
        col.addWidget(lbl_lbl)
        parent_row.addLayout(col)
        return val_lbl

    def _build_interfaces_table(self):
        self.if_table = QTableWidget()
        self.if_table.setColumnCount(6)
        self.if_table.setHorizontalHeaderLabels(
            ["Interface", "Status", "IPv4 Address", "Type", "RX Bytes", "TX Bytes"]
        )
        self.if_table.verticalHeader().setVisible(False)
        self.if_table.setAlternatingRowColors(True)
        self.if_table.setMinimumHeight(210)
        self.if_table.horizontalHeader().setStretchLastSection(True)
        return self.if_table

    def _build_tools_card(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        lay = QVBoxLayout(card)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(12)

        self.cli_tools_lbl = QLabel("Scanning installed VPN clients...")
        self.cli_tools_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12.5px;")
        self.cli_tools_lbl.setWordWrap(True)
        lay.addWidget(self.cli_tools_lbl)

        btn_row = QHBoxLayout()
        inspect_btn = QPushButton("Inspect .ovpn / WireGuard .conf Profile")
        inspect_btn.setObjectName("scanBtn")
        inspect_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        inspect_btn.clicked.connect(self._inspect_vpn_profile)
        btn_row.addWidget(inspect_btn)
        btn_row.addStretch()
        lay.addLayout(btn_row)

        return card

    def _read_dns_servers(self) -> list[str]:
        servers = []
        resolv = Path("/etc/resolv.conf")
        if resolv.exists():
            try:
                for line in resolv.read_text(encoding="utf-8", errors="ignore").splitlines():
                    stripped = line.strip()
                    if stripped.startswith("nameserver"):
                        parts = stripped.split()
                        if len(parts) >= 2:
                            servers.append(parts[1])
            except OSError:
                pass
        return servers

    def _inspect_vpn_profile(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select OpenVPN or WireGuard Profile",
            "",
            "VPN Profiles (*.ovpn *.conf);;All Files (*)",
        )
        if not file_path:
            return
        try:
            text = Path(file_path).read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            QMessageBox.warning(self, "Read Error", str(exc))
            return

        remotes = []
        protocols = []
        ciphers = []
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            low = line.lower()
            if low.startswith("remote ") or low.startswith("endpoint"):
                remotes.append(line)
            elif low.startswith("proto "):
                protocols.append(line.split(None, 1)[1])
            elif low.startswith(("cipher ", "data-ciphers ")):
                ciphers.append(line)

        summary = [f"File: {Path(file_path).name}"]
        summary.append(f"Endpoints: {', '.join(remotes) if remotes else 'None found'}")
        if protocols:
            summary.append(f"Protocol: {', '.join(protocols)}")
        if ciphers:
            summary.append(f"Cipher: {', '.join(ciphers)}")

        QMessageBox.information(self, "VPN Profile Summary", "\n".join(summary))

    def refresh_data(self):
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        io_counters = psutil.net_io_counters(pernic=True)

        active_tunnels = []
        primary_ip = "Unavailable"
        total_rx = 0
        total_tx = 0

        self.if_table.setUpdatesEnabled(False)
        try:
            self.if_table.setRowCount(0)
            for iface in sorted(addrs.keys()):
                iface_addrs = addrs[iface]
                st = stats.get(iface)
                is_up = bool(st and st.isup)
                io = io_counters.get(iface)
                rx = io.bytes_recv if io else 0
                tx = io.bytes_sent if io else 0
                total_rx += rx
                total_tx += tx

                ipv4 = "—"
                for addr in iface_addrs:
                    if addr.family == socket.AF_INET:
                        ipv4 = addr.address
                        if is_up and not iface.startswith("lo") and primary_ip == "Unavailable":
                            primary_ip = addr.address
                        break

                is_tunnel = iface.lower().startswith(TUNNEL_PREFIXES)
                if is_tunnel and is_up:
                    active_tunnels.append(iface)

                row = self.if_table.rowCount()
                self.if_table.insertRow(row)
                self.if_table.setItem(row, 0, QTableWidgetItem(iface))
                self.if_table.setItem(row, 1, QTableWidgetItem("UP" if is_up else "DOWN"))
                self.if_table.setItem(row, 2, QTableWidgetItem(ipv4))
                self.if_table.setItem(row, 3, QTableWidgetItem("VPN / Tunnel" if is_tunnel else "Host Adapter"))
                self.if_table.setItem(row, 4, QTableWidgetItem(_fmt_bytes(rx)))
                self.if_table.setItem(row, 5, QTableWidgetItem(_fmt_bytes(tx)))
        finally:
            self.if_table.setUpdatesEnabled(True)

        if active_tunnels:
            self.status_badge.setText(f"Tunnel Active ({active_tunnels[0]})")
            self.status_badge.setStyleSheet(
                f"background-color: {MINT}33; color: {MINT}; border-radius: 12px;"
                " padding: 6px 14px; font-weight: 600; font-size: 12px;"
            )
            self.tunnel_lbl.setText(", ".join(active_tunnels))
        else:
            self.status_badge.setText("No Active VPN Tunnel")
            self.status_badge.setStyleSheet(
                f"background-color: {TEXT_FAINT}33; color: {TEXT_DIM}; border-radius: 12px;"
                " padding: 6px 14px; font-weight: 600; font-size: 12px;"
            )
            self.tunnel_lbl.setText("None active")

        self.ip_lbl.setText(primary_ip)
        dns = self._read_dns_servers()
        self.dns_lbl.setText(", ".join(dns[:2]) if dns else "System managed")
        self.traffic_lbl.setText(f"{_fmt_bytes(total_rx)} / {_fmt_bytes(total_tx)}")

        found_tools = [
            tool for tool in ("wg", "openvpn", "nmcli", "tailscale") if shutil.which(tool)
        ]
        if found_tools:
            self.cli_tools_lbl.setText(
                f"Detected local VPN CLI tools: {', '.join(found_tools)}. "
                "Tunnel connections managed via your system VPN client will appear above."
            )
        else:
            self.cli_tools_lbl.setText(
                "No standalone VPN CLI binaries (wg, openvpn, nmcli, tailscale) detected in PATH. "
                "Install WireGuard or OpenVPN to establish system tunnels."
            )
