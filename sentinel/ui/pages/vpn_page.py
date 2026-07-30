"""VPN page - secure browsing with encrypted connection."""

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QCursor
from PyQt5.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.constants import (
    AMBER,
    BLUE,
    CORAL,
    FONT_DISPLAY,
    MINT,
    TEXT,
    TEXT_DIM,
    TEXT_FAINT,
)

# Import icon loader
import sys
from pathlib import Path
ASSETS_DIR = Path(__file__).parent.parent.parent.parent / "assets"

# Color name mapping for icon loader
HEX_TO_COLOR_NAME = {
    "#1FE3A8": "mint",
    "#4C8DFF": "blue", 
    "#FFB238": "amber",
    "#FF5266": "coral",
    "#E7EDF5": "text",
    "#8C9BB3": "dim",
    "#5C6B82": "faint",
    "#062017": "dark",
    "#FFFFFF": "white",
}

if ASSETS_DIR.exists():
    sys.path.insert(0, str(ASSETS_DIR))
    try:
        from icons_loader import get_icon
    except ImportError:
        get_icon = None
else:
    get_icon = None


class VPNPage(QWidget):
    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window
        self.connected = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        scroll.setWidget(content)
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(34, 22, 34, 40)
        content_layout.setSpacing(0)

        content_layout.addLayout(self._build_topbar())
        content_layout.addSpacing(22)
        content_layout.addLayout(self._section_head("Connection status", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_connection_card())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Server locations", "View all"))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_server_list())
        content_layout.addSpacing(28)
        content_layout.addLayout(self._section_head("Connection stats", ""))
        content_layout.addSpacing(12)
        content_layout.addWidget(self._build_connection_stats())
        content_layout.addStretch()

        layout.addWidget(scroll)

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("VPN")
        title.setObjectName("pageTitle")
        row.addWidget(title)
        row.addStretch()
        return row

    def _section_head(self, title, link_text):
        row = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setObjectName("sectionHead")
        row.addWidget(lbl)
        row.addStretch()
        if link_text:
            link = QLabel(link_text)
            link.setObjectName("sectionLink")
            link.setCursor(QCursor(Qt.PointingHandCursor))
            row.addWidget(link)
        return row

    def _build_connection_card(self):
        card = QFrame()
        card.setObjectName("vpnConnectionCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 24, 24, 24)
        card_layout.setSpacing(16)

        header = QHBoxLayout()
        icon = QLabel("🛡️")
        icon.setStyleSheet(f"font-size: 32px; background: transparent;")
        title = QLabel("VPN Connection")
        title.setObjectName("cardTitle")
        title.setStyleSheet(f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 18px; color: {TEXT};")
        
        status_badge = QLabel("Disconnected")
        status_badge.setObjectName("vpnStatusBadge")
        status_badge.setStyleSheet(f"""
            background-color: {TEXT_FAINT}33;
            color: {TEXT_DIM};
            border-radius: 12px;
            padding: 6px 14px;
            font-weight: 600;
            font-size: 12px;
        """)

        header.addWidget(icon)
        header.addWidget(title)
        header.addStretch()
        header.addWidget(status_badge)

        desc = QLabel("Connect to a VPN server to encrypt your internet traffic and protect your privacy.")
        desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")
        desc.setWordWrap(True)

        current_server = QHBoxLayout()
        current_server.setSpacing(12)
        
        server_icon = QLabel("🌐")
        server_icon.setStyleSheet(f"font-size: 20px; background: transparent;")
        
        server_info = QVBoxLayout()
        server_info.setSpacing(4)
        server_label = QLabel("Not connected")
        server_label.setStyleSheet(f"color: {TEXT}; font-size: 14px; font-weight: 600;")
        server_ip = QLabel("Your IP: 192.168.1.100")
        server_ip.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        
        server_info.addWidget(server_label)
        server_info.addWidget(server_ip)

        current_server.addWidget(server_icon)
        current_server.addLayout(server_info)
        current_server.addStretch()

        connect_btn = QPushButton("Connect")
        connect_btn.setObjectName("vpnConnectBtn")
        connect_btn.setCursor(QCursor(Qt.PointingHandCursor))
        connect_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {MINT};
                color: #062017;
                border: none;
                border-radius: 8px;
                padding: 12px 32px;
                font-weight: 600;
                font-size: 14px;
            }}
            QPushButton:hover {{
                background-color: #3EF0BE;
            }}
        """)
        connect_btn.clicked.connect(self._toggle_connection)

        card_layout.addLayout(header)
        card_layout.addWidget(desc)
        card_layout.addSpacing(16)
        card_layout.addLayout(current_server)
        card_layout.addSpacing(16)
        card_layout.addWidget(connect_btn)

        self.status_badge = status_badge
        self.server_label = server_label
        self.server_ip = server_ip
        self.connect_btn = connect_btn

        return card

    def _toggle_connection(self):
        self.connected = not self.connected
        
        if self.connected:
            self.status_badge.setText("Connected")
            self.status_badge.setStyleSheet(f"""
                background-color: {MINT}33;
                color: {MINT};
                border-radius: 12px;
                padding: 6px 14px;
                font-weight: 600;
                font-size: 12px;
            """)
            self.server_label.setText("United States - New York")
            self.server_ip.setText("VPN IP: 45.33.32.156")
            self.connect_btn.setText("Disconnect")
            self.connect_btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: {CORAL};
                    color: white;
                    border: none;
                    border-radius: 8px;
                    padding: 12px 32px;
                    font-weight: 600;
                    font-size: 14px;
                }}
                QPushButton:hover {{
                    background-color: #FF6B7D;
                }}
            """)
        else:
            self.status_badge.setText("Disconnected")
            self.status_badge.setStyleSheet(f"""
                background-color: {TEXT_FAINT}33;
                color: {TEXT_DIM};
                border-radius: 12px;
                padding: 6px 14px;
                font-weight: 600;
                font-size: 12px;
            """)
            self.server_label.setText("Not connected")
            self.server_ip.setText("Your IP: 192.168.1.100")
            self.connect_btn.setText("Connect")
            self.connect_btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: {MINT};
                    color: #062017;
                    border: none;
                    border-radius: 8px;
                    padding: 12px 32px;
                    font-weight: 600;
                    font-size: 14px;
                }}
                QPushButton:hover {{
                    background-color: #3EF0BE;
                }}
            """)

    def _build_server_list(self):
        container = QFrame()
        container.setObjectName("serverContainer")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(8)

        servers = [
            ("United States", "New York", "🇺🇸", 45, MINT),
            ("United Kingdom", "London", "🇬🇧", 89, MINT),
            ("Germany", "Frankfurt", "🇩🇪", 67, MINT),
            ("Japan", "Tokyo", "🇯🇵", 156, AMBER),
            ("Australia", "Sydney", "🇦🇺", 234, CORAL),
            ("Canada", "Toronto", "🇨🇦", 78, MINT),
        ]

        for country, city, flag, ping, color in servers:
            server_item = self._build_server_item(country, city, flag, ping, color)
            layout.addWidget(server_item)

        return container

    def _build_server_item(self, country, city, flag, ping, color):
        item = QFrame()
        item.setObjectName("serverItem")
        layout = QHBoxLayout(item)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)

        flag_lbl = QLabel(flag)
        flag_lbl.setStyleSheet(f"font-size: 24px; background: transparent;")

        location_layout = QVBoxLayout()
        location_layout.setSpacing(4)
        country_lbl = QLabel(country)
        country_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px; font-weight: 600;")
        city_lbl = QLabel(city)
        city_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        
        location_layout.addWidget(country_lbl)
        location_layout.addWidget(city_lbl)

        ping_lbl = QLabel(f"{ping}ms")
        ping_lbl.setStyleSheet(f"color: {color}; font-size: 12px; font-weight: 600;")

        connect_btn = QPushButton("Connect")
        connect_btn.setObjectName("serverConnectBtn")
        connect_btn.setCursor(QCursor(Qt.PointingHandCursor))
        connect_btn.setStyleSheet(f"""
            QPushButton {{
                background: transparent;
                color: {BLUE};
                border: 1px solid {BLUE};
                border-radius: 6px;
                padding: 6px 16px;
                font-size: 11px;
                font-weight: 600;
            }}
            QPushButton:hover {{
                background: {BLUE}11;
            }}
        """)

        layout.addWidget(flag_lbl)
        layout.addLayout(location_layout, 1)
        layout.addWidget(ping_lbl)
        layout.addWidget(connect_btn)

        return item

    def _build_connection_stats(self):
        container = QFrame()
        container.setObjectName("statsContainer")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(16)

        stats_row = QHBoxLayout()
        stats_row.setSpacing(16)
        
        upload_stat = self._build_stat("Upload", "0 MB/s", TEXT_DIM)
        download_stat = self._build_stat("Download", "0 MB/s", TEXT_DIM)
        duration_stat = self._build_stat("Duration", "0:00:00", TEXT_DIM)
        
        stats_row.addWidget(upload_stat)
        stats_row.addWidget(download_stat)
        stats_row.addWidget(duration_stat)

        protocol_info = QHBoxLayout()
        protocol_info.setSpacing(24)
        
        protocol = self._build_info("Protocol", "OpenVPN")
        encryption = self._build_info("Encryption", "AES-256")
        dns = self._build_info("DNS", "Secure DNS")
        
        protocol_info.addLayout(protocol)
        protocol_info.addLayout(encryption)
        protocol_info.addLayout(dns)

        layout.addLayout(stats_row)
        layout.addLayout(protocol_info)

        self.upload_stat = upload_stat
        self.download_stat = download_stat
        self.duration_stat = duration_stat

        return container

    def _build_stat(self, label, value, color):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        
        val_lbl = QLabel(value)
        val_lbl.setStyleSheet(f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 20px; color: {color};")
        
        lbl_lbl = QLabel(label)
        lbl_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")
        
        layout.addWidget(val_lbl)
        layout.addWidget(lbl_lbl)
        return widget

    def _build_info(self, label, value):
        layout = QVBoxLayout()
        layout.setSpacing(4)
        
        val_lbl = QLabel(value)
        val_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px; font-weight: 600;")
        
        lbl_lbl = QLabel(label)
        lbl_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 11px;")
        
        layout.addWidget(val_lbl)
        layout.addWidget(lbl_lbl)
        return layout
