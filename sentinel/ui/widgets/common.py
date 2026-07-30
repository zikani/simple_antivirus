"""Shared UI helper widgets."""

from PyQt5.QtCore import Qt
from PyQt5.QtGui import QCursor
from PyQt5.QtWidgets import QFrame, QLabel, QVBoxLayout, QHBoxLayout, QWidget

from sentinel.core.constants import (
    BLUE, BLUE_DIM, CORAL, CORAL_DIM, FONT_BODY, FONT_MONO, LINE, MINT, MINT_DIM,
    TEXT, TEXT_DIM, TEXT_FAINT,
)
from sentinel.ui.widgets.toggle_switch import ToggleSwitch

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


def make_icon_label(icon_name, bg_color, fg_color, size=32, css_class="quickIcon"):
    lbl = QLabel()
    lbl.setFixedSize(size, size)
    lbl.setAlignment(Qt.AlignCenter)
    lbl.setProperty("class", css_class)
    if get_icon and icon_name:
        # Convert hex color to color name for icon loader
        color_name = HEX_TO_COLOR_NAME.get(fg_color.upper(), "text")
        lbl.setPixmap(get_icon(icon_name, color_name, size).pixmap(size, size))
    else:
        lbl.setStyleSheet(
            f"background-color: {bg_color}; color: {fg_color}; border-radius: {size // 2 - 8}px;"
        )
    return lbl


def hline():
    line = QFrame()
    line.setFrameShape(QFrame.HLine)
    line.setProperty("class", "statDivider")
    line.setFixedHeight(1)
    line.setStyleSheet(f"background-color: {LINE}; border: none;")
    return line


class QuickCard(QFrame):
    def __init__(self, icon_name, bg, fg, title, desc, on_click=None):
        super().__init__()
        self.setProperty("class", "quickCard")
        self.setCursor(QCursor(Qt.PointingHandCursor))
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)
        lay.addWidget(make_icon_label(icon_name, bg, fg, 32))
        title_lbl = QLabel(title)
        title_lbl.setProperty("class", "quickTitle")
        desc_lbl = QLabel(desc)
        desc_lbl.setProperty("class", "quickDesc")
        desc_lbl.setWordWrap(True)
        lay.addWidget(title_lbl)
        lay.addWidget(desc_lbl)
        if on_click:
            self.mousePressEvent = lambda e: on_click()


class ModuleCard(QFrame):
    def __init__(self, icon_name, title, desc, checked=True, premium=False, on_toggle=None):
        super().__init__()
        self.premium = premium
        self.on_toggle = on_toggle
        self.setProperty("class", "moduleCard")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 16, 16, 16)
        outer.setSpacing(10)

        top = QHBoxLayout()
        self.icon = make_icon_label(icon_name, MINT_DIM, MINT, 32, "moduleIcon")
        self.toggle = ToggleSwitch(checked=checked and not premium)
        if premium:
            self.toggle.setEnabled(False)
        top.addWidget(self.icon)
        top.addStretch()
        top.addWidget(self.toggle)
        outer.addLayout(top)

        name_lbl = QLabel(title)
        name_lbl.setProperty("class", "moduleName")
        outer.addWidget(name_lbl)

        desc_lbl = QLabel(desc)
        desc_lbl.setProperty("class", "moduleDesc")
        desc_lbl.setWordWrap(True)
        outer.addWidget(desc_lbl)

        self.state_lbl = QLabel()
        outer.addWidget(self.state_lbl)

        self.toggle.toggled.connect(self._on_toggled)
        self._on_toggled(self.toggle.isChecked())

    def set_checked(self, checked):
        self.toggle.blockSignals(True)
        self.toggle.setChecked(checked and not self.premium)
        self.toggle.blockSignals(False)
        self._on_toggled(self.toggle.isChecked())

    def _on_toggled(self, checked):
        if checked:
            self.state_lbl.setText("Active")
            self.state_lbl.setProperty("class", "moduleStateOn")
            self.icon.setStyleSheet(
                f"background-color: {MINT_DIM}; color: {MINT}; border-radius: 9px;"
            )
        else:
            self.state_lbl.setText("Premium — off" if self.premium else "Turned off")
            self.state_lbl.setProperty("class", "moduleStateOff")
            self.icon.setStyleSheet(
                "background-color: rgba(148,168,196,26); color: #5C6B82; border-radius: 9px;"
            )
        self.state_lbl.style().unpolish(self.state_lbl)
        self.state_lbl.style().polish(self.state_lbl)
        if self.on_toggle:
            self.on_toggle(checked)


class LogRow(QWidget):
    TAG_COLORS = {
        "ok": (MINT_DIM, MINT),
        "warn": (AMBER_DIM, AMBER) if False else ("rgba(255,178,56,34)", "#FFB238"),
        "info": (BLUE_DIM, BLUE),
        "danger": (CORAL_DIM, CORAL),
    }

    def __init__(self, time_str, tag, text):
        super().__init__()
        from sentinel.core.constants import AMBER, AMBER_DIM
        self.TAG_COLORS["warn"] = (AMBER_DIM, AMBER)

        lay = QHBoxLayout(self)
        lay.setContentsMargins(8, 7, 8, 7)
        lay.setSpacing(10)

        time_lbl = QLabel(time_str)
        time_lbl.setStyleSheet(
            f"color: {TEXT_FAINT}; font-family: '{FONT_MONO}'; font-size: 12px;"
        )
        time_lbl.setFixedWidth(72)

        bg, fg = self.TAG_COLORS.get(tag.lower(), (BLUE_DIM, BLUE))
        tag_lbl = QLabel(tag.upper())
        tag_lbl.setStyleSheet(
            f"background-color: {bg}; color: {fg}; border-radius: 5px; padding: 1px 6px;"
            f"font-size: 10px; font-weight: 700; font-family: '{FONT_BODY}';"
        )
        tag_lbl.setFixedWidth(58)
        tag_lbl.setAlignment(Qt.AlignCenter)

        text_lbl = QLabel(text)
        text_lbl.setStyleSheet(
            f"color: {TEXT}; font-family: '{FONT_MONO}'; font-size: 12px;"
        )
        text_lbl.setWordWrap(True)

        lay.addWidget(time_lbl)
        lay.addWidget(tag_lbl)
        lay.addWidget(text_lbl, 1)
