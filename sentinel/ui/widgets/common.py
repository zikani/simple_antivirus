"""Shared UI helper widgets."""

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import QFrame, QLabel, QVBoxLayout, QHBoxLayout, QWidget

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


def make_icon_label(icon_name, bg_color, fg_color, size=48, css_class="quickIcon", glyph_size=None):
    lbl = QLabel()
    lbl.setFixedSize(size, size)
    lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
    lbl.setProperty("class", css_class)
    radius = max(10, size // 4)
    lbl.setStyleSheet(
        f"background-color: {bg_color}; color: {fg_color}; border-radius: {radius}px;"
    )
    if get_icon and icon_name:
        color_name = HEX_TO_COLOR_NAME.get(fg_color.upper(), "text")
        render_size = glyph_size or max(28, int(size * 0.68))
        # Choose closest generated PNG size for sharp scaling
        supported = (16, 20, 24, 32, 48, 64, 96, 128, 256)
        asset_size = next((s for s in supported if s >= render_size), 64)
        pixmap = get_icon(icon_name, color_name, asset_size).pixmap(render_size, render_size)
        lbl.setPixmap(pixmap)
    return lbl


def hline():
    line = QFrame()
    line.setFrameShape(QFrame.Shape.HLine)
    line.setProperty("class", "statDivider")
    line.setFixedHeight(1)
    line.setStyleSheet(f"background-color: {LINE}; border: none;")
    return line


class QuickCard(QFrame):
    def __init__(self, icon_name, bg, fg, title, desc, on_click=None):
        super().__init__()
        self.setProperty("class", "quickCard")
        self.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)
        lay.addWidget(make_icon_label(icon_name, bg, fg, size=48, glyph_size=32))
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
        self.on_toggle = on_toggle
        self.setProperty("class", "moduleCard")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 16, 16, 16)
        outer.setSpacing(10)

        top = QHBoxLayout()
        self.icon = make_icon_label(icon_name, MINT_DIM, MINT, size=46, css_class="moduleIcon", glyph_size=30)
        self.toggle = ToggleSwitch(checked=checked)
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
        self._update_state_ui(self.toggle.isChecked())

    def set_checked(self, checked):
        self.toggle.blockSignals(True)
        self.toggle.setChecked(bool(checked))
        self.toggle.blockSignals(False)
        self._update_state_ui(bool(checked))

    def _update_state_ui(self, checked):
        if checked:
            self.state_lbl.setText("Active")
            self.state_lbl.setProperty("class", "moduleStateOn")
            self.icon.setStyleSheet(
                f"background-color: {MINT_DIM}; color: {MINT}; border-radius: 12px;"
            )
        else:
            self.state_lbl.setText("Turned off")
            self.state_lbl.setProperty("class", "moduleStateOff")
            self.icon.setStyleSheet(
                "background-color: rgba(148,168,196,26); color: #5C6B82; border-radius: 12px;"
            )
        self.state_lbl.style().unpolish(self.state_lbl)
        self.state_lbl.style().polish(self.state_lbl)

    def _on_toggled(self, checked):
        self._update_state_ui(checked)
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
        tag_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

        text_lbl = QLabel(text)
        text_lbl.setStyleSheet(
            f"color: {TEXT}; font-family: '{FONT_MONO}'; font-size: 12px;"
        )
        text_lbl.setWordWrap(True)

        lay.addWidget(time_lbl)
        lay.addWidget(tag_lbl)
        lay.addWidget(text_lbl, 1)
