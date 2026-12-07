"""Shared UI helper widgets with modern glass-card styling and high-contrast typography."""

from pathlib import Path
import sys

from PyQt6.QtCore import QRectF, Qt
from PyQt6.QtGui import QColor, QCursor, QIcon, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap
from PyQt6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout, QWidget

from sentinel.core.constants import (
    AMBER,
    AMBER_DIM,
    BLUE,
    BLUE_DIM,
    CORAL,
    CORAL_DIM,
    FONT_BODY,
    FONT_MONO,
    LINE,
    MINT,
    MINT_DIM,
    TEXT,
    TEXT_DIM,
    TEXT_FAINT,
)
from sentinel.ui.widgets.toggle_switch import ToggleSwitch
from sentinel.utils.paths import assets_dir

ASSETS_DIR = assets_dir()

HEX_TO_COLOR_NAME = {
    "#1FE3A8": "mint",
    "#4C8DFF": "blue",
    "#FFB238": "amber",
    "#FF5266": "coral",
    "#E7EDF5": "text",
    "#F1F5FA": "text",
    "#8C9BB3": "dim",
    "#AAB9CE": "dim",
    "#5C6B82": "faint",
    "#8395AE": "faint",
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


def make_calendar_icon(color_hex: str = TEXT, size: int = 20) -> QIcon:
    """Render a crisp vector calendar-clock icon matching Sentinel's stroke weight."""
    pix = QPixmap(size, size)
    pix.fill(Qt.GlobalColor.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(color_hex))
    pen.setWidthF(max(1.5, size / 12.0))
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)

    pad = size * 0.14
    top = size * 0.22
    w = size - 2 * pad
    h = size - top - pad
    p.drawRoundedRect(QRectF(pad, top, w, h), size * 0.14, size * 0.14)
    p.drawLine(int(pad), int(top + h * 0.30), int(pad + w), int(top + h * 0.30))
    # Calendar rings
    p.drawLine(int(size * 0.34), int(pad * 0.75), int(size * 0.34), int(top + size * 0.06))
    p.drawLine(int(size * 0.66), int(pad * 0.75), int(size * 0.66), int(top + size * 0.06))
    # Small check/dot inside calendar
    p.drawLine(int(size * 0.36), int(size * 0.66), int(size * 0.46), int(size * 0.75))
    p.drawLine(int(size * 0.46), int(size * 0.75), int(size * 0.64), int(size * 0.56))
    p.end()
    return QIcon(pix)


def _set_icon_pixmap(lbl: QLabel, icon_name: str, color_name: str, render_size: int) -> None:
    if not (get_icon and icon_name):
        return
    supported = (16, 20, 24, 32, 48, 64, 96, 128, 256)
    asset_size = next((s for s in supported if s >= render_size), 64)
    pixmap = get_icon(icon_name, color_name, asset_size).pixmap(render_size, render_size)
    lbl.setPixmap(pixmap)


def make_icon_label(icon_name, bg_color, fg_color, size=48, css_class="quickIcon", glyph_size=None):
    lbl = QLabel()
    lbl.setFixedSize(size, size)
    lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
    lbl.setProperty("class", css_class)
    radius = max(11, size // 4)
    lbl.setStyleSheet(
        f"background-color: {bg_color}; color: {fg_color}; "
        f"border: 1px solid rgba(255, 255, 255, 26); border-radius: {radius}px;"
    )
    if get_icon and icon_name:
        color_name = HEX_TO_COLOR_NAME.get(fg_color.upper(), "text")
        render_size = glyph_size or max(28, int(size * 0.66))
        _set_icon_pixmap(lbl, icon_name, color_name, render_size)
    return lbl


def hline():
    line = QFrame()
    line.setFrameShape(QFrame.Shape.HLine)
    line.setProperty("class", "statDivider")
    line.setFixedHeight(1)
    line.setStyleSheet(f"background-color: {LINE}; border: none;")
    return line


def _paint_glass_sheen(widget: QWidget, radius: int, top_alpha: int = 34, accent_hex: str | None = None):
    """Paint a delicate top-edge glass reflection inside a rounded card."""
    p = QPainter(widget)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    rect = QRectF(widget.rect()).adjusted(1.0, 1.0, -1.0, -1.0)
    path = QPainterPath()
    path.addRoundedRect(rect, radius, radius)
    p.setClipPath(path)

    sheen = QLinearGradient(0, 0, 0, min(52.0, rect.height() * 0.45))
    sheen_color = QColor(accent_hex) if accent_hex else QColor(225, 238, 255)
    sheen_color.setAlpha(top_alpha)
    sheen.setColorAt(0.0, sheen_color)
    sheen_fade = QColor(sheen_color)
    sheen_fade.setAlpha(0)
    sheen.setColorAt(1.0, sheen_fade)
    p.fillRect(QRectF(rect.left(), rect.top(), rect.width(), min(52.0, rect.height() * 0.45)), sheen)

    highlight_pen = QPen(QColor(255, 255, 255, 34))
    highlight_pen.setWidth(1)
    p.setPen(highlight_pen)
    p.drawLine(
        int(rect.left() + radius),
        int(rect.top()),
        int(rect.right() - radius),
        int(rect.top()),
    )


class QuickCard(QFrame):
    def __init__(self, icon_name, bg, fg, title, desc, on_click=None):
        super().__init__()
        self.setProperty("class", "quickCard")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(8)

        top = QHBoxLayout()
        top.setSpacing(8)
        top.addWidget(make_icon_label(icon_name, bg, fg, size=44, glyph_size=28))
        top.addStretch()
        if get_icon:
            chev = QLabel()
            chev.setFixedSize(18, 18)
            chev.setAlignment(Qt.AlignmentFlag.AlignCenter)
            chev.setPixmap(get_icon("chevron_right", "dim", 24).pixmap(18, 18))
            chev.setStyleSheet("background: transparent;")
            top.addWidget(chev, 0, Qt.AlignmentFlag.AlignTop)
        lay.addLayout(top)

        title_lbl = QLabel(title)
        title_lbl.setProperty("class", "quickTitle")
        title_lbl.setWordWrap(True)
        desc_lbl = QLabel(desc)
        desc_lbl.setProperty("class", "quickDesc")
        desc_lbl.setWordWrap(True)
        lay.addWidget(title_lbl)
        lay.addWidget(desc_lbl)
        lay.addStretch()
        if on_click:
            self.mousePressEvent = lambda e: on_click()

    def paintEvent(self, event):
        super().paintEvent(event)
        _paint_glass_sheen(self, radius=16, top_alpha=24)


class ModuleCard(QFrame):
    def __init__(self, icon_name, title, desc, checked=True, premium=False, on_toggle=None):
        super().__init__()
        self.icon_name = icon_name
        self.on_toggle = on_toggle
        self._active = bool(checked)
        self.setProperty("class", "moduleCard")
        self.setProperty("active", self._active)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 14, 16, 14)
        outer.setSpacing(8)

        top = QHBoxLayout()
        self.icon = make_icon_label(
            icon_name, MINT_DIM, MINT, size=44, css_class="moduleIcon", glyph_size=28
        )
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
        outer.addWidget(desc_lbl, 1)

        footer_div = QFrame()
        footer_div.setFixedHeight(1)
        footer_div.setStyleSheet("background-color: rgba(168, 198, 236, 30); border: none;")
        outer.addWidget(footer_div)

        footer = QHBoxLayout()
        footer.setContentsMargins(0, 2, 0, 0)
        footer.setSpacing(7)
        self._state_dot = QLabel("●")
        self._state_dot.setFixedWidth(12)
        self.state_lbl = QLabel()
        footer.addWidget(self._state_dot)
        footer.addWidget(self.state_lbl)
        footer.addStretch()
        outer.addLayout(footer)

        self.toggle.toggled.connect(self._on_toggled)
        self._update_state_ui(self.toggle.isChecked())

    def set_checked(self, checked):
        self.toggle.blockSignals(True)
        self.toggle.setChecked(bool(checked))
        self.toggle.blockSignals(False)
        self._update_state_ui(bool(checked))

    def _update_state_ui(self, checked):
        self._active = bool(checked)
        self.setProperty("active", self._active)
        self.style().unpolish(self)
        self.style().polish(self)

        if self._active:
            self.state_lbl.setText("Active")
            self.state_lbl.setProperty("class", "moduleStateOn")
            self._state_dot.setStyleSheet(f"color: {MINT}; font-size: 10px; background: transparent;")
            self.icon.setStyleSheet(
                f"background-color: {MINT_DIM}; color: {MINT}; "
                "border: 1px solid rgba(31, 227, 168, 86); border-radius: 11px;"
            )
            _set_icon_pixmap(self.icon, self.icon_name, "mint", 28)
        else:
            self.state_lbl.setText("Turned off")
            self.state_lbl.setProperty("class", "moduleStateOff")
            self._state_dot.setStyleSheet(f"color: {TEXT_FAINT}; font-size: 10px; background: transparent;")
            self.icon.setStyleSheet(
                "background-color: rgba(148, 168, 196, 26); color: #8395AE; "
                "border: 1px solid rgba(168, 198, 236, 40); border-radius: 11px;"
            )
            _set_icon_pixmap(self.icon, self.icon_name, "dim", 28)
        self.state_lbl.style().unpolish(self.state_lbl)
        self.state_lbl.style().polish(self.state_lbl)
        self.update()

    def _on_toggled(self, checked):
        self._update_state_ui(checked)
        if self.on_toggle:
            self.on_toggle(checked)

    def paintEvent(self, event):
        super().paintEvent(event)
        _paint_glass_sheen(
            self,
            radius=16,
            top_alpha=32 if self._active else 20,
            accent_hex=MINT if self._active else None,
        )


class LogRow(QWidget):
    TAG_COLORS = {
        "ok": (MINT_DIM, MINT),
        "warn": (AMBER_DIM, AMBER),
        "info": (BLUE_DIM, BLUE),
        "danger": (CORAL_DIM, CORAL),
    }

    def __init__(self, time_str, tag, text):
        super().__init__()

        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 8, 10, 8)
        lay.setSpacing(12)

        time_lbl = QLabel(time_str)
        time_lbl.setStyleSheet(
            f"color: {TEXT_FAINT}; font-family: '{FONT_MONO}'; font-size: 12px;"
        )
        time_lbl.setFixedWidth(74)

        bg, fg = self.TAG_COLORS.get(tag.lower(), (BLUE_DIM, BLUE))
        tag_lbl = QLabel(tag.upper())
        tag_lbl.setStyleSheet(
            f"background-color: {bg}; color: {fg}; border: 1px solid {fg}44; "
            f"border-radius: 6px; padding: 2px 6px; "
            f"font-size: 10px; font-weight: 700; font-family: '{FONT_BODY}';"
        )
        tag_lbl.setFixedWidth(62)
        tag_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

        text_lbl = QLabel(text)
        text_lbl.setStyleSheet(
            f"color: {TEXT}; font-family: '{FONT_MONO}'; font-size: 12px;"
        )
        text_lbl.setWordWrap(True)

        lay.addWidget(time_lbl)
        lay.addWidget(tag_lbl)
        lay.addWidget(text_lbl, 1)
