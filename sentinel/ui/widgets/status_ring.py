"""Circular protection status indicator with optional radar sweep."""

from pathlib import Path
import sys

from PyQt6.QtCore import Qt, QTimer, QRectF
from PyQt6.QtGui import QColor, QPainter, QPen, QConicalGradient
from PyQt6.QtWidgets import QWidget, QLabel, QVBoxLayout

from sentinel.core.constants import AMBER, BLUE, CORAL, FONT_DISPLAY, LINE_STRONG, MINT, TEXT, TEXT_FAINT

ASSETS_DIR = Path(__file__).parent.parent.parent.parent / "assets"
if ASSETS_DIR.exists():
    sys.path.insert(0, str(ASSETS_DIR))
    try:
        from icons_loader import get_pixmap
    except ImportError:
        get_pixmap = None
else:
    get_pixmap = None


class StatusRing(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumSize(196, 196)
        self._progress = 94.0
        self._color = QColor(MINT)
        self._hex_color = MINT
        self._sweep_angle = 0
        self._sweeping = False

        self._track_pen = QPen(QColor(148, 168, 196, 60))
        self._track_pen.setWidth(6)
        self._track_pen.setCapStyle(Qt.PenCapStyle.RoundCap)

        self._fg_pen = QPen(self._color)
        self._fg_pen.setWidth(6)
        self._fg_pen.setCapStyle(Qt.PenCapStyle.RoundCap)

        self._sweep_c1 = QColor(BLUE)
        self._sweep_c1.setAlpha(0)
        self._sweep_c2 = QColor(BLUE)
        self._sweep_c2.setAlpha(130)
        self._sweep_pen = QPen()
        self._sweep_pen.setWidth(6)
        self._sweep_pen.setCapStyle(Qt.PenCapStyle.RoundCap)

        self.sweep_timer = QTimer(self)
        self.sweep_timer.timeout.connect(self._advance_sweep)

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(4)

        self.icon_lbl = QLabel()
        self.icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.icon_lbl.setFixedHeight(56)
        self._update_shield_icon(MINT)

        self.status_lbl = QLabel("Protected")
        self.status_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_lbl.setStyleSheet(
            f'font-family: "{FONT_DISPLAY}"; font-weight: 700; font-size: 16px; color: {TEXT}; background: transparent;'
        )

        self.sub_lbl = QLabel("No threats found")
        self.sub_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.sub_lbl.setStyleSheet(f"font-size: 11.5px; color: {TEXT_FAINT}; background: transparent;")

        layout.addWidget(self.icon_lbl)
        layout.addWidget(self.status_lbl)
        layout.addWidget(self.sub_lbl)

    def _update_shield_icon(self, hex_color: str):
        color_map = {
            MINT.upper(): ("shield_check", "mint"),
            AMBER.upper(): ("shield_check", "amber"),
            BLUE.upper(): ("shield_check", "blue"),
            CORAL.upper(): ("shield_alert", "coral"),
        }
        icon_name, color_name = color_map.get(hex_color.upper(), ("shield_check", "mint"))
        if get_pixmap:
            pix = get_pixmap(icon_name, color_name, 64).scaled(
                54, 54, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
            self.icon_lbl.setPixmap(pix)
            self.icon_lbl.setStyleSheet("background: transparent;")
        else:
            self.icon_lbl.setText("🛡")
            self.icon_lbl.setStyleSheet(f"font-size: 42px; color: {hex_color}; background: transparent;")

    def set_progress(self, value):
        self._progress = max(0.0, min(100.0, value))
        self.update()

    def set_color(self, hex_color):
        self._hex_color = hex_color
        self._color = QColor(hex_color)
        self._fg_pen.setColor(self._color)
        self._update_shield_icon(hex_color)
        self.update()

    def start_sweep(self):
        self._sweeping = True
        self.sweep_timer.start(16)

    def stop_sweep(self):
        self._sweeping = False
        self.sweep_timer.stop()
        self.update()

    def _advance_sweep(self):
        self._sweep_angle = (self._sweep_angle + 6) % 360
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        side = min(self.width(), self.height())
        margin = 10
        rect = QRectF(
            (self.width() - side) / 2 + margin,
            (self.height() - side) / 2 + margin,
            side - 2 * margin,
            side - 2 * margin,
        )

        p.setPen(self._track_pen)
        p.drawArc(rect, 0, 360 * 16)

        if self._sweeping:
            gradient = QConicalGradient(rect.center(), -self._sweep_angle)
            gradient.setColorAt(0.0, self._sweep_c2)
            gradient.setColorAt(0.12, self._sweep_c2)
            gradient.setColorAt(0.30, self._sweep_c1)
            gradient.setColorAt(1.0, self._sweep_c1)
            self._sweep_pen.setBrush(gradient)
            p.setPen(self._sweep_pen)
            p.drawArc(rect, 0, 360 * 16)

        p.setPen(self._fg_pen)
        span = int(360 * 16 * (self._progress / 100.0))
        p.drawArc(rect, 90 * 16, -span)
