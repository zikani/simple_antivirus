"""Circular protection status indicator with smooth progress, idle orbit, and scan radar sweep."""

import math
from pathlib import Path
import sys

from PyQt6.QtCore import QEasingCurve, QPropertyAnimation, QRectF, Qt, QTimer, pyqtProperty
from PyQt6.QtGui import QBrush, QColor, QConicalGradient, QPainter, QPen
from PyQt6.QtWidgets import QLabel, QVBoxLayout, QWidget

from sentinel.core.constants import AMBER, BLUE, CORAL, FONT_DISPLAY, MINT, TEXT, TEXT_DIM
from sentinel.utils.paths import assets_dir

ASSETS_DIR = assets_dir()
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
        self.setMinimumSize(216, 216)
        self.setFixedSize(216, 216)
        self._progress = 100.0
        self._target_progress = 100.0
        self._color = QColor(MINT)
        self._hex_color = MINT
        self._sweep_angle = 0.0
        self._orbit_angle = 0.0
        self._pulse_phase = 0.0
        self._sweeping = False
        self._idle_pulse_enabled = True

        self._track_pen = QPen(QColor(148, 168, 196, 60))
        self._track_pen.setWidth(6)
        self._track_pen.setCapStyle(Qt.PenCapStyle.RoundCap)

        self._fg_pen = QPen(self._color)
        self._fg_pen.setWidth(6)
        self._fg_pen.setCapStyle(Qt.PenCapStyle.RoundCap)

        self._orbit_color = QColor(MINT)
        self._orbit_color.setAlpha(210)
        self._orbit_pen = QPen(self._orbit_color)
        self._orbit_pen.setWidth(3)
        self._orbit_pen.setCapStyle(Qt.PenCapStyle.RoundCap)

        self._glow_color = QColor(MINT)
        self._glow_color.setAlpha(45)
        self._glow_pen = QPen(self._glow_color)
        self._glow_pen.setWidth(10)

        self._sweep_c1 = QColor(BLUE)
        self._sweep_c1.setAlpha(0)
        self._sweep_c2 = QColor(BLUE)
        self._sweep_c2.setAlpha(210)
        self._sweep_pen = QPen()
        self._sweep_pen.setWidth(5)
        self._sweep_pen.setCapStyle(Qt.PenCapStyle.RoundCap)

        self._sweep_head_pen = QPen(QColor(BLUE))
        self._sweep_head_pen.setWidth(5)
        self._sweep_head_pen.setCapStyle(Qt.PenCapStyle.RoundCap)

        self._progress_anim = QPropertyAnimation(self, b"ringProgress", self)
        self._progress_anim.setDuration(260)
        self._progress_anim.setEasingCurve(QEasingCurve.Type.OutCubic)

        self.sweep_timer = QTimer(self)
        self.sweep_timer.timeout.connect(self._advance_sweep)

        self._idle_timer = QTimer(self)
        self._idle_timer.timeout.connect(self._advance_idle)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(2)

        self.icon_lbl = QLabel()
        self.icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.icon_lbl.setFixedHeight(46)
        self._update_shield_icon(MINT)

        self.status_lbl = QLabel("Protected")
        self.status_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_lbl.setStyleSheet(
            f'font-family: "{FONT_DISPLAY}"; font-weight: 700; font-size: 16px; color: {TEXT}; background: transparent;'
        )

        self.sub_lbl = QLabel("No threats found")
        self.sub_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.sub_lbl.setWordWrap(True)
        self.sub_lbl.setMinimumHeight(30)
        self.sub_lbl.setStyleSheet(f"font-size: 11px; color: {TEXT_DIM}; background: transparent;")

        layout.addWidget(self.icon_lbl)
        layout.addWidget(self.status_lbl)
        layout.addWidget(self.sub_lbl)

    def getRingProgress(self) -> float:
        return self._progress

    def setRingProgress(self, value: float):
        self._progress = max(0.0, min(100.0, float(value)))
        self.update()

    ringProgress = pyqtProperty(float, getRingProgress, setRingProgress)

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
                44, 44, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
            self.icon_lbl.setPixmap(pix)
            self.icon_lbl.setStyleSheet("background: transparent;")
        else:
            self.icon_lbl.setText("🛡")
            self.icon_lbl.setStyleSheet(f"font-size: 36px; color: {hex_color}; background: transparent;")

    def _sync_idle_timer(self):
        should_run = self._idle_pulse_enabled and not self._sweeping and self.isVisible()
        if should_run:
            if not self._idle_timer.isActive():
                self._idle_timer.start(30)
        else:
            if self._idle_timer.isActive():
                self._idle_timer.stop()

    def showEvent(self, event):
        super().showEvent(event)
        self._sync_idle_timer()

    def hideEvent(self, event):
        super().hideEvent(event)
        if self._idle_timer.isActive():
            self._idle_timer.stop()

    def set_idle_pulse(self, enabled: bool):
        self._idle_pulse_enabled = bool(enabled)
        self._sync_idle_timer()
        self.update()

    def set_progress(self, value: float, animate: bool = True):
        target = max(0.0, min(100.0, float(value)))
        self._target_progress = target
        if not animate or not self.isVisible():
            self._progress_anim.stop()
            self._progress = target
            self.update()
            return
        if abs(target - self._progress) < 0.5:
            self._progress_anim.stop()
            self._progress = target
            self.update()
            return
        self._progress_anim.stop()
        self._progress_anim.setStartValue(float(self._progress))
        self._progress_anim.setEndValue(target)
        self._progress_anim.start()

    def set_color(self, hex_color: str):
        self._hex_color = hex_color
        self._color = QColor(hex_color)
        self._fg_pen.setColor(self._color)
        self._orbit_color = QColor(hex_color)
        self._orbit_color.setAlpha(210)
        self._orbit_pen.setColor(self._orbit_color)
        self._glow_color = QColor(hex_color)
        self._glow_color.setAlpha(45)
        self._glow_pen.setColor(self._glow_color)
        self._update_shield_icon(hex_color)
        self.update()

    def start_sweep(self):
        self._sweeping = True
        self._sync_idle_timer()
        self.sweep_timer.start(16)
        self.update()

    def stop_sweep(self):
        self._sweeping = False
        self.sweep_timer.stop()
        self._sync_idle_timer()
        self.update()

    def stop_animations(self):
        self._progress_anim.stop()
        self.sweep_timer.stop()
        self._idle_timer.stop()

    def _advance_sweep(self):
        self._sweep_angle = (self._sweep_angle + 6.0) % 360.0
        self.update()

    def _advance_idle(self):
        self._orbit_angle = (self._orbit_angle + 2.2) % 360.0
        self._pulse_phase = (self._pulse_phase + 0.08) % (2.0 * math.pi)
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        side = min(self.width(), self.height())
        margin = 12
        rect = QRectF(
            (self.width() - side) / 2 + margin,
            (self.height() - side) / 2 + margin,
            side - 2 * margin,
            side - 2 * margin,
        )

        # Subtle translucent glass disc inside the ring
        p.save()
        p.setPen(QPen(QColor(186, 214, 248, 28), 1))
        p.setBrush(QBrush(QColor(12, 21, 36, 155)))
        p.drawEllipse(rect.adjusted(4, 4, -4, -4))
        p.restore()

        # Subtle breathing glow halo when active
        if self._idle_pulse_enabled or self._sweeping:
            pulse_alpha = int(28 + 26 * (0.5 + 0.5 * math.sin(self._pulse_phase)))
            self._glow_color.setAlpha(pulse_alpha)
            self._glow_pen.setColor(self._glow_color)
            p.setPen(self._glow_pen)
            p.drawArc(rect, 0, 360 * 16)

        # Base circular track
        p.setPen(self._track_pen)
        p.drawArc(rect, 0, 360 * 16)

        # Primary progress arc
        if self._progress > 0.0:
            p.setPen(self._fg_pen)
            span = int(360 * 16 * (self._progress / 100.0))
            p.drawArc(rect, 90 * 16, -span)

        if self._sweeping:
            # Draw high-contrast radar sweep on inner track so foreground arc never hides it
            inner_rect = rect.adjusted(8, 8, -8, -8)
            gradient = QConicalGradient(inner_rect.center(), -self._sweep_angle)
            gradient.setColorAt(0.0, self._sweep_c2)
            gradient.setColorAt(0.18, self._sweep_c2)
            gradient.setColorAt(0.40, self._sweep_c1)
            gradient.setColorAt(1.0, self._sweep_c1)
            self._sweep_pen.setBrush(gradient)
            p.setPen(self._sweep_pen)
            p.drawArc(inner_rect, 0, 360 * 16)

            p.setPen(self._sweep_head_pen)
            p.drawArc(inner_rect, int((90 - self._sweep_angle) * 16), -42 * 16)
        elif self._idle_pulse_enabled:
            # Subtle orbiting sentinel arc on inner track while actively protecting
            inner_rect = rect.adjusted(7, 7, -7, -7)
            p.setPen(self._orbit_pen)
            p.drawArc(inner_rect, int((90 - self._orbit_angle) * 16), -46 * 16)
