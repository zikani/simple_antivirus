"""Pill-shaped on/off toggle switch with smooth knob and track animation."""

from PyQt6.QtCore import QEasingCurve, QPropertyAnimation, QRectF, QSize, Qt, pyqtProperty
from PyQt6.QtGui import QColor, QCursor, QPainter
from PyQt6.QtWidgets import QCheckBox

from sentinel.core.constants import MINT


class ToggleSwitch(QCheckBox):
    def __init__(self, checked=True, parent=None):
        super().__init__(parent)
        self.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.setFixedSize(38, 22)
        self._knob_x = 19.0 if checked else 3.0
        self._on_color = QColor(MINT)
        self._off_color = QColor(90, 104, 128)
        self._knob_color = QColor("#ffffff")

        self.anim = QPropertyAnimation(self, b"knobPos", self)
        self.anim.setDuration(180)
        self.anim.setEasingCurve(QEasingCurve.Type.OutCubic)

        super().setChecked(bool(checked))
        self.toggled.connect(self._animate)

    def sizeHint(self) -> QSize:
        return QSize(38, 22)

    def minimumSizeHint(self) -> QSize:
        return QSize(38, 22)

    def hitButton(self, pos) -> bool:
        return self.rect().contains(pos)

    def setChecked(self, checked: bool):
        target_checked = bool(checked)
        blocked = self.signalsBlocked()
        super().setChecked(target_checked)
        if blocked:
            if self.isVisible():
                self._animate(target_checked)
            else:
                self.anim.stop()
                self._knob_x = 19.0 if target_checked else 3.0
                self.update()

    def _animate(self, checked: bool):
        target = 19.0 if checked else 3.0
        self.anim.stop()
        if not self.isVisible():
            self._knob_x = target
            self.update()
            return
        self.anim.setStartValue(float(self._knob_x))
        self.anim.setEndValue(target)
        self.anim.start()

    def stop_animation(self):
        self.anim.stop()
        self._knob_x = 19.0 if self.isChecked() else 3.0
        self.update()

    def hideEvent(self, event):
        if self.anim.state() != QPropertyAnimation.State.Stopped:
            self.anim.stop()
            self._knob_x = 19.0 if self.isChecked() else 3.0
        super().hideEvent(event)

    def getKnobPos(self) -> float:
        return self._knob_x

    def setKnobPos(self, value: float):
        self._knob_x = float(value)
        self.update()

    knobPos = pyqtProperty(float, getKnobPos, setKnobPos)

    def _interpolated_track_color(self) -> QColor:
        t = max(0.0, min(1.0, (self._knob_x - 3.0) / 16.0))
        r = int(self._off_color.red() + (self._on_color.red() - self._off_color.red()) * t)
        g = int(self._off_color.green() + (self._on_color.green() - self._off_color.green()) * t)
        b = int(self._off_color.blue() + (self._on_color.blue() - self._off_color.blue()) * t)
        return QColor(r, g, b)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(self._interpolated_track_color())
        p.drawRoundedRect(0, 0, 38, 22, 11, 11)
        p.setBrush(self._knob_color)
        p.drawEllipse(QRectF(self._knob_x, 3.0, 16.0, 16.0))
