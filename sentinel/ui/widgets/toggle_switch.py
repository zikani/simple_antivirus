"""Pill-shaped on/off toggle switch."""

from PyQt6.QtCore import Qt, QRectF, pyqtProperty, QPropertyAnimation, QEasingCurve
from PyQt6.QtGui import QColor, QPainter, QCursor
from PyQt6.QtWidgets import QCheckBox

from sentinel.core.constants import MINT


class ToggleSwitch(QCheckBox):
    def __init__(self, checked=True, parent=None):
        super().__init__(parent)
        self.setChecked(checked)
        self.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.setFixedSize(38, 22)
        self._knob_x = 19.0 if checked else 3.0
        self._on_color = QColor(MINT)
        self._off_color = QColor(90, 104, 128)
        self._knob_color = QColor("#ffffff")
        self.anim = QPropertyAnimation(self, b"knobPos", self)
        self.anim.setDuration(160)
        self.anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.toggled.connect(self._animate)

    def _animate(self, checked):
        self.anim.stop()
        self.anim.setStartValue(self._knob_x)
        self.anim.setEndValue(19.0 if checked else 3.0)
        self.anim.start()

    def getKnobPos(self):
        return self._knob_x

    def setKnobPos(self, value):
        self._knob_x = value
        self.update()

    knobPos = pyqtProperty(float, getKnobPos, setKnobPos)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        track_color = self._on_color if self.isChecked() else self._off_color
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(track_color)
        p.drawRoundedRect(0, 0, 38, 22, 11, 11)
        p.setBrush(self._knob_color)
        p.drawEllipse(QRectF(self._knob_x, 3, 16, 16))
