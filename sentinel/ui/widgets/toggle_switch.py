"""Pill-shaped on/off toggle switch."""

from PyQt5.QtCore import Qt, QRectF, pyqtProperty, QPropertyAnimation, QEasingCurve
from PyQt5.QtGui import QColor, QPainter, QCursor
from PyQt5.QtWidgets import QCheckBox

from sentinel.core.constants import MINT


class ToggleSwitch(QCheckBox):
    def __init__(self, checked=True, parent=None):
        super().__init__(parent)
        self.setChecked(checked)
        self.setCursor(QCursor(Qt.PointingHandCursor))
        self.setFixedSize(38, 22)
        self._knob_x = 19.0 if checked else 3.0
        self.anim = QPropertyAnimation(self, b"knobPos", self)
        self.anim.setDuration(160)
        self.anim.setEasingCurve(QEasingCurve.OutCubic)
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
        p.setRenderHint(QPainter.Antialiasing)
        track_color = QColor(MINT) if self.isChecked() else QColor(90, 104, 128)
        p.setPen(Qt.NoPen)
        p.setBrush(track_color)
        p.drawRoundedRect(0, 0, 38, 22, 11, 11)
        p.setBrush(QColor("#ffffff"))
        p.drawEllipse(QRectF(self._knob_x, 3, 16, 16))
