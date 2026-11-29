"""Coming soon placeholder page."""

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QFrame, QLabel

from sentinel.core.constants import FONT_DISPLAY, MINT, TEXT_DIM


class PlaceholderPage(QWidget):
    def __init__(self, title, description, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 40, 0, 0)

        card = QFrame()
        card.setObjectName("placeholderCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(48, 48, 48, 48)
        card_layout.setSpacing(12)
        card_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        icon = QLabel("🔒")
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon.setStyleSheet(f"font-size: 42px; color: {MINT}; background: transparent;")

        title_lbl = QLabel(title)
        title_lbl.setObjectName("placeholderTitle")
        title_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)

        desc_lbl = QLabel(description)
        desc_lbl.setObjectName("placeholderDesc")
        desc_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        desc_lbl.setWordWrap(True)
        desc_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")

        card_layout.addWidget(icon)
        card_layout.addWidget(title_lbl)
        card_layout.addWidget(desc_lbl)
        layout.addWidget(card)
        layout.addStretch()
