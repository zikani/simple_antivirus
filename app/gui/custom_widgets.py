"""
Custom widgets for the SecureShield Antivirus GUI.
"""

from PyQt5.QtCore import Qt, QPoint, QRect, QRectF, QPropertyAnimation, QEasingCurve, QThread, pyqtSignal, QObject
from PyQt5.QtGui import QPainter, QColor, QFont, QPen, QBrush, QPainterPath, QFontMetrics, QPalette, QIcon, QPixmap, QLinearGradient
from PyQt5.QtWidgets import QPushButton, QWidget, QLabel, QVBoxLayout, QHBoxLayout, QSizePolicy
from PyQt5.QtCore import QSize
from app.core.config import COLORS, BUTTON_STYLES

class RoundedButton(QPushButton):
    """Custom rounded button with hover and press effects, icon support, and tooltips."""
    def __init__(self, text, parent=None, bg_color=COLORS['primary'], text_color="#ffffff",
                 hover_color=None, pressed_color=None, border_radius=BUTTON_STYLES['border_radius'],
                 icon_name=None, tooltip=None):
        super().__init__(text, parent)
        self.bg_color = bg_color
        self.text_color = text_color
        self.hover_color = hover_color or self._adjust_color(bg_color, 20)
        self.pressed_color = pressed_color or self._adjust_color(bg_color, -20)
        self.border_radius = border_radius
        self.icon_name = icon_name
        self.tooltip = tooltip or text
        self.setup_ui()
    
    def _adjust_color(self, color, amount):
        """Lighten or darken a color."""
        color = QColor(color)
        if color.lightness() + amount > 255:
            return color.lighter(100 + amount)
        return color.darker(100 - amount)
    
    def setup_ui(self):
        """Set up the button styles."""
        from app.resources.icons import icons
        
        self.setCursor(Qt.PointingHandCursor)
        self.setMinimumHeight(BUTTON_STYLES['height'])
        
        # Set icon if provided
        if self.icon_name:
            # Try different icon categories
            icon = (icons.action(self.icon_name) or 
                   icons.feature(self.icon_name) or 
                   icons.status(self.icon_name))
            if icon:
                self.setIcon(icon)
                self.setIconSize(QSize(BUTTON_STYLES['height'] - 16, BUTTON_STYLES['height'] - 16))
        
        # Set tooltip with keyboard shortcut if available
        tooltip = self.tooltip
        if hasattr(self, 'shortcut') and self.shortcut():
            tooltip += f" ({self.shortcut().toString()})"
        self.setToolTip(tooltip)
        
        # Set up the button style using QPalette
        palette = self.palette()
        palette.setColor(self.backgroundRole(), QColor(self.bg_color))
        palette.setColor(self.foregroundRole(), QColor(self.text_color))
        self.setPalette(palette)
        
        # Set basic styles
        self.setStyleSheet("""
            QPushButton {
                border: none;
                border-radius: %dpx;
                padding: %s;
                font-weight: %s;
                font-size: %s;
                text-align: center;
            }
        """ % (
            self.border_radius,
            BUTTON_STYLES['padding'],
            BUTTON_STYLES['font_weight'],
            BUTTON_STYLES['font_size']
        ))
        
        # Set hover and pressed states using event filters
        self.enterEvent = self.on_enter
        self.leaveEvent = self.on_leave
        self.pressed.connect(self.on_press)
        self.released.connect(self.on_release)
    
    def on_enter(self, event):
        """Handle mouse enter event."""
        palette = self.palette()
        palette.setColor(self.backgroundRole(), QColor(self.hover_color))
        self.setPalette(palette)
    
    def on_leave(self, event):
        """Handle mouse leave event."""
        palette = self.palette()
        palette.setColor(self.backgroundRole(), QColor(self.bg_color))
        self.setPalette(palette)
    
    def on_press(self):
        """Handle button press event."""
        palette = self.palette()
        palette.setColor(self.backgroundRole(), QColor(self.pressed_color))
        self.setPalette(palette)
    
    def on_release(self):
        """Handle button release event."""
        palette = self.palette()
        palette.setColor(self.backgroundRole(), QColor(self.hover_color))
        self.setPalette(palette)


class SidebarButton(QPushButton):
    """Button for the sidebar navigation."""
    def __init__(self, text, icon_name=None, parent=None, is_active=False):
        super().__init__(text, parent)
        self.is_active = is_active
        self.icon_name = icon_name
        self.setup_ui()
        
        # Set size policy
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setMinimumHeight(45)
    
    def setup_ui(self):
        """Set up the button styles."""
        from app.core.config import SIDEBAR_BUTTON, COLORS
        from app.resources.icons import get_icon
        
        self.setCursor(Qt.PointingHandCursor)
        self.setCheckable(True)
        self.setChecked(self.is_active)
        
        # Set up icon
        if self.icon_name:
            icon_color = COLORS[SIDEBAR_BUTTON['active_text']] if self.is_active else COLORS[SIDEBAR_BUTTON['inactive_text']]
            icon = get_icon(self.icon_name, icon_color)
            self.setIcon(icon)
            self.setIconSize(QSize(SIDEBAR_BUTTON['icon_size'], SIDEBAR_BUTTON['icon_size']))
        
        # Set background and text colors
        bg_color = SIDEBAR_BUTTON['active_bg'] if self.is_active else SIDEBAR_BUTTON['inactive_bg']
        text_color = COLORS[SIDEBAR_BUTTON['active_text']] if self.is_active else COLORS[SIDEBAR_BUTTON['inactive_text']]
        font_weight = SIDEBAR_BUTTON['active_font_weight'] if self.is_active else SIDEBAR_BUTTON['inactive_font_weight']
        
        # Set tooltip
        tooltip = f"Go to {self.text()}"
        self.setToolTip(tooltip)
        
        style = """
            QPushButton {
                background-color: %s;
                color: %s;
                border: none;
                border-radius: %s;
                padding: %s;
                text-align: left;
                font-weight: %s;
                margin: %s;
            }
            QPushButton:hover {
                background-color: %s;
            }
            QPushButton:checked {
                background-color: %s;
                color: %s;
                font-weight: %s;
            }
        """ % (
            bg_color,
            text_color,
            SIDEBAR_BUTTON['border_radius'],
            SIDEBAR_BUTTON['padding'],
            font_weight,
            SIDEBAR_BUTTON['margin'],
            SIDEBAR_BUTTON['hover_bg'],
            SIDEBAR_BUTTON['active_bg'],
            COLORS[SIDEBAR_BUTTON['active_text']],
            SIDEBAR_BUTTON['active_font_weight']
        )
        self.setStyleSheet(style)
        self.setMinimumHeight(SIDEBAR_BUTTON['min_height'])
        
        # Add icon if provided
        if self.icon_name:
            icon = QIcon(f":/icons/{self.icon_name}.png")
            self.setIcon(icon)
            self.setIconSize(QSize(SIDEBAR_BUTTON['icon_size'], SIDEBAR_BUTTON['icon_size']))
