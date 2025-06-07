"""
Custom widgets for the SecureShield Antivirus GUI application.
"""

from PyQt5.QtCore import Qt, QSize, QRect
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QSizePolicy, QFrame
)
from PyQt5.QtGui import QPainter, QColor, QPen, QBrush, QFont, QLinearGradient, QPainterPath, QIcon


from app.core.config import COLORS

# Alias constants for backward compatibility
PRIMARY_COLOR = COLORS['primary']
TEXT_PRIMARY = COLORS['text_primary']
TEXT_SECONDARY = COLORS['text_secondary']
CARD_BACKGROUND = COLORS['card_background']
BORDER_COLOR = COLORS['border']
SUCCESS_COLOR = COLORS['success']
WARNING_COLOR = COLORS['warning']
DANGER_COLOR = COLORS['danger']


class DonutChart(QWidget):
    """Custom widget for displaying donut charts."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.value = 0
        self.max_value = 100
        self.color = PRIMARY_COLOR
        self.text = ""
        self.setMinimumSize(100, 120)
    
    def set_value(self, value, text=""):
        """Set the chart value and optional text."""
        self.value = min(max(0, value), 100)
        self.text = text
        self.update()
    
    def set_color(self, color):
        """Set the chart color."""
        self.color = color
        self.update()
    
    def paintEvent(self, event):
        """Paint the donut chart."""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        
        size = min(self.width(), self.height() - 40)
        x = (self.width() - size) // 2
        y = (self.height() - size) // 2
        
        # Draw background circle
        pen = QPen(QColor("#f0f3f7"), 8, Qt.SolidLine, Qt.RoundCap)
        painter.setPen(pen)
        painter.drawEllipse(x, y, size, size)
        
        # Draw progress arc
        pen = QPen(QColor(self.color), 8, Qt.SolidLine, Qt.RoundCap)
        painter.setPen(pen)
        
        start_angle = 90 * 16
        span_angle = -int((self.value / 100.0) * 360 * 16)
        painter.drawArc(x, y, size, size, start_angle, span_angle)
        
        # Draw text
        font = QFont()
        font.setPointSize(14)
        font.setBold(True)
        painter.setFont(font)
        painter.setPen(QColor(TEXT_PRIMARY))
        
        text_rect = QRect(0, (self.height() - 30) // 2, self.width(), 30)
        painter.drawText(text_rect, Qt.AlignCenter, f"{self.value}%")
        
        # Draw label
        if self.text:
            font.setPointSize(9)
            font.setBold(False)
            painter.setFont(font)
            painter.setPen(QColor(TEXT_SECONDARY))
            painter.drawText(0, size + 15, self.width(), 20, 
                           Qt.AlignCenter, self.text)


class ScanResultItem(QWidget):
    """Widget for displaying a single scan result item."""
    def __init__(self, result, parent=None):
        super().__init__(parent)
        self.result = result
        self.setup_ui()
    
    def setup_ui(self):
        """Set up the scan result item UI."""
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 5, 10, 5)
        
        # Status icon
        status_icon = QLabel()
        if self.result['status'] == 'clean':
            status_icon.setPixmap(QIcon(":/icons/check_circle.png").pixmap(16, 16))
        elif self.result['status'] == 'warning':
            status_icon.setPixmap(QIcon(":/icons/warning.png").pixmap(16, 16))
        else:
            status_icon.setPixmap(QIcon(":/icons/error.png").pixmap(16, 16))
        
        # File name
        file_label = QLabel(self.result['file'])
        file_label.setStyleSheet(f"color: {TEXT_PRIMARY};")
        
        # File path
        path_label = QLabel(self.result['path'])
        path_label.setStyleSheet(f"color: {TEXT_SECONDARY};")
        path_label.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        
        # Status
        status_label = QLabel(self.result['status'].capitalize())
        status_label.setStyleSheet(
            f"color: {SUCCESS_COLOR if self.result['status'] == 'clean' else WARNING_COLOR}; "
            "font-weight: 500;"
        )
        
        # Add widgets to layout
        layout.addWidget(status_icon)
        layout.addWidget(file_label, 1)
        layout.addWidget(path_label, 2)
        layout.addWidget(status_label)
        
        # Add separator
        self.setStyleSheet("""
            QWidget {
                background: transparent;
                border-bottom: 1px solid #e0e0e0;
            }
        """)


class ResourceUsageBar(QWidget):
    """Widget for displaying resource usage with a progress bar."""
    def __init__(self, title, parent=None):
        super().__init__(parent)
        self.title = title
        self.value = 0
        self.max_value = 100
        self.color = PRIMARY_COLOR
        self.setMinimumHeight(50)
    
    def set_value(self, value, color=None):
        """Set the progress bar value and optional color."""
        self.value = min(max(0, value), self.max_value)
        if color:
            self.color = color
        self.update()
    
    def paintEvent(self, event):
        """Paint the resource usage bar."""
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        
        # Draw title
        font = QFont()
        font.setPointSize(10)
        painter.setFont(font)
        painter.setPen(QColor(TEXT_PRIMARY))
        painter.drawText(0, 15, self.width(), 20, Qt.AlignLeft, self.title)
        
        # Draw background
        bar_height = 8
        bar_y = 25
        radius = bar_height // 2
        
        path = QPainterPath()
        path.addRoundedRect(0, bar_y, self.width(), bar_height, 
                           radius, radius)
        
        # Draw background track
        painter.fillPath(path, QColor("#f0f3f7"))
        
        # Draw progress
        if self.value > 0:
            progress_width = int((self.value / self.max_value) * self.width())
            progress_path = QPainterPath()
            progress_path.addRoundedRect(0, bar_y, progress_width, bar_height, 
                                       radius, radius)
            painter.fillPath(progress_path, QColor(self.color))
        
        # Draw percentage text
        painter.setPen(QColor(TEXT_SECONDARY))
        painter.drawText(0, bar_y + bar_height + 15, self.width(), 20, 
                        Qt.AlignRight | Qt.AlignVCenter, f"{self.value}%")


class StatCard(QWidget):
    """A card widget for displaying statistics."""
    
    def __init__(self, title, value, description, color, parent=None):
        """Initialize the stat card.
        
        Args:
            title: The title of the stat card
            value: The main value to display
            description: Additional description text
            color: Color for the accent line
            parent: Parent widget
        """
        super().__init__(parent)
        self.title = title
        self.value = value
        self.description = description
        self.color = color
        self.setup_ui()
    
    def setup_ui(self):
        """Set up the UI components."""
        self.setStyleSheet(f"""
            background-color: {CARD_BACKGROUND};
            border-radius: 10px;
            border: 1px solid {BORDER_COLOR};
            padding: 15px;
        """)
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(5)
        
        # Title label
        self.title_label = QLabel(self.title)
        self.title_label.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 13px;")
        
        # Value label
        self.value_label = QLabel(str(self.value))
        self.value_label.setStyleSheet(
            f"color: {TEXT_PRIMARY}; font-size: 18px; font-weight: bold;"
        )
        
        # Description label
        self.desc_label = QLabel(self.description)
        self.desc_label.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 12px;")
        
        # Colored line at bottom
        self.line = QWidget()
        self.line.setFixedHeight(3)
        self.line.setStyleSheet(f"background-color: {self.color}; border-radius: 2px;")
        
        # Add widgets to layout
        layout.addWidget(self.title_label)
        layout.addWidget(self.value_label)
        layout.addWidget(self.desc_label)
        layout.addWidget(self.line, 0, Qt.AlignBottom)
    
    def update_value(self, value, description=None):
        """Update the value and optionally the description.
        
        Args:
            value: New value to display
            description: New description (optional)
        """
        self.value = value
        self.value_label.setText(str(value))
        if description is not None:
            self.description = description
            self.desc_label.setText(description)


class RecentScansWidget(QWidget):
    """Widget for displaying recent scan results."""
    
    def __init__(self, recent_scans, parent=None):
        """Initialize the recent scans widget.
        
        Args:
            recent_scans: List of recent scan dictionaries
            parent: Parent widget
        """
        super().__init__(parent)
        self.recent_scans = recent_scans
        self.setup_ui()
    
    def setup_ui(self):
        """Set up the UI components."""
        self.setStyleSheet(f"""
            background-color: {CARD_BACKGROUND};
            border-radius: 10px;
            border: 1px solid {BORDER_COLOR};
        """)
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)
        
        # Title
        title = QLabel("Recent Scans")
        title.setStyleSheet(f"""
            font-size: 16px;
            font-weight: bold;
            color: {TEXT_PRIMARY};
            margin-bottom: 10px;
        """)
        layout.addWidget(title)
        
        # Add scan items
        for scan in self.recent_scans[:3]:  # Show only 3 most recent
            scan_widget = self.create_scan_item(scan)
            layout.addWidget(scan_widget)
    
    def create_scan_item(self, scan):
        """Create a widget for a single scan item.
        
        Args:
            scan: Dictionary containing scan information
            
        Returns:
            QWidget: The scan item widget
        """
        status_color = SUCCESS_COLOR if scan['status'] == 'clean' else DANGER_COLOR
        
        widget = QWidget()
        widget.setStyleSheet(f"""
            background-color: {CARD_BACKGROUND};
            border: 1px solid {BORDER_COLOR};
            border-radius: 8px;
            padding: 12px 15px;
        """)
        
        layout = QHBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(15)
        
        # Status indicator
        status = QLabel()
        status.setFixedSize(10, 10)
        status.setStyleSheet(f"""
            background-color: {status_color};
            border-radius: 5px;
        """)
        
        # Scan type
        scan_type = QLabel(scan['type'])
        scan_type.setStyleSheet(f"""
            font-weight: 500;
            color: {TEXT_PRIMARY};
            min-width: 100px;
        """)
        
        # Scan date
        scan_date = QLabel(scan['date'])
        scan_date.setStyleSheet(f"color: {TEXT_SECONDARY};")
        
        # Threats found
        threats_text = f"{scan['threats']} threat{'s' if scan['threats'] != 1 else ''} found"
        threats = QLabel(threats_text)
        threats.setStyleSheet(f"color: {status_color};")
        
        # Status text
        status_text = QLabel(scan['status'].capitalize())
        status_text.setStyleSheet(f"color: {status_color};")
        
        # Add widgets to layout
        layout.addWidget(status)
        layout.addWidget(scan_type)
        layout.addWidget(scan_date)
        layout.addStretch()
        layout.addWidget(threats)
        layout.addWidget(status_text)
        
        return widget


class SystemStatusWidget(QWidget):
    """Widget for displaying system status information."""
    
    def __init__(self, parent=None):
        """Initialize the system status widget.
        
        Args:
            parent: Parent widget
        """
        super().__init__(parent)
        self.cpu_usage = None
        self.memory_usage = None
        self.disk_usage = None
        self.setup_ui()
    
    def setup_ui(self):
        """Set up the UI components."""
        self.setStyleSheet(f"""
            background-color: {CARD_BACKGROUND};
            border-radius: 10px;
            border: 1px solid {BORDER_COLOR};
        """)
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(20)
        
        # Title
        title = QLabel("System Status")
        title.setStyleSheet(f"""
            font-size: 16px;
            font-weight: bold;
            color: {TEXT_PRIMARY};
            margin-bottom: 10px;
        """)
        layout.addWidget(title)
        
        # CPU Usage
        self.cpu_usage = ResourceUsageBar("CPU Usage")
        layout.addWidget(self.cpu_usage)
        
        # Memory Usage
        self.memory_usage = ResourceUsageBar("Memory Usage")
        layout.addWidget(self.memory_usage)
        
        # Disk Usage
        self.disk_usage = ResourceUsageBar("Disk Usage")
        layout.addWidget(self.disk_usage)
        
        # Add stretch to push content to top
        layout.addStretch()
        
        # Set size policy to ensure proper expansion
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
    
    def update_stats(self, stats):
        """Update the system statistics.
        
        Args:
            stats: Dictionary containing system statistics
        """
        try:
            # Update CPU usage
            if self.cpu_usage:
                cpu_percent = stats.get('cpu_percent', 0)
                self.cpu_usage.set_value(
                    cpu_percent, 
                    "#2962ff" if cpu_percent < 70 else "#f44336"
                )
            
            # Update memory usage
            if self.memory_usage:
                memory = stats.get('memory', {})
                if hasattr(memory, 'percent'):
                    used_percent = memory.percent
                elif hasattr(memory, 'used') and hasattr(memory, 'total') and memory.total > 0:
                    used_percent = (memory.used / memory.total) * 100
                else:
                    used_percent = 0
                
                self.memory_usage.set_value(
                    used_percent,
                    "#4caf50" if used_percent < 80 else "#ff9800"
                )
            
            # Update disk usage if available
            if self.disk_usage:
                disk = stats.get('disk', {})
                if hasattr(disk, 'percent'):
                    self.disk_usage.set_value(
                        disk.percent,
                        "#9c27b0" if disk.percent < 80 else "#f44336"
                    )
                    
        except Exception as e:
            import logging
            logging.error(f"Error updating system stats: {e}")
