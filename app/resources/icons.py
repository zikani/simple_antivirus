"""
Icons for the SecureShield Antivirus application.
Provides access to application icons and status icons.
"""

import os
from typing import Optional
from PyQt5.QtGui import QIcon, QPixmap, QPainter, QColor
from PyQt5.QtCore import Qt, QSize

# Icon paths
ICON_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'assets', 'icons')

# Navigation icons
NAV_ICONS = {
    'dashboard': 'home',
    'scan': 'search',
    'quarantine': 'shield',
    'updates': 'refresh',
    'settings': 'settings',
}

# Status icons
STATUS_ICONS = {
    'success': 'check-circle',
    'warning': 'alert-triangle',
    'error': 'alert-octagon',
    'info': 'info',
    'protected': 'shield-check',
    'threat': 'shield-alert',
    'scan': 'search',
    'update': 'refresh-cw',
}

# Feature icons
FEATURE_ICONS = {
    'realtime': 'activity',
    'network': 'globe',
    'database': 'database',
    'cpu': 'cpu',
    'memory': 'layers',
    'disk': 'hard-drive',
    'file': 'file',
    'folder': 'folder',
    'archive': 'archive',
    'log': 'file-text',
    'chart': 'bar-chart-2',
    'stats': 'trending-up',
}

# Action icons
ACTION_ICONS = {
    'start': 'play',
    'pause': 'pause',
    'stop': 'square',
    'delete': 'trash-2',
    'restore': 'corner-up-left',
    'refresh': 'refresh-cw',
    'save': 'save',
    'cancel': 'x',
    'edit': 'edit',
    'copy': 'copy',
    'export': 'download',
    'import': 'upload',
}

def get_antivirus_icon(size: int = 64) -> QIcon:
    """
    Get the main application icon in the specified size.
    
    Args:
        size: Desired icon size (16, 32, 48, 64, 128, 256)
        
    Returns:
        QIcon instance
    """
    icon_path = os.path.join(ICON_PATH, f'icon_{size}x{size}.png')
    if os.path.exists(icon_path):
        return QIcon(icon_path)
    return QIcon(os.path.join(ICON_PATH, 'app_icon.png'))

def get_icon(name: str, size: Optional[int] = None, color: Optional[str] = None) -> QIcon:
    """
    Get an icon by name with optional size and color.
    
    Args:
        name: Icon name (can be from any icon category)
        size: Optional size for the icon
        color: Optional color override (e.g. '#ff0000')
        
    Returns:
        QIcon instance
    """
    # First check if it's in any of the icon categories
    icon_name = (NAV_ICONS.get(name) or 
                STATUS_ICONS.get(name) or 
                FEATURE_ICONS.get(name) or 
                ACTION_ICONS.get(name) or 
                name)
                
    icon_path = os.path.join(ICON_PATH, f'{icon_name}.png')
    if not os.path.exists(icon_path):
        # Try SVG version
        icon_path = os.path.join(ICON_PATH, f'{icon_name}.svg')
        if not os.path.exists(icon_path):
            return QIcon()
            
    icon = QIcon(icon_path)
    
    if size or color:
        pixmap = icon.pixmap(size or 64, size or 64) if size else icon.pixmap(64, 64)
        if color:
            new_pixmap = QPixmap(pixmap.size())
            new_pixmap.fill(Qt.transparent)
            painter = QPainter(new_pixmap)
            painter.setCompositionMode(QPainter.CompositionMode_Source)
            painter.drawPixmap(0, 0, pixmap)
            painter.setCompositionMode(QPainter.CompositionMode_SourceIn)
            painter.fillRect(new_pixmap.rect(), QColor(color))
            painter.end()
            icon = QIcon(new_pixmap)
        elif size:
            icon = QIcon(pixmap)
            
    return icon

# Create class for easier icon management
class Icons:
    """Icon manager for SecureShield Antivirus."""
    
    @staticmethod
    def nav(name: str, size: Optional[int] = None, color: Optional[str] = None) -> QIcon:
        """Get a navigation icon."""
        return get_icon(name, size, color)
        
    @staticmethod
    def status(name: str, size: Optional[int] = None, color: Optional[str] = None) -> QIcon:
        """Get a status icon."""
        return get_icon(name, size, color)
        
    @staticmethod
    def feature(name: str, size: Optional[int] = None, color: Optional[str] = None) -> QIcon:
        """Get a feature icon."""
        return get_icon(name, size, color)
        
    @staticmethod
    def action(name: str, size: Optional[int] = None, color: Optional[str] = None) -> QIcon:
        """Get an action icon."""
        return get_icon(name, size, color)
        
    @staticmethod
    def app(size: int = 64) -> QIcon:
        """Get the main application icon."""
        return get_antivirus_icon(size)

# Create instance for easy access
icons = Icons()

# Add all icon methods at module level for backward compatibility
def app(size: int = 64) -> QIcon:
    """Get the main application icon.
    
    Args:
        size: Desired icon size (16, 32, 48, 64, 128, 256)
        
    Returns:
        QIcon instance
    """
    return icons.app(size)

def nav(name: str, size: Optional[int] = None, color: Optional[str] = None) -> QIcon:
    """Get a navigation icon.
    
    Args:
        name: Name of the navigation icon
        size: Optional size for the icon
        color: Optional color override (e.g. '#ff0000')
        
    Returns:
        QIcon instance
    """
    return icons.nav(name, size, color)

def status(name: str, size: Optional[int] = None, color: Optional[str] = None) -> QIcon:
    """Get a status icon.
    
    Args:
        name: Name of the status icon
        size: Optional size for the icon
        color: Optional color override (e.g. '#ff0000')
        
    Returns:
        QIcon instance
    """
    return icons.status(name, size, color)

def feature(name: str, size: Optional[int] = None, color: Optional[str] = None) -> QIcon:
    """Get a feature icon.
    
    Args:
        name: Name of the feature icon
        size: Optional size for the icon
        color: Optional color override (e.g. '#ff0000')
        
    Returns:
        QIcon instance
    """
    return icons.feature(name, size, color)

def action(name: str, size: Optional[int] = None, color: Optional[str] = None) -> QIcon:
    """Get an action icon.
    
    Args:
        name: Name of the action icon
        size: Optional size for the icon
        color: Optional color override (e.g. '#ff0000')
        
    Returns:
        QIcon instance
    """
    return icons.action(name, size, color)
