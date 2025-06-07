"""
Configuration constants and settings for the SecureShield Antivirus GUI.
"""

import os
from pathlib import Path
import json
from typing import Dict, Any
import logging

logger = logging.getLogger(__name__)

# Color scheme
COLORS = {
    'primary': "#2962ff",
    'secondary': "#1565c0",
    'text_primary': "#424242",
    'text_secondary': "#757575",
    'background_light': "#f0f3f7",
    'card_background': "#ffffff",
    'border': "#e0e6ed",
    'success': "#4caf50",
    'warning': "#ffeb3b",
    'danger': "#f44336",
}

class Config:
    """Configuration manager for SecureShield Antivirus."""
    
    def __init__(self):
        """Initialize the configuration manager."""
        self._config_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.json')
        self._config = self._load_config()
        
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from file."""
        try:
            if os.path.exists(self._config_file):
                with open(self._config_file, 'r') as f:
                    return json.load(f)
            return self._default_config()
        except Exception as e:
            logger.error(f"Error loading config: {str(e)}")
            return self._default_config()
            
    def _default_config(self) -> Dict[str, Any]:
        """Return default configuration."""
        return {
            # Core scanning settings
            'max_threads': 4,
            'scan_priority': 'normal',
            'auto_quarantine': True,
            'scan_archives': True,
            'scan_sensitivity': 'Medium',
            
            # Protection settings
            'realtime_protection': True,
            'fs_protection': True,
            'network_protection': True,
            
            # Auto settings
            'auto_start': True,
            'auto_update': True,
            
            # Paths
            'database_path': os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                'data',
                'virus_definitions.json'
            ),
            'log_path': os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                'logs'
            )
        }
        
    def get(self, key: str, default: Any = None) -> Any:
        """Get a configuration value."""
        return self._config.get(key, default)
        
    def set(self, key: str, value: Any) -> None:
        """Set a configuration value."""
        self._config[key] = value
        self._save_config()
        
    def _save_config(self) -> None:
        """Save configuration to file."""
        try:
            os.makedirs(os.path.dirname(self._config_file), exist_ok=True)
            with open(self._config_file, 'w') as f:
                json.dump(self._config, f, indent=4)
        except Exception as e:
            logger.error(f"Error saving config: {str(e)}")

# Window settings
WINDOW = {
    'min_width': 1024,
    'min_height': 768,
    'title': "SecureShield Antivirus"
}

# Button styles
BUTTON_STYLES = {
    'height': 40,
    'border_radius': 20,
    'padding': '8px 24px',
    'font_weight': 600,
    'font_size': '14px'
}

# Card styles
CARD_STYLES = {
    'border_radius': '10px',
    'border': '1px solid',
    'padding': '15px',
    'margin': '20px',
    'spacing': 20
}

# Sidebar button styles
SIDEBAR_BUTTON = {
    'active_bg': '#e3f2fd',
    'inactive_bg': 'transparent',
    'hover_bg': '#f0f7ff',
    'active_text': 'primary',  # Will use COLORS['primary']
    'inactive_text': 'text_secondary',  # Will use COLORS['text_secondary']
    'border_radius': '8px',
    'padding': '10px 15px',
    'margin': '2px 0',
    'active_font_weight': '600',
    'inactive_font_weight': '500',
    'icon_size': 20,
    'min_height': 45
}

# Sidebar styles
SIDEBAR = {
    'width': 220,
    'background': '#f9fafc',
    'header': {
        'height': 80,
        'padding': 20,
        'logo_size': 40,
        'title_font_size': '16px',
        'title_color': '#2962ff',
        'title_margin_left': '10px'
    },
    'nav': {
        'padding': 10,
        'spacing': 5
    },
    'status': {
        'background': '#ffffff',
        'border_radius': '8px',
        'padding': '15px',
        'margin': '10px',
        'title_font_size': '14px',
        'title_color': 'text_primary',
        'item_font_size': '13px',
        'status_font_size': '12px',
        'dot_size': 10,
        'items': [
            {
                'text': 'Real-time Protection',
                'status': 'enabled',
                'color': '#4caf50'
            },
            {
                'text': 'Firewall',
                'status': 'enabled',
                'color': '#4caf50'
            },
            {
                'text': 'Database',
                'status': 'Update available',
                'color': '#ff9800'
            }
        ]
    }
}

# Navigation items
NAV_ITEMS = [
    {
        'key': 'dashboard',
        'text': 'Dashboard',
        'icon': 'home',
        'default_active': False
    },
    {
        'key': 'scan',
        'text': 'Scan',
        'icon': 'search',
        'default_active': True
    },
    {
        'key': 'quarantine',
        'text': 'Quarantine',
        'icon': 'package',
        'default_active': False
    },
    {
        'key': 'updates',
        'text': 'Updates',
        'icon': 'refresh-cw',
        'default_active': False
    },
    {
        'key': 'settings',
        'text': 'Settings',
        'icon': 'settings',
        'default_active': False
    }
]

# Recent scans data
RECENT_SCANS = [
    {'type': 'Quick Scan', 'date': 'Today, 10:42 AM', 'threats': 0, 'status': 'clean'},
    {'type': 'Full Scan', 'date': 'Yesterday, 8:30 PM', 'threats': 2, 'status': 'clean'},
    {'type': 'Custom Scan', 'date': 'May 10, 8:15 AM', 'threats': 1, 'status': 'warning'},
    {'type': 'Full Scan', 'date': 'May 5, 9:22 PM', 'threats': 0, 'status': 'clean'},
    {'type': 'Quick Scan', 'date': 'May 1, 11:05 AM', 'threats': 0, 'status': 'clean'}
]
