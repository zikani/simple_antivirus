"""
Quarantine tab for the SecureShield Antivirus application.
"""

import os
import logging
from datetime import datetime, timedelta
from typing import Dict, List
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QListWidget, QListWidgetItem,
    QMessageBox, QMenu, QAction, QGroupBox,
    QScrollArea, QWidget, QProgressBar
)
from PyQt5.QtCore import Qt, QTimer

from app.core.quarantine import quarantine_manager
from app.core.utils import format_size

logger = logging.getLogger(__name__)

class QuarantineTab(QWidget):
    """
    Tab for managing quarantined files.
    """
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setup_ui()
        
        # Set up auto-refresh timer
        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self.load_quarantined_items)
        self.refresh_timer.start(30000)  # Refresh every 30 seconds

    def setup_ui(self):
        """Set up the user interface."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(20)
        
        # Title
        title = QLabel("Quarantine")
        title.setStyleSheet("""
            font-size: 18px;
            font-weight: bold;
        """)
        
        # Quarantine list
        self.quarantine_list = QListWidget()
        self.quarantine_list.setStyleSheet("""
            QListWidget {
                border: 1px solid #e0e0e0;
                border-radius: 4px;
                padding: 5px;
            }
            QListWidget::item {
                padding: 10px;
                border-bottom: 1px solid #f0f0f0;
            }
            QListWidget::item:selected {
                background-color: #e3f2fd;
                color: #1976d2;
            }
        """)
        
        # Buttons layout
        button_layout = QHBoxLayout()
        
        self.restore_btn = QPushButton("Restore")
        self.restore_btn.setEnabled(False)
        self.restore_btn.clicked.connect(self.restore_selected)
        
        self.delete_btn = QPushButton("Delete Permanently")
        self.delete_btn.setEnabled(False)
        self.delete_btn.clicked.connect(self.delete_selected)
        
        button_layout.addWidget(self.restore_btn)
        button_layout.addWidget(self.delete_btn)
        button_layout.addStretch()
        
        # Connect signals
        self.quarantine_list.itemSelectionChanged.connect(self.update_buttons)
        
        # Add widgets to layout
        layout.addWidget(title)
        layout.addWidget(self.quarantine_list)
        layout.addLayout(button_layout)
        
        # Load quarantined items
        self.load_quarantined_items()
    
    def load_quarantined_items(self):
        """Load quarantined items into the list."""
        self.quarantine_list.clear()
        
        try:
            items = quarantine_manager.get_quarantined_items()
            
            if not items:
                # Add a message when no items are found
                item = QListWidgetItem("No quarantined items found")
                item.setFlags(item.flags() & ~Qt.ItemIsSelectable & ~Qt.ItemIsEnabled)
                item.setTextAlignment(Qt.AlignCenter)
                self.quarantine_list.addItem(item)
                return
            
            for item_data in items:
                list_item = QListWidgetItem()
                list_item.setData(Qt.UserRole, item_data)
                
                widget = QWidget()
                layout = QHBoxLayout(widget)
                layout.setContentsMargins(10, 5, 10, 5)
                
                # File info column
                file_info = QVBoxLayout()
                
                file_name = QLabel(item_data['file_name'])
                file_name.setStyleSheet("font-weight: bold;")
                
                threat_label = QLabel(f"Threat: {item_data.get('threat_name', 'Unknown')}")
                threat_label.setStyleSheet("color: #e74c3c; font-size: 11px;")
                
                file_info.addWidget(file_name)
                file_info.addWidget(threat_label)
                
                # Path and date column
                path_info = QVBoxLayout()
                
                path_label = QLabel(f"Original: {item_data.get('original_path', 'Unknown')}")
                path_label.setStyleSheet("color: #666; font-size: 11px;")
                path_label.setToolTip(item_data.get('original_path', ''))
                
                date = datetime.fromisoformat(item_data.get('quarantine_date', datetime.now().isoformat()))
                date_str = self.format_relative_time(date)
                date_label = QLabel(date_str)
                date_label.setStyleSheet("color: #888; font-size: 11px;")
                date_label.setToolTip(date.strftime("%Y-%m-%d %H:%M:%S"))
                
                path_info.addWidget(path_label)
                path_info.addWidget(date_label)
                
                # Size column
                size_label = QLabel(format_size(item_data.get('file_size', 0)))
                size_label.setStyleSheet("color: #888; font-size: 11px;")
                
                # Add columns to layout
                layout.addLayout(file_info, 1)  # File info gets more space
                layout.addLayout(path_info, 2)  # Path info gets most space
                layout.addWidget(size_label)    # Fixed width for size
                
                # Set up the list item
                widget.setLayout(layout)
                list_item.setSizeHint(widget.sizeHint())
                self.quarantine_list.addItem(list_item)
                self.quarantine_list.setItemWidget(list_item, widget)
            
        except Exception as e:
            logger.error(f"Error loading quarantined items: {e}")
            # Show error in UI
            error_item = QListWidgetItem(f"Error loading items: {str(e)}")
            error_item.setForeground(Qt.red)
            self.quarantine_list.addItem(error_item)
    
    def format_relative_time(self, date: datetime) -> str:
        """Format a datetime as a relative time string."""
        now = datetime.now()
        diff = now - date
        
        if diff < timedelta(minutes=1):
            return "Just now"
        elif diff < timedelta(hours=1):
            minutes = int(diff.total_seconds() / 60)
            return f"{minutes} minute{'s' if minutes != 1 else ''} ago"
        elif diff < timedelta(days=1):
            hours = int(diff.total_seconds() / 3600)
            return f"{hours} hour{'s' if hours != 1 else ''} ago"
        elif diff < timedelta(days=7):
            days = diff.days
            return f"{days} day{'s' if days != 1 else ''} ago"
        else:
            return date.strftime("%b %d, %Y")

    def restore_selected(self):
        """Restore selected items from quarantine."""
        selected = self.quarantine_list.selectedItems()
        if not selected:
            return
        
        reply = QMessageBox.question(
            self, 'Restore Files',
            f'Are you sure you want to restore {len(selected)} item(s)?\n\n' \
            f'Warning: These files were previously identified as threats.',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        
        if reply == QMessageBox.Yes:
            success_count = 0
            errors = []
            
            for item in selected:
                data = item.data(Qt.UserRole)
                if not data:
                    continue
                
                try:
                    success, message = quarantine_manager.restore_file(
                        data.get('qid'),
                        data.get('original_path')
                    )
                    if success:
                        success_count += 1
                        logger.info(f"Restored {data.get('file_name')} to {data.get('original_path')}")
                    else:
                        errors.append(f"{data.get('file_name')}: {message}")
                except Exception as e:
                    logger.error(f"Error restoring {data.get('file_name')}: {e}")
                    errors.append(f"{data.get('file_name')}: {str(e)}")
            
            # Show results
            result_msg = []
            if success_count > 0:
                result_msg.append(f"Successfully restored {success_count} item(s).")
            if errors:
                result_msg.append(f"\nFailed to restore {len(errors)} item(s):\n" + "\n".join(f"• {e}" for e in errors))
            
            QMessageBox.information(
                self,
                'Restore Complete',
                "\n".join(result_msg) if result_msg else "No items were restored."
            )
            
            # Refresh the list
            self.load_quarantined_items()

    def delete_selected(self):
        """Permanently delete selected items."""
        selected = self.quarantine_list.selectedItems()
        if not selected:
            return
        
        reply = QMessageBox.warning(
            self, 'Delete Files',
            f'Are you sure you want to permanently delete {len(selected)} item(s)?\n\n' \
            f'This action cannot be undone!',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        
        if reply == QMessageBox.Yes:
            success_count = 0
            errors = []
            
            for item in selected:
                data = item.data(Qt.UserRole)
                if not data:
                    continue
                
                try:
                    success = quarantine_manager.delete_file(data.get('qid'))
                    if success:
                        success_count += 1
                        logger.info(f"Deleted quarantined file: {data.get('file_name')}")
                    else:
                        errors.append(data.get('file_name'))
                except Exception as e:
                    logger.error(f"Error deleting {data.get('file_name')}: {e}")
                    errors.append(f"{data.get('file_name')}: {str(e)}")
            
            # Show results
            result_msg = []
            if success_count > 0:
                result_msg.append(f"Successfully deleted {success_count} item(s).")
            if errors:
                result_msg.append(f"\nFailed to delete {len(errors)} item(s):\n" + "\n".join(f"• {e}" for e in errors))
            
            QMessageBox.information(
                self,
                'Delete Complete',
                "\n".join(result_msg) if result_msg else "No items were deleted."
            )
            
            # Refresh the list
            self.load_quarantined_items()

    def update_buttons(self):
        """Update the state of action buttons based on selection."""
        has_selection = bool(self.quarantine_list.selectedItems())
        self.restore_btn.setEnabled(has_selection)
        self.delete_btn.setEnabled(has_selection)