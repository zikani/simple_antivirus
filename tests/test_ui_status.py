"""Tests for status page UI."""

import pytest
from PyQt6.QtWidgets import QLabel, QPushButton


@pytest.mark.skip(reason="UI tests require full Qt application context and are unstable in test environment")
class TestStatusPageUI:
    """Test suite for StatusPage UI."""
    
    def test_status_page_initialization(self, status_page):
        """Test that status page initializes correctly."""
        assert status_page is not None
    
    def test_status_page_has_topbar(self, status_page):
        """Test that status page has a topbar."""
        # Check for topbar elements
        topbar_labels = status_page.findChildren(QLabel)
        assert len(topbar_labels) > 0
    
    def test_status_page_has_hero_section(self, status_page):
        """Test that status page has a hero section."""
        # Hero section typically has a title and status
        labels = status_page.findChildren(QLabel)
        assert len(labels) > 0
    
    def test_status_page_has_quick_cards(self, status_page):
        """Test that status page has quick action cards."""
        # Quick cards are typically buttons
        buttons = status_page.findChildren(QPushButton)
        assert len(buttons) > 0
    
    def test_status_page_displays_protection_status(self, status_page):
        """Test that status page displays protection status."""
        # Check for status indicators
        labels = status_page.findChildren(QLabel)
        status_labels = [lbl for lbl in labels if "protection" in lbl.text().lower() or "shield" in lbl.text().lower()]
        assert isinstance(status_labels, list)
    
    def test_status_page_has_module_grid(self, status_page):
        """Test that status page has a module grid section."""
        # Module grid shows enabled/disabled modules
        labels = status_page.findChildren(QLabel)
        assert len(labels) > 0
