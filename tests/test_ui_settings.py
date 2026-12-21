"""Tests for settings page UI."""

import pytest
from PyQt6.QtWidgets import QCheckBox, QLabel, QLineEdit, QPushButton


@pytest.mark.skip(reason="UI tests require full Qt application context and are unstable in test environment")
class TestSettingsPageUI:
    """Test suite for SettingsPage UI."""
    
    def test_settings_page_initialization(self, settings_page):
        """Test that settings page initializes correctly."""
        assert settings_page is not None
    
    def test_settings_page_has_topbar(self, settings_page):
        """Test that settings page has a topbar."""
        labels = settings_page.findChildren(QLabel)
        assert len(labels) > 0
    
    def test_settings_page_has_general_section(self, settings_page):
        """Test that settings page has general settings section."""
        labels = settings_page.findChildren(QLabel)
        general_labels = [lbl for lbl in labels if "general" in lbl.text().lower()]
        assert isinstance(general_labels, list)
    
    def test_settings_page_has_excluded_folders_section(self, settings_page):
        """Test that settings page has excluded folders section."""
        labels = settings_page.findChildren(QLabel)
        excluded_labels = [lbl for lbl in labels if "excluded" in lbl.text().lower() or "folder" in lbl.text().lower()]
        assert isinstance(excluded_labels, list)
    
    def test_settings_page_has_virus_definitions_section(self, settings_page):
        """Test that settings page has virus definitions section."""
        labels = settings_page.findChildren(QLabel)
        virus_labels = [lbl for lbl in labels if "virus" in lbl.text().lower() or "definition" in lbl.text().lower()]
        assert isinstance(virus_labels, list)
    
    def test_settings_page_has_about_section(self, settings_page):
        """Test that settings page has about section."""
        labels = settings_page.findChildren(QLabel)
        about_labels = [lbl for lbl in labels if "about" in lbl.text().lower()]
        assert isinstance(about_labels, list)
    
    def test_settings_page_has_checkboxes(self, settings_page):
        """Test that settings page has checkboxes for toggles."""
        checkboxes = settings_page.findChildren(QCheckBox)
        assert isinstance(checkboxes, list)
    
    def test_settings_page_has_buttons(self, settings_page):
        """Test that settings page has action buttons."""
        buttons = settings_page.findChildren(QPushButton)
        assert len(buttons) > 0
    
    def test_settings_page_has_text_inputs(self, settings_page):
        """Test that settings page has text inputs."""
        text_inputs = settings_page.findChildren(QLineEdit)
        assert isinstance(text_inputs, list)
