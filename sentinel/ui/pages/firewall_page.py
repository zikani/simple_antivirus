"""Firewall page - live local socket inspection and user-managed rules."""

from __future__ import annotations

import psutil
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QCursor
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sentinel.core.constants import AMBER, BLUE, CORAL, FONT_DISPLAY, MINT, MINT_DIM, TEXT, TEXT_DIM, TEXT_FAINT
from sentinel.core.signature_db import SignatureDatabase
from sentinel.ui.widgets.common import make_icon_label


def _clear_layout(lay):
    while lay.count():
        item = lay.takeAt(0)
        w = item.widget()
        if w is not None:
            w.setParent(None)
            w.deleteLater()


class AddFirewallRuleDialog(QDialog):
    """Modal dialog to create a persistent monitoring/firewall rule."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Add Firewall Monitoring Rule")
        self.setMinimumWidth(420)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 20, 20, 20)
        lay.setSpacing(12)

        lay.addWidget(QLabel("Rule Description"))
        self.desc_edit = QLineEdit()
        self.desc_edit.setPlaceholderText("e.g., Flag incoming SSH traffic on port 22")
        lay.addWidget(self.desc_edit)

        row = QHBoxLayout()
        proto_col = QVBoxLayout()
        proto_col.addWidget(QLabel("Protocol"))
        self.proto_combo = QComboBox()
        self.proto_combo.addItems(["ANY", "TCP", "UDP"])
        proto_col.addWidget(self.proto_combo)
        row.addLayout(proto_col)

        port_col = QVBoxLayout()
        port_col.addWidget(QLabel("Port (0 = any)"))
        self.port_spin = QSpinBox()
        self.port_spin.setRange(0, 65535)
        self.port_spin.setValue(22)
        port_col.addWidget(self.port_spin)
        row.addLayout(port_col)

        action_col = QVBoxLayout()
        action_col.addWidget(QLabel("Policy"))
        self.action_combo = QComboBox()
        self.action_combo.addItems(["BLOCK", "ALLOW"])
        action_col.addWidget(self.action_combo)
        row.addLayout(action_col)

        lay.addLayout(row)

        btns = QHBoxLayout()
        btns.addStretch()
        cancel_btn = QPushButton("Cancel")
        cancel_btn.setProperty("class", "secondaryBtn")
        cancel_btn.clicked.connect(self.reject)

        save_btn = QPushButton("Add Rule")
        save_btn.setObjectName("scanBtn")
        save_btn.clicked.connect(self._accept_if_valid)
        btns.addWidget(cancel_btn)
        btns.addWidget(save_btn)
        lay.addLayout(btns)

    def _accept_if_valid(self):
        if not self.desc_edit.text().strip():
            QMessageBox.warning(self, "Description Required", "Enter a description for this rule.")
            return
        self.accept()

    def get_rule_data(self) -> dict:
        port_val = self.port_spin.value()
        return {
            "description": self.desc_edit.text().strip(),
            "protocol": self.proto_combo.currentText(),
            "port": port_val if port_val > 0 else None,
            "action": self.action_combo.currentText(),
        }


class FirewallPage(QWidget):
    def __init__(self, main_window):
        super().__init__()
        self.main_window = main_window
        self.sig_db = SignatureDatabase()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        scroll.setWidget(content)
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(36, 26, 36, 44)
        content_layout.setSpacing(0)

        content_layout.addLayout(self._build_topbar())
        content_layout.addSpacing(22)
        content_layout.addLayout(self._section_head("Network monitor status"))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_status_card())
        content_layout.addSpacing(30)
        content_layout.addLayout(self._section_head("Custom monitoring rules"))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_rules_list())
        content_layout.addSpacing(30)
        content_layout.addLayout(self._section_head("Live network connections"))
        content_layout.addSpacing(14)
        content_layout.addWidget(self._build_connections_table())
        content_layout.addStretch()

        layout.addWidget(scroll)
        self.refresh_data()

    def _build_topbar(self):
        row = QHBoxLayout()
        title = QLabel("Firewall & Network Inspector")
        title.setObjectName("pageTitle")
        row.addWidget(title)
        row.addStretch()

        refresh_btn = QPushButton("Refresh Sockets")
        refresh_btn.setProperty("class", "secondaryBtn")
        refresh_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        refresh_btn.clicked.connect(self.refresh_data)
        row.addWidget(refresh_btn)

        self.emergency_audit_btn = QPushButton("Emergency Revert to Audit")
        self.emergency_audit_btn.setProperty("class", "secondaryBtn")
        self.emergency_audit_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.emergency_audit_btn.clicked.connect(self._emergency_revert_wfp_audit)
        row.addWidget(self.emergency_audit_btn)
        return row

    def _section_head(self, title):
        row = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setObjectName("sectionHead")
        row.addWidget(lbl)
        row.addStretch()
        return row

    def _build_status_card(self):
        card = QFrame()
        card.setObjectName("statsCard")
        card.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 24, 24, 24)
        card_layout.setSpacing(14)

        header = QHBoxLayout()
        header.setSpacing(12)
        icon = make_icon_label("firewall", MINT_DIM, MINT, size=46, glyph_size=30)
        title = QLabel("Firewall Traffic Inspector")
        title.setStyleSheet(
            f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 18px; color: {TEXT};"
        )

        self.status_badge = QLabel("Monitoring")
        self.status_badge.setObjectName("statusBadge")

        header.addWidget(icon)
        header.addWidget(title)
        header.addStretch()
        header.addWidget(self.status_badge)

        self.status_desc = QLabel(
            "Inspecting live host sockets via psutil and matching ports against custom rules "
            "and Sentinel's suspicious port database."
        )
        self.status_desc.setStyleSheet(f"color: {TEXT_DIM}; font-size: 13px;")
        self.status_desc.setWordWrap(True)

        stats_row = QHBoxLayout()
        stats_row.setSpacing(32)
        self.active_stat_val = self._build_stat("Active connections", "0", MINT, stats_row)
        self.listen_stat_val = self._build_stat("Listening ports", "0", BLUE, stats_row)
        self.flagged_stat_val = self._build_stat("Flagged endpoints", "0", CORAL, stats_row)
        stats_row.addStretch()

        self.wfp_status_lbl = QLabel(
            "WFP Bridge: mode=audit_only · status=implemented_not_validated · rules=0"
        )
        self.wfp_status_lbl.setStyleSheet(f"color: {TEXT_FAINT}; font-size: 12px;")
        self.wfp_status_lbl.setWordWrap(True)

        card_layout.addLayout(header)
        card_layout.addWidget(self.status_desc)
        card_layout.addWidget(self.wfp_status_lbl)
        card_layout.addSpacing(8)
        card_layout.addLayout(stats_row)

        return card

    def _build_stat(self, label, value, color, parent_row):
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)

        val_lbl = QLabel(value)
        val_lbl.setStyleSheet(
            f"font-family: {FONT_DISPLAY}; font-weight: 700; font-size: 24px; color: {color};"
        )
        lbl_lbl = QLabel(label)
        lbl_lbl.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12px;")

        layout.addWidget(val_lbl)
        layout.addWidget(lbl_lbl)
        parent_row.addWidget(widget)
        return val_lbl

    def _build_rules_list(self):
        container = QFrame()
        container.setObjectName("statsCard")
        container.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        layout = QVBoxLayout(container)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(10)

        self.rules_list_layout = QVBoxLayout()
        self.rules_list_layout.setSpacing(8)
        layout.addLayout(self.rules_list_layout)

        add_btn = QPushButton("+ Add new rule")
        add_btn.setObjectName("addRuleBtn")
        add_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        add_btn.setStyleSheet(
            f"background: transparent; color: {MINT}; border: 1px dashed {MINT};"
            " border-radius: 10px; padding: 11px; font-weight: 600; font-size: 13px;"
        )
        add_btn.clicked.connect(self._open_add_rule_dialog)
        layout.addWidget(add_btn)

        return container

    def _build_rule_item(self, rule: dict):
        item = QFrame()
        item.setObjectName("ruleItem")
        item.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        layout = QHBoxLayout(item)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(12)

        is_active = bool(rule["enabled"])
        status_dot = QLabel("●")
        status_dot.setStyleSheet(f"color: {MINT if is_active else TEXT_FAINT}; font-size: 12px;")

        port_txt = f":{rule['port']}" if rule.get("port") else " (Any port)"
        text_lbl = QLabel(f"{rule['description']} [{rule['protocol']}{port_txt}]")
        text_lbl.setStyleSheet(f"color: {TEXT}; font-size: 13px;")
        text_lbl.setWordWrap(True)

        action_color = CORAL if rule["action"] == "BLOCK" else MINT
        tag_lbl = QLabel(rule["action"])
        tag_lbl.setStyleSheet(
            f"background: {action_color}22; color: {action_color}; border-radius: 6px;"
            " padding: 4px 10px; font-size: 11px; font-weight: 600;"
        )

        toggle_btn = QPushButton("Disable" if is_active else "Enable")
        toggle_btn.setProperty("class", "actionBtn")
        toggle_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        toggle_btn.clicked.connect(
            lambda _c, rid=rule["id"], en=is_active: self._toggle_rule(rid, not en)
        )

        del_btn = QPushButton("Delete")
        del_btn.setProperty("class", "actionBtn")
        del_btn.setStyleSheet(f"color: {CORAL};")
        del_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        del_btn.clicked.connect(lambda _c, rid=rule["id"]: self._delete_rule(rid))

        layout.addWidget(status_dot)
        layout.addWidget(text_lbl, 1)
        layout.addWidget(tag_lbl)
        layout.addWidget(toggle_btn)
        layout.addWidget(del_btn)
        return item

    def _build_connections_table(self):
        self.connections_table = QTableWidget()
        self.connections_table.setColumnCount(6)
        self.connections_table.setHorizontalHeaderLabels(
            ["Process", "Proto", "Local Address", "Remote Address", "Status", "Inspection"]
        )
        self.connections_table.verticalHeader().setVisible(False)
        self.connections_table.setAlternatingRowColors(True)
        self.connections_table.setMinimumHeight(250)
        self.connections_table.horizontalHeader().setStretchLastSection(True)
        return self.connections_table

    def _get_engine(self):
        return getattr(getattr(self.main_window, "realtime", None), "_engine", None)

    def _sync_wfp_rules(self, rules: list[dict]) -> None:
        engine = self._get_engine()
        if engine is None or not hasattr(engine, "upsert_wfp_rule"):
            return
        try:
            for rule in rules:
                port = rule.get("port")
                rid = int(rule["id"])
                if rule.get("action") == "BLOCK" and port:
                    engine.upsert_wfp_rule(
                        match_type="port",
                        value=int(port),
                        enabled=bool(rule.get("enabled")),
                        rule_id=rid,
                        label=str(rule.get("description", "")),
                    )
        except Exception:
            pass

    def _emergency_revert_wfp_audit(self):
        engine = self._get_engine()
        if engine is None or not hasattr(engine, "emergency_revert_wfp_audit"):
            QMessageBox.information(
                self,
                "WFP Bridge Unavailable",
                "Real-time engine WFP bridge is not initialized; default policy remains audit_only.",
            )
            return
        confirm = QMessageBox.question(
            self,
            "Confirm Emergency Revert to Audit",
            "Force the WFP network bridge back into audit_only mode immediately?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        status = engine.emergency_revert_wfp_audit()
        self.main_window.logger.log(
            "WARNING",
            f"WFP emergency revert to {status['active_mode']} (reverts={status['emergency_reverts']})",
        )
        self.refresh_data()

    def _open_add_rule_dialog(self):
        dlg = AddFirewallRuleDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            data = dlg.get_rule_data()
            self.main_window.db.add_firewall_rule(
                description=data["description"],
                protocol=data["protocol"],
                port=data["port"],
                action=data["action"],
            )
            self.main_window.logger.log("INFO", f"Added firewall rule: {data['description']}")
            self.refresh_data()

    def _toggle_rule(self, rule_id: int, enabled: bool):
        self.main_window.db.toggle_firewall_rule(rule_id, enabled)
        self.refresh_data()

    def _delete_rule(self, rule_id: int):
        self.main_window.db.delete_firewall_rule(rule_id)
        engine = self._get_engine()
        if engine is not None and hasattr(engine, "remove_wfp_rule"):
            try:
                engine.remove_wfp_rule(int(rule_id))
            except Exception:
                pass
        self.refresh_data()

    def refresh_data(self):
        fw_enabled = self.main_window.modules.get_module_state("firewall")
        badge_color = MINT if fw_enabled else AMBER
        self.status_badge.setText("Active" if fw_enabled else "Module Paused")
        self.status_badge.setStyleSheet(
            f"background-color: {badge_color}33; color: {badge_color};"
            " border-radius: 12px; padding: 6px 14px; font-weight: 600; font-size: 12px;"
        )

        # Refresh rules and sync BLOCK port rules to live WFP bridge
        _clear_layout(self.rules_list_layout)
        rules = self.main_window.db.get_firewall_rules()
        self._sync_wfp_rules(rules)
        engine = self._get_engine()
        if engine is not None and hasattr(engine, "get_wfp_status"):
            try:
                wfp = engine.get_wfp_status()
                self.wfp_status_lbl.setText(
                    f"WFP Bridge: mode={wfp['active_mode']} · "
                    f"status={wfp['implementation_status']} · "
                    f"rules={wfp['rule_count']} · "
                    f"inspected={wfp['events_inspected']} · "
                    f"blocked={wfp['connections_blocked']} · "
                    f"reverts={wfp['emergency_reverts']}"
                )
            except Exception:
                pass
        if not rules:
            empty = QLabel(
                "No custom monitoring rules configured yet. Add a rule to flag or track specific ports."
            )
            empty.setStyleSheet(f"color: {TEXT_DIM}; font-size: 12.5px; padding: 8px;")
            self.rules_list_layout.addWidget(empty)
        else:
            for rule in rules:
                self.rules_list_layout.addWidget(self._build_rule_item(rule))

        # Inspect live sockets
        blocked_ports = {
            r["port"]
            for r in rules
            if r["enabled"] and r["action"] == "BLOCK" and r.get("port")
        }
        suspicious_ports = set()
        for p in self.sig_db.behavioral_signatures.get("suspicious_network_ports", []):
            try:
                suspicious_ports.add(int(p))
            except (TypeError, ValueError):
                pass

        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            conns = []

        proc_names: dict[int, str] = {}
        active_count = 0
        listen_count = 0
        flagged_count = 0

        self.connections_table.setUpdatesEnabled(False)
        try:
            self.connections_table.setRowCount(0)
            for conn in conns[:100]:
                laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "—"
                raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "—"
                lport = conn.laddr.port if conn.laddr else None
                rport = conn.raddr.port if conn.raddr else None

                proto = "TCP" if conn.type == 1 else ("UDP" if conn.type == 2 else str(conn.type))
                status = conn.status or "OPEN"

                if status == "LISTEN":
                    listen_count += 1
                elif status == "ESTABLISHED":
                    active_count += 1

                pid = conn.pid
                if pid and pid not in proc_names:
                    try:
                        proc_names[pid] = psutil.Process(pid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        proc_names[pid] = f"pid:{pid}"
                proc_name = proc_names.get(pid, "system") if pid else "system"

                inspection = "Allowed"
                if (lport in blocked_ports) or (rport in blocked_ports):
                    inspection = "Matches BLOCK Rule"
                    flagged_count += 1
                elif (lport in suspicious_ports) or (rport in suspicious_ports):
                    inspection = "Suspicious Port Signature"
                    flagged_count += 1

                row = self.connections_table.rowCount()
                self.connections_table.insertRow(row)
                self.connections_table.setItem(row, 0, QTableWidgetItem(proc_name))
                self.connections_table.setItem(row, 1, QTableWidgetItem(proto))
                self.connections_table.setItem(row, 2, QTableWidgetItem(laddr))
                self.connections_table.setItem(row, 3, QTableWidgetItem(raddr))
                self.connections_table.setItem(row, 4, QTableWidgetItem(status))
                insp_item = QTableWidgetItem(inspection)
                if inspection != "Allowed":
                    insp_item.setForeground(Qt.GlobalColor.red)
                self.connections_table.setItem(row, 5, insp_item)
        finally:
            self.connections_table.setUpdatesEnabled(True)

        self.active_stat_val.setText(str(active_count))
        self.listen_stat_val.setText(str(listen_count))
        self.flagged_stat_val.setText(str(flagged_count))
