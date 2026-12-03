"""Global Qt stylesheet with modern dark glassmorphism, refined typography, and high contrast."""

from sentinel.core.constants import (
    AMBER,
    AMBER_DIM,
    BG,
    BG_CARD,
    BG_CARD_HOVER,
    BG_ELEVATED,
    BG_GLASS_BOTTOM,
    BG_GLASS_SUBTLE,
    BG_GLASS_TOP,
    BLUE,
    BLUE_DIM,
    CORAL,
    CORAL_DIM,
    FONT_BODY,
    FONT_DISPLAY,
    FONT_MONO,
    LINE,
    LINE_GLOW,
    LINE_STRONG,
    MINT,
    MINT_BRIGHT,
    MINT_DIM,
    TEXT,
    TEXT_DIM,
    TEXT_FAINT,
)

DISPLAY_STACK = f'"{FONT_DISPLAY}", "Noto Sans", "Segoe UI", "Liberation Sans", sans-serif'
BODY_STACK = f'"{FONT_BODY}", "Noto Sans", "Liberation Sans", "DejaVu Sans", sans-serif'
MONO_STACK = f'"{FONT_MONO}", "JetBrains Mono", "DejaVu Sans Mono", monospace'

GLASS_SURFACE = (
    f"qlineargradient(x1:0, y1:0, x2:0, y2:1, "
    f"stop:0 {BG_GLASS_TOP}, stop:1 {BG_GLASS_BOTTOM})"
)
GLASS_SURFACE_HOVER = (
    "qlineargradient(x1:0, y1:0, x2:0, y2:1, "
    "stop:0 rgba(40, 62, 95, 228), stop:1 rgba(20, 33, 54, 236))"
)
HERO_GLASS = (
    "qlineargradient(x1:0, y1:0, x2:1, y2:1, "
    "stop:0 rgba(30, 54, 82, 224), stop:0.55 rgba(19, 32, 52, 226), stop:1 rgba(13, 22, 36, 236))"
)

STYLESHEET = f"""
QMainWindow {{
    background-color: {BG};
    font-family: {BODY_STACK};
}}
QWidget#root {{
    background: qradialgradient(
        cx:0.22, cy:0.06, radius:1.15, fx:0.22, fy:0.06,
        stop:0 #13253D, stop:0.42 #0B1422, stop:1 {BG}
    );
    font-family: {BODY_STACK};
}}
QScrollArea {{
    border: none;
    background: transparent;
}}
QScrollArea > QWidget > QWidget {{
    background: transparent;
}}
QScrollBar:vertical {{
    background: transparent;
    width: 8px;
    margin: 4px 2px 4px 2px;
}}
QScrollBar::handle:vertical {{
    background: rgba(168, 198, 236, 56);
    border-radius: 4px;
    min-height: 36px;
}}
QScrollBar::handle:vertical:hover {{
    background: rgba(168, 198, 236, 110);
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
    background: transparent;
    height: 0px;
}}
QLabel {{
    color: {TEXT};
    font-family: {BODY_STACK};
}}

/* ── Sidebar Navigation ─────────────────────────────────────────────────── */
QFrame#sidebar {{
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(16, 27, 45, 246),
        stop:1 rgba(9, 15, 26, 250)
    );
    border-right: 1px solid {LINE};
}}
QFrame#sidebarBrandBadge {{
    background: qlineargradient(
        x1:0, y1:0, x2:1, y2:1,
        stop:0 rgba(31, 227, 168, 52),
        stop:1 rgba(76, 141, 255, 28)
    );
    border: 1px solid rgba(31, 227, 168, 96);
    border-radius: 12px;
}}
QLabel#brand {{
    font-family: {DISPLAY_STACK};
    font-size: 19px;
    font-weight: 700;
    letter-spacing: -0.2px;
    color: {TEXT};
}}
QLabel#brandTag {{
    font-family: {MONO_STACK};
    font-size: 9.5px;
    font-weight: 600;
    letter-spacing: 1.4px;
    color: {MINT};
}}
QFrame#sidebarDivider {{
    background-color: {LINE};
    max-height: 1px;
    min-height: 1px;
    border: none;
}}
QLabel#navGroupLabel {{
    color: {TEXT_FAINT};
    font-size: 10.5px;
    font-weight: 700;
    letter-spacing: 1.4px;
    padding: 8px 12px 4px 12px;
}}
QPushButton.navItem {{
    text-align: left;
    padding: 10px 14px;
    margin: 1px 0px;
    min-height: 24px;
    border-radius: 12px;
    border: 1px solid transparent;
    background: transparent;
    color: {TEXT_DIM};
    font-family: {BODY_STACK};
    font-size: 13.5px;
    font-weight: 500;
}}
QPushButton.navItem[collapsed="true"] {{
    text-align: center;
    padding: 10px 6px;
}}
QPushButton.navItem:hover {{
    background: {BG_GLASS_SUBTLE};
    border: 1px solid rgba(168, 198, 236, 44);
    color: {TEXT};
}}
QPushButton.navItem:checked {{
    background: qlineargradient(
        x1:0, y1:0, x2:1, y2:0,
        stop:0 rgba(31, 227, 168, 52),
        stop:1 rgba(31, 227, 168, 16)
    );
    border: 1px solid rgba(31, 227, 168, 92);
    border-left: 3px solid {MINT};
    color: {TEXT};
    font-weight: 600;
}}
QPushButton.navItem[collapsed="true"]:checked {{
    border: 1px solid rgba(31, 227, 168, 110);
    border-left: 1px solid rgba(31, 227, 168, 110);
}}

QFrame#ossCard {{
    background: qlineargradient(
        x1:0, y1:0, x2:1, y2:1,
        stop:0 rgba(31, 227, 168, 28),
        stop:1 rgba(76, 141, 255, 18)
    );
    border: 1px solid rgba(31, 227, 168, 64);
    border-radius: 14px;
}}
QLabel#ossTitle {{
    font-family: {DISPLAY_STACK};
    font-weight: 700;
    font-size: 12.5px;
    color: {MINT_BRIGHT};
}}
QLabel#ossDesc {{
    font-size: 11.5px;
    color: {TEXT_DIM};
}}

/* ── Topbar & Window Controls ───────────────────────────────────────────── */
QLabel#pageTitle {{
    font-family: {DISPLAY_STACK};
    font-size: 24px;
    font-weight: 700;
    letter-spacing: -0.3px;
    color: {TEXT};
}}
QPushButton.iconBtn {{
    background: {GLASS_SURFACE};
    border: 1px solid {LINE_STRONG};
    border-radius: 11px;
    color: {TEXT_DIM};
    font-size: 15px;
}}
QPushButton.iconBtn:hover {{
    background: {GLASS_SURFACE_HOVER};
    border: 1px solid rgba(186, 214, 248, 110);
    color: {TEXT};
}}
QFrame#windowDragBar {{
    background-color: rgba(9, 15, 26, 220);
    border-bottom: 1px solid {LINE};
}}
QPushButton.winCtrlBtn, QPushButton.winCtrlClose {{
    background: transparent;
    border: none;
    border-radius: 6px;
    color: {TEXT_DIM};
    font-size: 13px;
    font-weight: 600;
}}
QPushButton.winCtrlBtn:hover {{
    background-color: rgba(168, 198, 236, 30);
    color: {TEXT};
}}
QPushButton.winCtrlClose:hover {{
    background-color: {CORAL};
    color: #FFFFFF;
}}
QDialog {{
    background-color: {BG};
    color: {TEXT};
}}
QComboBox, QSpinBox, QTimeEdit {{
    background-color: {BG_ELEVATED};
    border: 1px solid {LINE_STRONG};
    border-radius: 9px;
    color: {TEXT};
    padding: 7px 12px;
    font-size: 13px;
}}
QComboBox QAbstractItemView {{
    background-color: {BG_ELEVATED};
    color: {TEXT};
    selection-background-color: {MINT_DIM};
}}

/* ── Hero Glass Card & Action Buttons ───────────────────────────────────── */
QFrame#heroCard {{
    background: {HERO_GLASS};
    border: 1px solid rgba(186, 214, 248, 66);
    border-radius: 22px;
}}
QLabel#heroEyebrow {{
    color: {MINT};
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 1.2px;
}}
QLabel#heroTitle {{
    font-family: {DISPLAY_STACK};
    font-size: 28px;
    font-weight: 700;
    letter-spacing: -0.4px;
    color: {TEXT};
}}
QLabel#heroDesc {{
    color: {TEXT_DIM};
    font-size: 13.5px;
}}
QFrame.metaChip {{
    background-color: rgba(10, 18, 30, 145);
    border: 1px solid rgba(168, 198, 236, 38);
    border-radius: 11px;
}}
QLabel.metaLabel {{
    color: {TEXT_FAINT};
    font-size: 10.5px;
    font-weight: 700;
    letter-spacing: 1px;
}}
QLabel.metaValue {{
    color: {TEXT};
    font-family: {MONO_STACK};
    font-size: 13.5px;
    font-weight: 700;
}}

QPushButton#scanBtn {{
    font-family: {DISPLAY_STACK};
    font-weight: 700;
    font-size: 15.5px;
    background: qlineargradient(
        x1:0, y1:0, x2:1, y2:1,
        stop:0 #35F5BC, stop:1 #15C994
    );
    color: #041D15;
    border: 1px solid rgba(255, 255, 255, 96);
    border-radius: 14px;
    padding: 15px 28px;
    min-height: 24px;
}}
QPushButton#scanBtn:hover {{
    background: qlineargradient(
        x1:0, y1:0, x2:1, y2:1,
        stop:0 #58F9CA, stop:1 #24DCA4
    );
    border: 1px solid rgba(255, 255, 255, 145);
}}
QPushButton#scanBtn:pressed {{
    background: #14BC89;
}}
QPushButton#scanBtn:disabled {{
    background: rgba(31, 227, 168, 125);
    border: 1px solid rgba(31, 227, 168, 80);
    color: rgba(4, 29, 21, 180);
}}

QPushButton#scheduleBtn {{
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(168, 198, 236, 36), stop:1 rgba(130, 162, 204, 18)
    );
    color: {TEXT};
    border: 1px solid rgba(186, 214, 248, 82);
    border-radius: 14px;
    padding: 13px 26px;
    min-height: 22px;
    font-family: {BODY_STACK};
    font-size: 14px;
    font-weight: 600;
}}
QPushButton#scheduleBtn:hover {{
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 rgba(186, 214, 248, 56), stop:1 rgba(148, 178, 218, 30)
    );
    border: 1px solid rgba(31, 227, 168, 145);
    color: #FFFFFF;
}}
QPushButton#scheduleBtn:disabled {{
    color: {TEXT_FAINT};
    border-color: {LINE};
}}

QPushButton.secondaryBtn {{
    background: rgba(148, 178, 218, 20);
    color: {TEXT};
    border: 1px solid {LINE_STRONG};
    border-radius: 11px;
    padding: 10px 20px;
    font-size: 13px;
    font-weight: 600;
}}
QPushButton.secondaryBtn:hover {{
    background: rgba(148, 178, 218, 38);
    border: 1px solid rgba(186, 214, 248, 120);
    color: #FFFFFF;
}}

QLabel#scanFileLbl, QLabel#scanPctLbl {{
    font-family: {MONO_STACK};
    font-size: 11.5px;
    color: {TEXT_DIM};
}}
QProgressBar#scanBar {{
    background-color: rgba(168, 198, 236, 40);
    border: none;
    border-radius: 4px;
    height: 6px;
}}
QProgressBar#scanBar::chunk {{
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {MINT}, stop:1 {BLUE});
    border-radius: 4px;
}}

/* ── Glass Action & Protection Cards ────────────────────────────────────── */
QFrame.quickCard, QFrame.scanTypeCard {{
    background: {GLASS_SURFACE};
    border: 1px solid rgba(186, 214, 248, 52);
    border-radius: 16px;
}}
QFrame.quickCard:hover, QFrame.scanTypeCard:hover {{
    background: {GLASS_SURFACE_HOVER};
    border: 1px solid rgba(31, 227, 168, 128);
}}
QLabel.quickTitle, QLabel.scanTypeTitle {{
    font-family: {DISPLAY_STACK};
    font-size: 14.5px;
    font-weight: 700;
    color: {TEXT};
}}
QLabel.quickDesc, QLabel.scanTypeDesc {{
    font-size: 12px;
    color: {TEXT_DIM};
}}
QLabel.quickIcon {{
    border-radius: 12px;
    font-size: 15px;
}}

QLabel#sectionHead {{
    font-family: {DISPLAY_STACK};
    font-size: 16.5px;
    font-weight: 700;
    color: {TEXT};
}}
QLabel#sectionLink {{
    color: {MINT};
    font-size: 12.5px;
    font-weight: 600;
}}
QLabel#sectionLink:hover {{
    color: {MINT_BRIGHT};
}}

QFrame.moduleCard {{
    background: {GLASS_SURFACE};
    border: 1px solid rgba(186, 214, 248, 54);
    border-radius: 16px;
}}
QFrame.moduleCard[active="true"] {{
    background: qlineargradient(
        x1:0, y1:0, x2:1, y2:1,
        stop:0 rgba(28, 50, 74, 216), stop:1 rgba(15, 26, 44, 226)
    );
    border: 1px solid rgba(31, 227, 168, 72);
}}
QFrame.moduleCard:hover {{
    background: {GLASS_SURFACE_HOVER};
    border: 1px solid rgba(31, 227, 168, 145);
}}
QFrame.panelCard {{
    background: {GLASS_SURFACE};
    border: 1px solid rgba(186, 214, 248, 52);
    border-radius: 16px;
}}
QLabel.moduleIcon {{
    border-radius: 12px;
    font-size: 15px;
}}
QLabel.moduleName {{
    font-family: {DISPLAY_STACK};
    font-size: 14.5px;
    font-weight: 700;
    color: {TEXT};
}}
QLabel.moduleDesc {{
    font-size: 12px;
    color: {TEXT_DIM};
}}
QLabel.moduleStateOn {{
    font-family: {MONO_STACK};
    font-size: 11.5px;
    font-weight: 700;
    color: {MINT};
}}
QLabel.moduleStateOff {{
    font-family: {MONO_STACK};
    font-size: 11.5px;
    font-weight: 600;
    color: {TEXT_FAINT};
}}

QFrame#statsCard, QFrame#logCard, QFrame#resultsCard, QFrame#historyCard {{
    background: {GLASS_SURFACE};
    border: 1px solid rgba(186, 214, 248, 52);
    border-radius: 16px;
}}
QFrame#ruleItem, QFrame#startupItem, QFrame#toolItem, QFrame#junkCategory {{
    background-color: rgba(11, 19, 32, 160);
    border: 1px solid rgba(168, 198, 236, 36);
    border-radius: 12px;
}}
QLabel.statLabel {{
    color: {TEXT_DIM};
    font-size: 13px;
}}
QLabel.statValue {{
    font-family: {MONO_STACK};
    font-size: 15.5px;
    font-weight: 700;
    color: {TEXT};
}}
QFrame.statDivider {{
    background-color: {LINE};
    max-height: 1px;
}}

QListWidget#logList {{
    background: transparent;
    border: none;
    font-family: {MONO_STACK};
}}
QListWidget#logList::item {{
    border: none;
    padding: 0;
    margin: 2px 0;
}}
QListWidget#logList::item:hover {{
    background: rgba(168, 198, 236, 18);
    border-radius: 8px;
}}

QTableWidget {{
    background: {GLASS_SURFACE};
    border: 1px solid rgba(186, 214, 248, 52);
    border-radius: 14px;
    gridline-color: {LINE};
    color: {TEXT};
    font-family: {MONO_STACK};
    font-size: 12px;
    alternate-background-color: rgba(148, 178, 218, 12);
}}
QTableWidget::item {{
    padding: 8px;
}}
QHeaderView::section {{
    background-color: rgba(13, 22, 36, 230);
    color: {TEXT_DIM};
    border: none;
    border-bottom: 1px solid {LINE};
    padding: 10px 8px;
    font-family: {BODY_STACK};
    font-size: 11.5px;
    font-weight: 700;
}}

QPushButton.actionBtn {{
    background-color: rgba(148, 178, 218, 22);
    border: 1px solid {LINE_STRONG};
    border-radius: 8px;
    color: {TEXT};
    padding: 6px 12px;
    font-size: 11.5px;
    font-weight: 600;
}}
QPushButton.actionBtn:hover {{
    color: #FFFFFF;
    background-color: rgba(148, 178, 218, 44);
    border-color: rgba(186, 214, 248, 120);
}}
QPushButton.actionBtnDanger:hover {{
    color: {CORAL};
    border-color: {CORAL_DIM};
}}

QFrame#placeholderCard {{
    background: {GLASS_SURFACE};
    border: 1px solid {LINE};
    border-radius: 20px;
}}
QLabel#placeholderTitle {{
    font-family: {DISPLAY_STACK};
    font-size: 22px;
    font-weight: 700;
}}
QLabel#placeholderDesc {{
    color: {TEXT_DIM};
    font-size: 13px;
}}

QCheckBox {{
    color: {TEXT};
    spacing: 8px;
}}
QLineEdit, QListWidget#excludeList {{
    background-color: rgba(11, 19, 32, 210);
    border: 1px solid {LINE_STRONG};
    border-radius: 10px;
    color: {TEXT};
    padding: 9px 12px;
    font-size: 13px;
}}
QLineEdit:focus {{
    border: 1px solid {MINT};
}}
"""

PAGE_EXTRA = f"""
QLabel.tagOk {{ background-color: {MINT_DIM}; color: {MINT}; }}
QLabel.tagWarn {{ background-color: {AMBER_DIM}; color: {AMBER}; }}
QLabel.tagInfo {{ background-color: {BLUE_DIM}; color: {BLUE}; }}
QLabel.tagDanger {{ background-color: {CORAL_DIM}; color: {CORAL}; }}
"""

STYLESHEET += PAGE_EXTRA
