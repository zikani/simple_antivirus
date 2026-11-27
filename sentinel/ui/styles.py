"""Global Qt stylesheet."""

from sentinel.core.constants import (
    AMBER, AMBER_DIM, BG, BG_CARD, BG_CARD_HOVER, BG_ELEVATED, BLUE, BLUE_DIM,
    CORAL, CORAL_DIM, FONT_BODY, FONT_DISPLAY, FONT_MONO, LINE, LINE_STRONG,
    MINT, MINT_DIM, TEXT, TEXT_DIM, TEXT_FAINT,
)

STYLESHEET = f"""
QMainWindow, QWidget#root {{
    background-color: {BG};
}}
QScrollArea {{ border: none; background: transparent; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QLabel {{ color: {TEXT}; }}

QFrame#sidebar {{
    background-color: {BG_ELEVATED};
    border-right: 1px solid {LINE};
}}
QLabel#brand {{
    font-family: "{FONT_DISPLAY}";
    font-size: 17px;
    font-weight: 700;
    color: {TEXT};
}}
QLabel#navGroupLabel {{
    color: {TEXT_FAINT};
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 1px;
    padding: 6px 4px;
}}
QPushButton.navItem {{
    text-align: left;
    padding: 10px 12px;
    border-radius: 10px;
    border: none;
    background: transparent;
    color: {TEXT_DIM};
    font-size: 13.5px;
    font-weight: 500;
}}
QPushButton.navItem[collapsed="true"] {{
    text-align: center;
    padding: 10px 6px;
}}
QPushButton.navItem:hover {{ background: rgba(148,168,196,15); color: {TEXT}; }}
QPushButton.navItem:checked {{ background: {MINT_DIM}; color: {MINT}; font-weight: 600; }}

QFrame#ossCard {{
    background-color: rgba(31,227,168,12);
    border: 1px solid {LINE};
    border-radius: 12px;
}}
QLabel#ossTitle {{ font-family: "{FONT_DISPLAY}"; font-weight: 700; font-size: 12.5px; color: {MINT}; }}
QLabel#ossDesc {{ font-size: 11px; color: {TEXT_DIM}; }}

QLabel#pageTitle {{ font-family: "{FONT_DISPLAY}"; font-size: 21px; font-weight: 700; }}
QPushButton.iconBtn {{
    background-color: {BG_CARD};
    border: 1px solid {LINE_STRONG};
    border-radius: 9px;
    color: {TEXT_DIM};
    font-size: 15px;
}}
QPushButton.iconBtn:hover {{ background-color: {BG_CARD_HOVER}; color: {TEXT}; }}
QFrame#windowDragBar {{
    background-color: {BG};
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
    background-color: rgba(148,168,196,24);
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
    border-radius: 8px;
    color: {TEXT};
    padding: 6px 10px;
}}
QComboBox QAbstractItemView {{
    background-color: {BG_ELEVATED};
    color: {TEXT};
    selection-background-color: {MINT_DIM};
}}

QFrame#heroCard {{
    background-color: {BG_CARD};
    border: 1px solid {LINE};
    border-radius: 20px;
}}
QLabel#heroEyebrow {{ color: {MINT}; font-size: 12px; font-weight: 700; letter-spacing: 1px; }}
QLabel#heroTitle {{ font-family: "{FONT_DISPLAY}"; font-size: 25px; font-weight: 700; color: {TEXT}; }}
QLabel#heroDesc {{ color: {TEXT_DIM}; font-size: 13px; }}
QLabel.metaLabel {{ color: {TEXT_FAINT}; font-size: 11.5px; }}
QLabel.metaValue {{ color: {TEXT}; font-family: "{FONT_MONO}"; font-size: 13px; font-weight: 600; }}

QPushButton#scanBtn {{
    font-family: "{FONT_DISPLAY}";
    font-weight: 700;
    font-size: 14px;
    background-color: {MINT};
    color: #062017;
    border: none;
    border-radius: 11px;
    padding: 13px 22px;
}}
QPushButton#scanBtn:hover {{ background-color: #3EF0BE; }}
QPushButton#scanBtn:disabled {{ background-color: rgba(31,227,168,120); color: #06201799; }}
QPushButton#scheduleBtn, QPushButton.secondaryBtn {{
    background: transparent;
    color: {TEXT_DIM};
    border: 1px solid {LINE_STRONG};
    border-radius: 11px;
    padding: 11px 22px;
    font-size: 12.5px;
    font-weight: 600;
}}
QPushButton#scheduleBtn:hover, QPushButton.secondaryBtn:hover {{ color: {TEXT}; }}

QLabel#scanFileLbl, QLabel#scanPctLbl {{ font-family: "{FONT_MONO}"; font-size: 11px; color: {TEXT_DIM}; }}
QProgressBar#scanBar {{
    background-color: {LINE_STRONG};
    border: none;
    border-radius: 3px;
    height: 5px;
}}
QProgressBar#scanBar::chunk {{
    background-color: {MINT};
    border-radius: 3px;
}}

QFrame.quickCard, QFrame.scanTypeCard {{
    background-color: {BG_CARD};
    border: 1px solid {LINE};
    border-radius: 14px;
}}
QFrame.quickCard:hover, QFrame.scanTypeCard:hover {{
    border: 1px solid {LINE_STRONG};
    background-color: {BG_CARD_HOVER};
}}
QLabel.quickTitle, QLabel.scanTypeTitle {{ font-size: 13.5px; font-weight: 700; color: {TEXT}; }}
QLabel.quickDesc, QLabel.scanTypeDesc {{ font-size: 11.5px; color: {TEXT_FAINT}; }}
QLabel.quickIcon {{ border-radius: 9px; font-size: 15px; }}

QLabel#sectionHead {{ font-family: "{FONT_DISPLAY}"; font-size: 15px; font-weight: 700; }}
QLabel#sectionLink {{ color: {TEXT_DIM}; font-size: 12px; }}

QFrame.moduleCard, QFrame.panelCard {{
    background-color: {BG_CARD};
    border: 1px solid {LINE};
    border-radius: 14px;
}}
QFrame.moduleCard:hover {{ border: 1px solid {LINE_STRONG}; }}
QLabel.moduleIcon {{ border-radius: 9px; font-size: 15px; }}
QLabel.moduleName {{ font-size: 13.5px; font-weight: 700; color: {TEXT}; }}
QLabel.moduleDesc {{ font-size: 11.5px; color: {TEXT_FAINT}; }}
QLabel.moduleStateOn {{ font-family: "{FONT_MONO}"; font-size: 11px; color: {MINT}; }}
QLabel.moduleStateOff {{ font-family: "{FONT_MONO}"; font-size: 11px; color: {TEXT_FAINT}; }}

QFrame#statsCard, QFrame#logCard, QFrame#resultsCard, QFrame#historyCard {{
    background-color: {BG_CARD};
    border: 1px solid {LINE};
    border-radius: 14px;
}}
QLabel.statLabel {{ color: {TEXT_DIM}; font-size: 12.5px; }}
QLabel.statValue {{ font-family: "{FONT_MONO}"; font-size: 15px; font-weight: 600; color: {TEXT}; }}
QFrame.statDivider {{ background-color: {LINE}; max-height: 1px; }}

QListWidget#logList {{
    background: transparent;
    border: none;
    font-family: "{FONT_MONO}";
}}
QListWidget#logList::item {{ border: none; padding: 0; margin: 1px 0; }}
QListWidget#logList::item:hover {{ background: rgba(148,168,196,12); border-radius: 7px; }}

QTableWidget {{
    background-color: transparent;
    border: none;
    gridline-color: {LINE};
    color: {TEXT};
    font-family: "{FONT_MONO}";
    font-size: 12px;
}}
QTableWidget::item {{ padding: 6px; }}
QHeaderView::section {{
    background-color: {BG_ELEVATED};
    color: {TEXT_DIM};
    border: none;
    border-bottom: 1px solid {LINE};
    padding: 8px;
    font-family: "{FONT_BODY}";
    font-size: 11px;
    font-weight: 600;
}}

QPushButton.actionBtn {{
    background-color: {BG_ELEVATED};
    border: 1px solid {LINE_STRONG};
    border-radius: 7px;
    color: {TEXT_DIM};
    padding: 5px 10px;
    font-size: 11px;
}}
QPushButton.actionBtn:hover {{ color: {TEXT}; background-color: {BG_CARD_HOVER}; }}
QPushButton.actionBtnDanger:hover {{ color: {CORAL}; border-color: {CORAL_DIM}; }}

QFrame#placeholderCard {{
    background-color: {BG_CARD};
    border: 1px solid {LINE};
    border-radius: 20px;
}}
QLabel#placeholderTitle {{
    font-family: "{FONT_DISPLAY}";
    font-size: 22px;
    font-weight: 700;
}}
QLabel#placeholderDesc {{ color: {TEXT_DIM}; font-size: 13px; }}

QCheckBox {{ color: {TEXT}; spacing: 8px; }}
QLineEdit, QListWidget#excludeList {{
    background-color: {BG_ELEVATED};
    border: 1px solid {LINE_STRONG};
    border-radius: 8px;
    color: {TEXT};
    padding: 8px;
}}
"""

PAGE_EXTRA = f"""
QLabel.tagOk {{ background-color: {MINT_DIM}; color: {MINT}; }}
QLabel.tagWarn {{ background-color: {AMBER_DIM}; color: {AMBER}; }}
QLabel.tagInfo {{ background-color: {BLUE_DIM}; color: {BLUE}; }}
QLabel.tagDanger {{ background-color: {CORAL_DIM}; color: {CORAL}; }}
"""

from sentinel.core.constants import AMBER, AMBER_DIM  # noqa: E402

STYLESHEET += PAGE_EXTRA
