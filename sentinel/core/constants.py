"""UI palette and application constants."""

BG = "#0A1018"
BG_ELEVATED = "#0F1826"
BG_CARD = "#121D2C"
BG_CARD_HOVER = "#162335"
LINE = "rgba(148,168,196,40)"
LINE_STRONG = "rgba(148,168,196,60)"
TEXT = "#E7EDF5"
TEXT_DIM = "#8C9BB3"
TEXT_FAINT = "#5C6B82"
MINT = "#1FE3A8"
MINT_DIM = "rgba(31,227,168,34)"
AMBER = "#FFB238"
AMBER_DIM = "rgba(255,178,56,34)"
CORAL = "#FF5266"
CORAL_DIM = "rgba(255,82,102,34)"
BLUE = "#4C8DFF"
BLUE_DIM = "rgba(76,141,255,34)"

FONT_DISPLAY = "Century Gothic"
FONT_BODY = "Segoe UI"
FONT_MONO = "Consolas"

EICAR_STRING = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

MODULE_DEFINITIONS = [
    ("file_shield", "File Shield", "Scans files the moment they're opened, copied, or saved.", True, False),
    ("web_shield", "Web Shield", "Blocks malicious and phishing sites before they load.", True, False),
    ("email_guard", "Email Guard", "Filters dangerous attachments and links from incoming mail.", True, False),
    ("firewall", "Firewall", "Monitors inbound and outbound traffic on this device.", True, False),
    ("ransomware_shield", "Ransomware Shield", "Stops unauthorized apps from encrypting protected folders.", True, False),
    ("behavior_shield", "Behavior Shield", "Watches running apps for suspicious activity in real time.", True, False),
]
