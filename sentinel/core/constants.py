"""UI palette and application constants."""

BG = "#070D16"
BG_ELEVATED = "#0D1624"
BG_CARD = "rgba(22, 35, 56, 206)"
BG_CARD_HOVER = "rgba(30, 47, 74, 224)"
BG_GLASS_TOP = "rgba(32, 49, 76, 214)"
BG_GLASS_BOTTOM = "rgba(15, 25, 42, 224)"
BG_GLASS_SUBTLE = "rgba(148, 178, 218, 22)"
LINE = "rgba(168, 198, 236, 48)"
LINE_STRONG = "rgba(168, 198, 236, 84)"
LINE_GLOW = "rgba(31, 227, 168, 128)"
TEXT = "#F1F5FA"
TEXT_DIM = "#AAB9CE"
TEXT_FAINT = "#8395AE"
MINT = "#1FE3A8"
MINT_BRIGHT = "#43F4C0"
MINT_DIM = "rgba(31, 227, 168, 38)"
AMBER = "#FFB238"
AMBER_DIM = "rgba(255, 178, 56, 38)"
CORAL = "#FF5266"
CORAL_DIM = "rgba(255, 82, 102, 38)"
BLUE = "#4C8DFF"
BLUE_DIM = "rgba(76, 141, 255, 38)"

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
