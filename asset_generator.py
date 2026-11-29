#!/usr/bin/env python3
"""
asset_generator.py
===================
Icon asset generator for the Sentinel Antivirus UI.

Generates the complete icon set used across the app (sidebar nav, hero
status ring, quick-action cards, protection modules, log tags, topbar,
and the application/window icon) as:

  - SVG masters   (assets/svg/<color>/<icon>.svg)              — scalable
  - PNG rasters   (assets/png/<color>/<size>/<icon>.png)        — for Qt/QIcon
  - App icon      (assets/icons/sentinel.ico + sized PNGs)      — window/taskbar icon
  - Contact sheet (assets/preview/icon_sheet.png)               — quick visual QA
  - HTML preview  (assets/preview/icon_preview.html)            — browsable swatches
  - manifest.json (assets/manifest.json)                        — machine-readable index
  - icons_loader.py (assets/icons_loader.py)                    — drop-in helper for PyQt6

Usage
-----
    python asset_generator.py                          # generate everything, defaults
    python asset_generator.py --icons shield_check,bell # only specific icons
    python asset_generator.py --colors mint,blue        # only specific colors
    python asset_generator.py --sizes 16,32,64          # only specific sizes
    python asset_generator.py --no-png                  # SVG + manifest only (fast)
    python asset_generator.py --output-dir ./my_assets  # custom output location
    python asset_generator.py --list                    # list all icon/color names and exit

Dependencies: PyQt6 (QtSvg + QtGui for rasterizing), Pillow (for the .ico
file and the contact sheet). Both are pure rendering utilities — no
network access is required.
"""
import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

# --------------------------------------------------------------------------
# Palette — mirrors the Sentinel app's design tokens exactly.
# --------------------------------------------------------------------------
COLORS = {
    "mint":  "#1FE3A8",   # protected / active / success
    "blue":  "#4C8DFF",   # informational / scanning
    "amber": "#FFB238",   # warning
    "coral": "#FF5266",   # threat / danger
    "text":  "#E7EDF5",   # primary icon color on dark surfaces
    "dim":   "#8C9BB3",   # secondary icon color
    "faint": "#5C6B82",   # disabled / inactive
    "dark":  "#062017",   # icon color on top of a mint/light fill
    "white": "#FFFFFF",   # icon color on top of saturated fills
}

DEFAULT_SIZES = [16, 20, 24, 32, 48, 64, 96, 128, 256]
APP_ICON_SIZES = [16, 24, 32, 48, 64, 128, 256, 512]

# --------------------------------------------------------------------------
# Icon library — every icon used anywhere in the Sentinel UI.
# Each entry is the *inner* SVG markup for a 24x24 viewBox. Icons are drawn
# as strokes (matching the app's line-icon style) inside a <g> that carries
# the stroke color/width, so a single template renders in any palette color.
# Elements that need a solid fill (badge dots, etc.) set fill="{c}" inline,
# which overrides the group's fill:none for that element only.
# --------------------------------------------------------------------------
ICONS = {
    # ---- brand / status -------------------------------------------------
    "shield_check": {
        "group": "M12 3l8 3.5v5c0 5-3.4 8.6-8 9.5-4.6-.9-8-4.5-8-9.5v-5L12 3Z"
                 "|M8.5 12.2l2.4 2.4L16 9.4",
        "desc": "Shield with checkmark — protected status, app logo, Status nav item",
    },
    "shield_alert": {
        "group": "M12 3l8 3.5v5c0 5-3.4 8.6-8 9.5-4.6-.9-8-4.5-8-9.5v-5L12 3Z"
                 "|M12 8.5v4.5|M12 16.2h.01",
        "desc": "Shield with exclamation — threat detected / at-risk status",
    },
    "shield_plain": {
        "group": "M12 2 4 6v6c0 5.5 3.4 9 8 10 4.6-1 8-4.5 8-10V6l-8-4Z",
        "desc": "Plain shield outline — VPN, Wi-Fi Inspector",
    },

    # ---- scanning / search -----------------------------------------------
    "search": {
        "group": "circle:11,11,7|M21 21l-4.3-4.3",
        "desc": "Magnifying glass — Scans nav item, Smart Scan button",
    },
    "virus": {
        "group": "M4 9a8 8 0 1116 0c0 4-3 6-3 9H7c0-3-3-5-3-9Z|M12 15v6|M9 9h.01|M15 9h.01",
        "desc": "Virus/bug silhouette — Quarantine, Ransomware Shield module",
    },

    # ---- protection modules ----------------------------------------------
    "file_shield": {
        "group": "M14 3v4a1 1 0 001 1h4|M17 21H7a2 2 0 01-2-2V5a2 2 0 012-2h7l5 5v11a2 2 0 01-2 2Z",
        "desc": "Document with folded corner — File Shield module",
    },
    "web_shield": {
        "group": "circle:12,12,9|M3 12h18|M12 3a14 14 0 010 18 14 14 0 010-18Z",
        "desc": "Globe — Web Shield module",
    },
    "email_guard": {
        "group": "rect:4,5,16,14|M4 6l8 7 8-7",
        "desc": "Envelope — Email Guard module",
    },
    "firewall": {
        "group": "rect:3,4,18,14,2|M3 9h18",
        "desc": "Windowed panel — Firewall module/nav item",
    },
    "behavior_shield": {
        "group": "M13 2 3 14h8l-1 8 10-12h-8l1-8Z",
        "desc": "Lightning bolt — Behavior Shield module, Performance quick action",
    },
    "privacy_lock": {
        "group": "rect:4,10,16,10,2|M8 10V7a4 4 0 018 0v3",
        "desc": "Padlock — Privacy nav item",
    },
    "refresh_sync": {
        "group": "M4 4v6h6|M20 20v-6h-6|M20 9A8 8 0 006 5.3|M4 15a8 8 0 0014 3.7",
        "desc": "Sync arrows — Software Updater quick action",
    },
    "wifi": {
        "group": "M2 8.5a15 15 0 0120 0|M5.5 12a10 10 0 0113 0|M9 15.5a5 5 0 016 0|circle_f:12,19,1",
        "desc": "Wi-Fi waves — Wi-Fi Inspector quick action",
    },

    # ---- chrome / topbar ---------------------------------------------------
    "bell": {
        "group": "M18 8a6 6 0 10-12 0c0 7-3 9-3 9h18s-3-2-3-9|M13.7 21a2 2 0 01-3.4 0",
        "desc": "Notification bell — topbar",
    },
    "help_circle": {
        "group": "circle:12,12,9|M9.5 9a2.5 2.5 0 015 .5c0 1.5-2 1.8-2 3.3|M12 17h.01",
        "desc": "Question mark in a circle — topbar help",
    },
    "settings_gear": {
        "group": "circle:12,12,3"
                 "|M19.4 15a1.7 1.7 0 00.3 1.9l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.9-.3 1.7 1.7 0 00-1 1.6V21a2 2 0 11-4 0v-.2a1.7 1.7 0 00-1-1.5 1.7 1.7 0 00-1.9.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.9 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.2a1.7 1.7 0 001.5-1 1.7 1.7 0 00-.3-1.9l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.9.3H9a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.2a1.7 1.7 0 001 1.5 1.7 1.7 0 001.9-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.9V9a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.2a1.7 1.7 0 00-1.5 1Z",
        "desc": "Gear — Settings nav item",
    },
    "avatar_placeholder": {
        "group": "circle:12,8,4|M4 21c0-4.4 3.6-8 8-8s8 3.6 8 8",
        "desc": "Person silhouette — default user avatar",
    },

    # ---- generic UI / status glyphs ---------------------------------------
    "check": {
        "group": "M5 12.5l4.5 4.5L19 7",
        "desc": "Checkmark — success states, OK log tag",
    },
    "info": {
        "group": "circle:12,12,9|M12 10.5v6|M12 7.5h.01",
        "desc": "Info glyph — INFO log tag",
    },
    "warning": {
        "group": "M12 4 3 20h18L12 4Z|M12 10v4|M12 17h.01",
        "desc": "Warning triangle — WARN log tag",
    },
    "close_x": {
        "group": "M6 6l12 12|M18 6L6 18",
        "desc": "Close / dismiss",
    },
    "chevron_right": {
        "group": "M9 5l7 7-7 7",
        "desc": "Chevron — list disclosure, 'Manage all' link",
    },
    "star": {
        "group": "M12 3l2.6 5.6 6.1.6-4.6 4.1 1.3 6-5.4-3.1-5.4 3.1 1.3-6-4.6-4.1 6.1-.6L12 3Z",
        "desc": "Star — Upgrade / Premium",
    },
    "download": {
        "group": "M12 3v12|M7 10l5 5 5-5|M4 19h16",
        "desc": "Download arrow",
    },
    "upload": {
        "group": "M12 21V9|M7 14l5-5 5 5|M4 3h16",
        "desc": "Upload arrow",
    },
    "folder": {
        "group": "M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v9a2 2 0 01-2 2H5a2 2 0 01-2-2V7Z",
        "desc": "Folder — quarantine storage / file locations",
    },
}

# Primitive shorthand used inside "group" strings, split on "|":
#   "circle:cx,cy,r"        -> stroked circle
#   "circle_f:cx,cy,r"      -> filled circle (uses {c} as fill, no stroke)
#   "rect:x,y,w,h[,rx]"     -> stroked rect
#   anything else           -> treated as a raw path "d" value


def _primitive_to_svg(token: str) -> str:
    """Convert one shorthand token (or raw path data) into an SVG element."""
    if token.startswith("circle_f:"):
        cx, cy, r = token.split(":", 1)[1].split(",")
        return f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{{c}}" stroke="none"/>'
    if token.startswith("circle:"):
        cx, cy, r = token.split(":", 1)[1].split(",")
        return f'<circle cx="{cx}" cy="{cy}" r="{r}"/>'
    if token.startswith("rect:"):
        parts = token.split(":", 1)[1].split(",")
        x, y, w, h = parts[:4]
        rx = parts[4] if len(parts) > 4 else "0"
        return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}"/>'
    return f'<path d="{token}"/>'


def build_svg(icon_name: str, color_hex: str, size: int = 24, stroke_width: float = 1.8) -> str:
    """Render one icon to a standalone SVG document string."""
    if icon_name not in ICONS:
        raise KeyError(f"Unknown icon '{icon_name}'. See --list for available icons.")
    tokens = ICONS[icon_name]["group"].split("|")
    elements = "".join(_primitive_to_svg(t) for t in tokens).format(c=color_hex)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" '
        f'width="{size}" height="{size}">'
        f'<g fill="none" stroke="{color_hex}" stroke-width="{stroke_width}" '
        f'stroke-linecap="round" stroke-linejoin="round">{elements}</g>'
        f'</svg>'
    )


def build_app_icon_svg(size: int = 256) -> str:
    """The Sentinel brand mark: a mint shield-check on a dark rounded square."""
    pad = size * 0.08
    inner = size - 2 * pad
    r = size * 0.18
    shield = ICONS["shield_check"]["group"]
    tokens = shield.split("|")
    shield_paths = "".join(_primitive_to_svg(t) for t in tokens).format(c="#1FE3A8")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" '
        f'width="{size}" height="{size}">'
        f'<rect x="0" y="0" width="{size}" height="{size}" rx="{r}" fill="#0A1018"/>'
        f'<g transform="translate({pad},{pad}) scale({inner/24})">'
        f'<circle cx="12" cy="12" r="11" fill="#1FE3A8" opacity="0.12"/>'
        f'<g fill="none" stroke="#1FE3A8" stroke-width="1.6" '
        f'stroke-linecap="round" stroke-linejoin="round">{shield_paths}</g>'
        f'</g></svg>'
    )


# --------------------------------------------------------------------------
# Rasterization (SVG -> PNG) using PyQt6's QtSvg + QtGui — no extra deps.
# --------------------------------------------------------------------------
def _get_qt_app():
    from PyQt6.QtWidgets import QApplication
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv[:1])
    return app


def rasterize_svg(svg_string: str, size: int, out_path: Path):
    from PyQt6.QtCore import Qt, QByteArray
    from PyQt6.QtGui import QImage, QPainter
    from PyQt6.QtSvg import QSvgRenderer

    renderer = QSvgRenderer(QByteArray(svg_string.encode("utf-8")))
    image = QImage(size, size, QImage.Format.Format_ARGB32)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
    renderer.render(painter)
    painter.end()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    image.save(str(out_path), "PNG")


# --------------------------------------------------------------------------
# Generator
# --------------------------------------------------------------------------
class AssetGenerator:
    def __init__(self, output_dir: Path, icons=None, colors=None, sizes=None,
                 make_png=True, make_svg=True, make_ico=True, make_preview=True):
        self.output_dir = Path(output_dir)
        self.icons = icons or list(ICONS.keys())
        self.colors = colors or list(COLORS.keys())
        self.sizes = sizes or DEFAULT_SIZES
        self.make_png = make_png
        self.make_svg = make_svg
        self.make_ico = make_ico
        self.make_preview = make_preview
        self.manifest = {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "icon_count": len(self.icons),
            "color_count": len(self.colors),
            "sizes": self.sizes,
            "icons": {},
        }

    # ---------------------------------------------------------------- run --
    def run(self):
        t0 = time.time()
        print(f"Sentinel Asset Generator — {len(self.icons)} icons x "
              f"{len(self.colors)} colors x {len(self.sizes) if self.make_png else 0} sizes")
        print(f"Output: {self.output_dir.resolve()}\n")

        if self.make_svg:
            self._generate_svgs()
        if self.make_png:
            self._generate_pngs()
        if self.make_ico:
            self._generate_app_icon()
        self._write_manifest()
        if self.make_preview:
            self._generate_contact_sheet()
            self._generate_html_preview()
        self._write_loader_module()

        dt = time.time() - t0
        print(f"\nDone in {dt:.1f}s.")
        self._print_summary()

    # -------------------------------------------------------------- svgs --
    def _generate_svgs(self):
        print("Generating SVG masters...")
        count = 0
        for icon_name in self.icons:
            for color_name in self.colors:
                svg = build_svg(icon_name, COLORS[color_name])
                out = self.output_dir / "svg" / color_name / f"{icon_name}.svg"
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(svg, encoding="utf-8")
                count += 1
        print(f"  {count} SVG files written.")

    # -------------------------------------------------------------- pngs --
    def _generate_pngs(self):
        print("Rasterizing PNGs (this uses Qt's offscreen renderer)...")
        _get_qt_app()
        count = 0
        for icon_name in self.icons:
            entry = self.manifest["icons"].setdefault(icon_name, {
                "description": ICONS[icon_name]["desc"], "colors": {}
            })
            for color_name in self.colors:
                svg = build_svg(icon_name, COLORS[color_name], size=256)
                sizes_written = []
                for size in self.sizes:
                    out = self.output_dir / "png" / color_name / str(size) / f"{icon_name}.png"
                    rasterize_svg(svg, size, out)
                    sizes_written.append(size)
                    count += 1
                entry["colors"][color_name] = {
                    "hex": COLORS[color_name],
                    "sizes": sizes_written,
                }
        print(f"  {count} PNG files written.")

    # ---------------------------------------------------------- app icon --
    def _generate_app_icon(self):
        print("Building application icon (.ico + PNG set)...")
        _get_qt_app()
        icon_dir = self.output_dir / "icons"
        icon_dir.mkdir(parents=True, exist_ok=True)
        png_paths = []
        for size in APP_ICON_SIZES:
            svg = build_app_icon_svg(size)
            out = icon_dir / f"sentinel_{size}.png"
            rasterize_svg(svg, size, out)
            png_paths.append(out)

        try:
            from PIL import Image
            base = Image.open(png_paths[-1]).convert("RGBA")
            ico_sizes = [(s, s) for s in (16, 24, 32, 48, 64, 128, 256) if s <= APP_ICON_SIZES[-1]]
            base.save(icon_dir / "sentinel.ico", sizes=ico_sizes)
            print(f"  sentinel.ico written ({len(ico_sizes)} embedded resolutions).")
        except ImportError:
            print("  Pillow not found — skipped .ico packaging (PNG set still written).")

        self.manifest["app_icon"] = {
            "png_sizes": APP_ICON_SIZES,
            "ico": "icons/sentinel.ico",
        }
        print(f"  {len(png_paths)} app-icon PNGs written.")

    # ---------------------------------------------------------- manifest --
    def _write_manifest(self):
        out = self.output_dir / "manifest.json"
        out.write_text(json.dumps(self.manifest, indent=2), encoding="utf-8")
        print(f"Manifest written: {out}")

    # --------------------------------------------------------- contact sheet
    def _generate_contact_sheet(self):
        try:
            from PIL import Image, ImageDraw, ImageFont
        except ImportError:
            print("Pillow not found — skipped contact sheet.")
            return

        print("Building contact sheet preview...")
        _get_qt_app()
        preview_color = "text"
        tile = 64
        pad = 18
        label_h = 16
        cols = 6
        rows = -(-len(self.icons) // cols)  # ceil
        sheet_w = cols * (tile + pad) + pad
        sheet_h = rows * (tile + pad + label_h) + pad + 40

        sheet = Image.new("RGB", (sheet_w, sheet_h), "#0A1018")
        draw = ImageDraw.Draw(sheet)
        try:
            font = ImageFont.truetype(
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 11)
            title_font = ImageFont.truetype(
                "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 16)
        except OSError:
            font = ImageFont.load_default()
            title_font = font

        draw.text((pad, 12), "Sentinel — Icon Library", fill="#E7EDF5", font=title_font)

        for i, icon_name in enumerate(self.icons):
            col, row = i % cols, i // cols
            x = pad + col * (tile + pad)
            y = 40 + pad + row * (tile + pad + label_h)

            svg = build_svg(icon_name, COLORS[preview_color], size=tile)
            tmp_png = self.output_dir / "_tmp_preview.png"
            rasterize_svg(svg, tile, tmp_png)
            icon_img = Image.open(tmp_png).convert("RGBA")

            swatch = Image.new("RGBA", (tile, tile), "#121D2C")
            draw_swatch = ImageDraw.Draw(swatch)
            draw_swatch.rounded_rectangle([0, 0, tile - 1, tile - 1], radius=10,
                                           outline="#233046", width=1)
            swatch.alpha_composite(icon_img)
            sheet.paste(swatch, (x, y), swatch)

            label = icon_name if len(icon_name) <= 14 else icon_name[:13] + "…"
            tw = draw.textlength(label, font=font)
            draw.text((x + tile / 2 - tw / 2, y + tile + 3), label, fill="#8C9BB3", font=font)

        if (self.output_dir / "_tmp_preview.png").exists():
            (self.output_dir / "_tmp_preview.png").unlink()

        out_dir = self.output_dir / "preview"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / "icon_sheet.png"
        sheet.save(out_path)
        print(f"  Contact sheet written: {out_path}")

    # ------------------------------------------------------- html preview --
    def _generate_html_preview(self):
        rows = []
        for icon_name in self.icons:
            swatches = "".join(
                f'<div class="swatch" style="background:{COLORS[c]}22;">'
                f'<img src="../svg/{c}/{icon_name}.svg" width="28" height="28">'
                f'<span>{c}</span></div>'
                for c in self.colors
            )
            rows.append(
                f'<div class="row"><div class="name">{icon_name}'
                f'<small>{ICONS[icon_name]["desc"]}</small></div>'
                f'<div class="swatches">{swatches}</div></div>'
            )
        html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Sentinel Icon Preview</title>
<style>
  body {{ background:#0A1018; color:#E7EDF5; font-family:-apple-system,Segoe UI,Inter,sans-serif; padding:32px; }}
  h1 {{ font-size:20px; margin-bottom:4px; }}
  p.sub {{ color:#8C9BB3; font-size:13px; margin-bottom:24px; }}
  .row {{ display:flex; align-items:center; gap:20px; padding:12px 0; border-top:1px solid #1a2536; }}
  .name {{ width:200px; font-weight:600; font-size:13px; flex-shrink:0; }}
  .name small {{ display:block; font-weight:400; color:#5C6B82; font-size:11px; margin-top:2px; }}
  .swatches {{ display:flex; gap:8px; flex-wrap:wrap; }}
  .swatch {{ display:flex; flex-direction:column; align-items:center; gap:4px; padding:8px 10px; border-radius:10px; }}
  .swatch span {{ font-size:9px; color:#8C9BB3; font-family:monospace; }}
</style></head>
<body>
  <h1>Sentinel — Icon Preview</h1>
  <p class="sub">{len(self.icons)} icons &times; {len(self.colors)} colors &middot; generated {self.manifest['generated_at']}</p>
  {"".join(rows)}
</body></html>"""
        out_dir = self.output_dir / "preview"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / "icon_preview.html"
        out_path.write_text(html, encoding="utf-8")
        print(f"  HTML preview written: {out_path}")

    # ------------------------------------------------------- loader module
    def _write_loader_module(self):
        code = '''"""
icons_loader.py — auto-generated by asset_generator.py
Drop-in helper for wiring Sentinel's generated PNG icons into PyQt6.

    from icons_loader import get_icon, icon_path
    button.setIcon(get_icon("shield_check", "mint", 24))
"""
from pathlib import Path
from PyQt6.QtGui import QIcon, QPixmap

ASSETS_DIR = Path(__file__).resolve().parent


def icon_path(name: str, color: str = "text", size: int = 24) -> Path:
    """Return the PNG path for an icon (raises FileNotFoundError if missing)."""
    p = ASSETS_DIR / "png" / color / str(size) / f"{name}.png"
    if not p.exists():
        raise FileNotFoundError(
            f"No generated icon for name={name!r} color={color!r} size={size}. "
            f"Re-run asset_generator.py with matching --icons/--colors/--sizes."
        )
    return p


def get_icon(name: str, color: str = "text", size: int = 24) -> QIcon:
    return QIcon(str(icon_path(name, color, size)))


def get_pixmap(name: str, color: str = "text", size: int = 24) -> QPixmap:
    return QPixmap(str(icon_path(name, color, size)))
'''
        out = self.output_dir / "icons_loader.py"
        out.write_text(code, encoding="utf-8")
        print(f"PyQt6 loader helper written: {out}")

    # ----------------------------------------------------------- summary --
    def _print_summary(self):
        n_svg = len(self.icons) * len(self.colors) if self.make_svg else 0
        n_png = len(self.icons) * len(self.colors) * len(self.sizes) if self.make_png else 0
        print("Summary")
        print("-------")
        print(f"  Icons        : {len(self.icons)}")
        print(f"  Colors       : {len(self.colors)} ({', '.join(self.colors)})")
        print(f"  Sizes (PNG)  : {self.sizes if self.make_png else '—'}")
        print(f"  SVG files    : {n_svg}")
        print(f"  PNG files    : {n_png}")
        print(f"  App icon     : {'yes' if self.make_ico else 'no'}")
        print(f"  Preview sheet: {'yes' if self.make_preview else 'no'}")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def parse_args():
    p = argparse.ArgumentParser(description="Generate the Sentinel antivirus icon set.")
    p.add_argument("--output-dir", default="assets", help="Output directory (default: ./assets)")
    p.add_argument("--icons", help="Comma-separated icon names (default: all)")
    p.add_argument("--colors", help="Comma-separated color names (default: all)")
    p.add_argument("--sizes", help="Comma-separated pixel sizes (default: %s)" % DEFAULT_SIZES)
    p.add_argument("--no-png", action="store_true", help="Skip PNG rasterization")
    p.add_argument("--no-svg", action="store_true", help="Skip SVG generation")
    p.add_argument("--no-ico", action="store_true", help="Skip app-icon / .ico packaging")
    p.add_argument("--no-preview", action="store_true", help="Skip contact sheet + HTML preview")
    p.add_argument("--list", action="store_true", help="List available icon and color names, then exit")
    return p.parse_args()


def main():
    args = parse_args()

    if args.list:
        print("Icons (%d):" % len(ICONS))
        for name, meta in ICONS.items():
            print(f"  {name:<20} {meta['desc']}")
        print("\nColors (%d):" % len(COLORS))
        for name, hexval in COLORS.items():
            print(f"  {name:<8} {hexval}")
        return

    icons = args.icons.split(",") if args.icons else None
    colors = args.colors.split(",") if args.colors else None
    sizes = [int(s) for s in args.sizes.split(",")] if args.sizes else None

    if icons:
        unknown = [i for i in icons if i not in ICONS]
        if unknown:
            sys.exit(f"Unknown icon name(s): {', '.join(unknown)}. Use --list to see options.")
    if colors:
        unknown = [c for c in colors if c not in COLORS]
        if unknown:
            sys.exit(f"Unknown color name(s): {', '.join(unknown)}. Use --list to see options.")

    gen = AssetGenerator(
        output_dir=Path(args.output_dir),
        icons=icons,
        colors=colors,
        sizes=sizes,
        make_png=not args.no_png,
        make_svg=not args.no_svg,
        make_ico=not args.no_ico,
        make_preview=not args.no_preview,
    )
    gen.run()


if __name__ == "__main__":
    main()