"""Build MixCloak visual submission assets:
- Sync web/ -> docs/
- Generate crisp 512x512 square logo.png (4x supersampled LANCZOS)
- Capture 4+ high-resolution 1280x800 screenshots of the live docs/ Web Console
  via headless Microsoft Edge against a local ephemeral HTTP server.
"""

from __future__ import annotations

import functools
import http.server
import math
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from sync_web import sync_web_to_docs

ASSETS_DIR = ROOT / "_submission_assets"
DOCS_DIR = ROOT / "docs"


def _resolve_browser_bin() -> Path:
    env_bin = os.environ.get("BROWSER_BIN") or os.environ.get("EDGE_BIN")
    if env_bin and Path(env_bin).exists():
        return Path(env_bin)
    for cmd in ("msedge", "microsoft-edge", "chromium", "chromium-browser", "google-chrome"):
        found = shutil.which(cmd)
        if found:
            return Path(found)
    win_edge = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
    return win_edge


EDGE_BIN = _resolve_browser_bin()


def generate_logo(out_path: Path) -> None:
    """Render a crisp 512x512 geometric MixCloak shield + Sphinx hex emblem."""
    S = 2048  # 4x supersampling
    img = Image.new("RGBA", (S, S), (7, 11, 16, 255))
    draw = ImageDraw.Draw(img)

    # Outer square rounded frame border
    pad = 84
    draw.rounded_rectangle(
        (pad, pad, S - pad, S - pad),
        radius=220,
        fill=(12, 19, 29, 255),
        outline=(31, 48, 69, 255),
        width=18,
    )

    # Subtle radial glow strictly INSIDE the rounded card
    cx, cy = S // 2, S // 2
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow)
    for r in range(760, 40, -16):
        alpha = int(20 * (1 - r / 760) ** 2)
        gdraw.ellipse((cx - r, cy - r - 40, cx + r, cy + r - 40), fill=(16, 185, 129, alpha))
    img = Image.alpha_composite(img, glow)
    draw = ImageDraw.Draw(img)

    # Shield polygon (Nym emerald outer)
    shield_outer = [
        (cx, 230),
        (cx + 550, 445),
        (cx + 510, 1005),
        (cx + 370, 1365),
        (cx, 1630),
        (cx - 370, 1365),
        (cx - 510, 1005),
        (cx - 550, 445),
    ]
    draw.polygon(shield_outer, fill=(11, 31, 25, 255), outline=(16, 185, 129, 255))
    # Thick crisp shield stroke
    for i in range(len(shield_outer)):
        p1 = shield_outer[i]
        p2 = shield_outer[(i + 1) % len(shield_outer)]
        draw.line([p1, p2], fill=(16, 185, 129, 255), width=36)
        draw.ellipse((p1[0] - 18, p1[1] - 18, p1[0] + 18, p1[1] + 18), fill=(16, 185, 129, 255))

    # Inner Sphinx 3-hop diamond/hexagon (BNB gold)
    def reg_hex(center_x: int, center_y: int, radius: float):
        pts = []
        for k in range(6):
            ang = math.radians(60 * k - 90)
            pts.append((center_x + radius * math.cos(ang), center_y + radius * math.sin(ang)))
        return pts

    hex_y = cy - 95
    h_outer = reg_hex(cx, hex_y, 380)
    draw.polygon(h_outer, fill=(28, 25, 12, 235))
    for i in range(6):
        p1, p2 = h_outer[i], h_outer[(i + 1) % 6]
        draw.line([p1, p2], fill=(240, 185, 11, 255), width=28)
        draw.ellipse((p1[0] - 14, p1[1] - 14, p1[0] + 14, p1[1] + 14), fill=(240, 185, 11, 255))

    # 3 Sphinx hop nodes inside hex + routing triangle
    hop_pts = [
        (cx, hex_y - 190),
        (cx - 175, hex_y + 115),
        (cx + 175, hex_y + 115),
    ]
    for i in range(3):
        draw.line([hop_pts[i], hop_pts[(i + 1) % 3]], fill=(56, 189, 248, 220), width=18)
    for hx, hy in hop_pts:
        draw.ellipse((hx - 50, hy - 50, hx + 50, hy + 50), fill=(16, 185, 129, 255), outline=(234, 242, 248, 255), width=10)

    # Center shield core dot (BNB gold)
    draw.ellipse((cx - 56, hex_y - 36, cx + 56, hex_y + 76), fill=(240, 185, 11, 255))

    # Crisp bottom wordmark
    font = None
    for fpath in [
        r"C:\Windows\Fonts\segoeuib.ttf",
        r"C:\Windows\Fonts\arialbd.ttf",
        r"C:\Windows\Fonts\consolab.ttf",
    ]:
        if Path(fpath).exists():
            font = ImageFont.truetype(fpath, 152)
            break
    if font is None:
        font = ImageFont.load_default()

    label = "MIXCLOAK"
    bbox = draw.textbbox((0, 0), label, font=font)
    tw = bbox[2] - bbox[0]
    draw.text((cx - tw // 2, 1705), label, fill=(234, 242, 248, 255), font=font)

    final_img = img.convert("RGB").resize((512, 512), Image.Resampling.LANCZOS)
    final_img.save(out_path, format="PNG", optimize=True)
    print(f"[MixCloak] Generated crisp 512x512 logo -> {out_path}")


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        return


def capture_screenshots() -> None:
    if not EDGE_BIN.exists():
        raise FileNotFoundError(f"Microsoft Edge not found at {EDGE_BIN}")

    handler = functools.partial(_QuietHandler, directory=str(DOCS_DIR))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    shots = [
        ("screenshot_01_overview_architecture.png", f"http://127.0.0.1:{port}/index.html?tab=overview"),
        ("screenshot_02_flow_coverage_matrix.png", f"http://127.0.0.1:{port}/index.html?tab=flows"),
        ("screenshot_03_ip_proof_bypass_guard.png", f"http://127.0.0.1:{port}/index.html?tab=bypass&demo_leak=1"),
        ("screenshot_04_bnb_latency_benchmarks.png", f"http://127.0.0.1:{port}/index.html?tab=benchmarks"),
        ("screenshot_05_shielded_wallet_sdk.png", f"http://127.0.0.1:{port}/index.html?tab=wallet"),
    ]

    try:
        with tempfile.TemporaryDirectory(prefix="mixcloak_edge_", dir=str(ASSETS_DIR)) as tmp_profile:
            for fname, url in shots:
                out_png = ASSETS_DIR / fname
                cmd = [
                    str(EDGE_BIN),
                    "--headless=new",
                    "--disable-gpu",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-extensions",
                    "--disable-background-networking",
                    "--hide-scrollbars",
                    "--force-device-scale-factor=1",
                    "--window-size=1280,800",
                    f"--user-data-dir={tmp_profile}",
                    f"--screenshot={out_png}",
                    url,
                ]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                if res.returncode != 0 or not out_png.exists():
                    raise RuntimeError(f"Edge screenshot failed for {fname}: {res.stderr[:400]}")
                with Image.open(out_png) as im:
                    print(f"[MixCloak] Captured {fname} ({im.size[0]}x{im.size[1]}, {out_png.stat().st_size // 1024} KB)")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    sync_web_to_docs()
    generate_logo(ASSETS_DIR / "logo.png")
    capture_screenshots()
