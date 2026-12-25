"""Build the 2 to 2.5 minute 1080p narrated English pitch video for MixCloak.

Uses Microsoft Edge Neural TTS (`edge-tts`) + Pillow 1920x1080 crisp slide framing
+ FFmpeg H.264/AAC encoding -> `_submission_assets/mixcloak_demo.mp4` (< 25 MB).
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

import edge_tts
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "_submission_assets"
TMP = ASSETS / "_tmp"
FFMPEG = Path(os.environ.get("FFMPEG_BIN") or shutil.which("ffmpeg") or "ffmpeg")
FFPROBE = Path(os.environ.get("FFPROBE_BIN") or shutil.which("ffprobe") or "ffprobe")
VOICE = "en-US-AndrewNeural"  # Crisp, natural technical English narrator

W, H = 1920, 1080


def load_font(size: int, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont:
    candidates = (
        [r"C:\Windows\Fonts\consolab.ttf", r"C:\Windows\Fonts\consola.ttf"]
        if mono
        else (
            [r"C:\Windows\Fonts\segoeuib.ttf", r"C:\Windows\Fonts\arialbd.ttf"]
            if bold
            else [r"C:\Windows\Fonts\segoeui.ttf", r"C:\Windows\Fonts\arial.ttf"]
        )
    )
    for p in candidates:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


def draw_header_bar(draw: ImageDraw.ImageDraw, section_badge: str, title: str, step_str: str) -> None:
    draw.rectangle((0, 0, W, 86), fill=(11, 18, 28))
    draw.line((0, 86, W, 86), fill=(31, 48, 69), width=2)
    f_badge = load_font(20, bold=True, mono=True)
    f_title = load_font(30, bold=True)
    f_step = load_font(20, bold=True, mono=True)

    # Emerald pill badge
    bbox = draw.textbbox((0, 0), section_badge, font=f_badge)
    bw = (bbox[2] - bbox[0]) + 28
    draw.rounded_rectangle((36, 22, 36 + bw, 64), radius=8, fill=(13, 44, 34), outline=(16, 185, 129), width=2)
    draw.text((50, 31), section_badge, fill=(52, 211, 153), font=f_badge)

    draw.text((56 + bw, 25), title, fill=(234, 242, 248), font=f_title)

    sb = draw.textbbox((0, 0), step_str, font=f_step)
    sw = sb[2] - sb[0]
    draw.text((W - sw - 40, 31), step_str, fill=(240, 185, 11), font=f_step)


def draw_footer_caption(draw: ImageDraw.ImageDraw, caption: str, metrics: str) -> None:
    draw.rectangle((0, H - 96, W, H), fill=(10, 16, 25))
    draw.line((0, H - 96, W, H - 96), fill=(31, 48, 69), width=2)
    f_cap = load_font(24, bold=False)
    f_met = load_font(19, bold=True, mono=True)
    draw.text((40, H - 78), caption, fill=(226, 232, 240), font=f_cap)
    draw.text((40, H - 38), metrics, fill=(52, 211, 153), font=f_met)


def make_title_slide(out_path: Path, proof: dict) -> None:
    img = Image.new("RGB", (W, H), (7, 11, 16))
    draw = ImageDraw.Draw(img)

    # Top accent line
    draw.rectangle((0, 0, W, 6), fill=(16, 185, 129))
    draw.rectangle((W // 2, 0, W, 6), fill=(240, 185, 11))

    # Paste logo on left
    logo = Image.open(ASSETS / "logo.png").convert("RGBA").resize((320, 320), Image.Resampling.LANCZOS)
    img.paste(logo, (110, 215), logo)

    f_tag = load_font(24, bold=True, mono=True)
    f_h1 = load_font(74, bold=True)
    f_sub = load_font(32, bold=False)
    f_kpi_l = load_font(19, bold=True, mono=True)
    f_kpi_v = load_font(30, bold=True, mono=True)

    # Track pill
    draw.rounded_rectangle((490, 200, 1245, 254), radius=10, fill=(13, 44, 34), outline=(16, 185, 129), width=2)
    draw.text((514, 213), "BNB PRIVACY HACKATHON  ·  NYM TRACK SUBMISSION", fill=(52, 211, 153), font=f_tag)

    draw.text((490, 280), "MixCloak", fill=(234, 242, 248), font=f_h1)
    draw.text(
        (490, 380),
        "Fail-Closed Nym Mixnet Privacy Shield & Live Routing Auditor\nfor BNB Smart Chain & opBNB Wallets, dApps, and AI Agents",
        fill=(143, 165, 188),
        font=f_sub,
    )

    # 4 Proof KPI boxes along bottom
    ip = proof["source_ip_proof"]["mixnet_exit_ip"]
    node_id = proof["source_ip_proof"]["nym_directory_verification"]["node_id"]
    kpis = [
        ("LIVE NYM EXIT IP", ip, f"Verified Node #{node_id} (FI)"),
        ("DIRECT BYPASSES", "0 / 35+ RPCs", "net.client.socket + CSP PASS"),
        ("BNB FLOWS MEASURED", "7 Real RPC Flows", "BSC 56 · Testnet 97 · opBNB 204"),
        ("AUTOMATED TESTS", "30 / 30 PASSED", "EIP-155 · BEP-20 · DNS Guard"),
    ]
    bx = 110
    bw = 405
    for idx, (lbl, val, sub) in enumerate(kpis):
        x0 = bx + idx * (bw + 26)
        draw.rounded_rectangle((x0, 665, x0 + bw, 845), radius=14, fill=(17, 26, 37), outline=(45, 71, 102), width=2)
        draw.rectangle((x0 + 18, 665, x0 + bw - 18, 670), fill=(16, 185, 129) if idx % 2 == 0 else (240, 185, 11))
        draw.text((x0 + 24, 692), lbl, fill=(143, 165, 188), font=f_kpi_l)
        draw.text((x0 + 24, 734), val, fill=(52, 211, 153) if idx % 2 == 0 else (240, 185, 11), font=f_kpi_v)
        draw.text((x0 + 24, 790), sub, fill=(203, 213, 225), font=load_font(20))

    draw.text(
        (110, 955),
        "Built by LessonF (lesson-f)  ·  MIT License  ·  100% Real Live Nym Mainnet Measurements",
        fill=(100, 116, 139),
        font=load_font(22, mono=True),
    )
    img.save(out_path)


def make_framed_screenshot_slide(
    screenshot_path: Path,
    out_path: Path,
    badge: str,
    title: str,
    step_str: str,
    caption: str,
    metrics: str,
) -> None:
    img = Image.new("RGB", (W, H), (7, 11, 16))
    draw = ImageDraw.Draw(img)
    draw_header_bar(draw, badge, title, step_str)

    # Fit 1280x800 screenshot cleanly into available 1920 x (1080 - 86 - 96 = 898) area
    shot = Image.open(screenshot_path).convert("RGB")
    target_h = 856
    target_w = int(shot.width * (target_h / shot.height))  # 1370px wide
    resized = shot.resize((target_w, target_h), Image.Resampling.LANCZOS)

    x0 = (W - target_w) // 2
    y0 = 106
    # Subtle framed border around screenshot
    draw.rounded_rectangle(
        (x0 - 4, y0 - 4, x0 + target_w + 4, y0 + target_h + 4),
        radius=12,
        outline=(45, 71, 102),
        width=3,
    )
    img.paste(resized, (x0, y0))

    draw_footer_caption(draw, caption, metrics)
    img.save(out_path)


def make_closing_slide(out_path: Path, proof: dict) -> None:
    img = Image.new("RGB", (W, H), (7, 11, 16))
    draw = ImageDraw.Draw(img)
    draw.rectangle((0, 0, W, 6), fill=(16, 185, 129))
    draw.rectangle((W // 2, 0, W, 6), fill=(240, 185, 11))

    logo = Image.open(ASSETS / "logo.png").convert("RGBA").resize((220, 220), Image.Resampling.LANCZOS)
    img.paste(logo, ((W - 220) // 2, 110), logo)

    f_h1 = load_font(58, bold=True)
    f_sub = load_font(28)
    f_code = load_font(25, bold=True, mono=True)
    f_item = load_font(24)

    t1 = "MixCloak — Verified Network Privacy for BNB Chain"
    b1 = draw.textbbox((0, 0), t1, font=f_h1)
    draw.text(((W - (b1[2] - b1[0])) // 2, 365), t1, fill=(234, 242, 248), font=f_h1)

    t2 = "Reproducible Open-Source Proof · Zero Mocked Telemetry · Ready for Judges"
    b2 = draw.textbbox((0, 0), t2, font=f_sub)
    draw.text(((W - (b2[2] - b2[0])) // 2, 448), t2, fill=(143, 165, 188), font=f_sub)

    # Central command / links card
    draw.rounded_rectangle((280, 525, W - 280, 865), radius=16, fill=(17, 26, 37), outline=(16, 185, 129), width=2)
    lines = [
        ("Live Privacy Console:", "https://lesson-f.github.io/mixcloak/"),
        ("Full Routing Report:", "ROUTING_REPORT.md + proofs/live_routing_benchmark.json"),
        ("Reproduce Live Proof:", "cd node_client && node run_live_benchmark.mjs"),
        ("Run Full Test Suite:", "pytest -v  (30/30 passing)  ·  python -m mixcloak bypass-test"),
        ("Live Nym Exit Proof:", f"{proof['source_ip_proof']['mixnet_exit_ip']}  (Node #{proof['source_ip_proof']['nym_directory_verification']['node_id']}, Finland) · 0 Direct Bypasses"),
    ]
    y = 560
    for k, v in lines:
        draw.text((330, y), k, fill=(240, 185, 11), font=f_item)
        draw.text((645, y), v, fill=(226, 232, 240), font=f_code)
        y += 58

    ft = "Author: LessonF (lesson-f)  ·  MIT License  ·  BNB Privacy Hackathon (Nym Track)"
    bf = draw.textbbox((0, 0), ft, font=load_font(22, mono=True))
    draw.text(((W - (bf[2] - bf[0])) // 2, 950), ft, fill=(100, 116, 139), font=load_font(22, mono=True))
    img.save(out_path)


SCENES: List[Tuple[str, str]] = [
    (
        "01_intro",
        "Welcome to MixCloak — a fail-closed Nym mixnet privacy shield for BNB Smart Chain and opBNB. "
        "Standard wallets leak your IP, DNS, and timing metadata on every JSON-RPC call. "
        "MixCloak shields one hundred percent of BNB RPC traffic through Nym with live proof and zero clearnet fallbacks.",
    ),
    (
        "02_architecture",
        "Private keys stay offline inside our pure-Python EIP-155 signer. "
        "HTTPS RPC calls flow through BypassGuard into Nym mix-fetch WebAssembly or remote-DNS socks5h, "
        "across three Sphinx mix layers with Poisson delays and full cover traffic, exiting through an IPR gateway with end-to-end TLS.",
    ),
    (
        "03_flows",
        "Every outbound flow is audited. Six flows route strictly through Nym: BSC Mainnet 56, Testnet 97, opBNB Mainnet 204, opBNB Testnet, our IP canary, and remote DNS. "
        "Only two mandatory Nym bootstrap links touch clearnet: validator dot nymtech dot net and the entry gateway WebSocket. "
        "Zero external CDNs, analytics, MEV swaps, bulk uploads, or B402 traffic.",
    ),
    (
        "04_ip_bypass",
        "On live Nym Mainnet, api dot ipify dot org saw a redacted clearnet baseline versus Nym exit IP 185 dot 100 dot 86 dot 107 — "
        "verified across 885 mainnet nodes as Nym IPR Node 2895 in Finland. "
        "Node net-client-socket and undici diagnostics proved zero direct leaks across thirty-five RPC calls while catching our simulated leak tripwire, backed by Python's SocketLeakGuard and browser CSP.",
    ),
    (
        "05_benchmarks",
        "Across seven live BNB Chain RPC flows with full cover traffic, tunnel setup took 17.17 seconds, cold handshakes 12.5 seconds, "
        "and warm steady-state medians ran 1.35 to 1.66 seconds versus 225 milliseconds on clearnet — "
        "including a live BEP-20 USDT read decoding 9.18 billion supply over Nym.",
    ),
    (
        "06_wallet_sdk",
        "MixCloak ships a Python BNBPrivacyAgent CLI, localhost Nym bridge, ethers v6 mixGetUrl and viem adapters, Ethereum Foundation anon-rpc support, "
        "and an offline BEP-20 and EIP-155 builder — verified by thirty passing pytest checks including the official EIP-155 vector.",
    ),
    (
        "07_outro",
        "Every IP match, bypass audit, and latency chart comes from real live Nym Mainnet execution. "
        "Explore the live console on GitHub Pages and verify it yourself. Thank you!",
    ),
]


async def synthesize_all_audio(tmp_dir: Path) -> List[Tuple[str, Path, float]]:
    results = []
    for key, text in SCENES:
        mp3_path = tmp_dir / f"{key}.mp3"
        comm = edge_tts.Communicate(text, voice=VOICE, rate="+14%")
        await comm.save(str(mp3_path))
        # Probe exact audio duration via ffprobe
        probe = subprocess.run(
            [
                str(FFPROBE),
                "-v", "error",
                "-show_entries", "format=duration",
                "-of", "default=noprint_wrappers=1:nokey=1",
                str(mp3_path),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        dur = float(probe.stdout.strip())
        print(f"[TTS] {key}: {dur:.2f}s ({mp3_path.stat().st_size // 1024} KB)")
        results.append((key, mp3_path, dur))
    return results


def build_video() -> None:
    if not (FFMPEG.exists() or shutil.which(str(FFMPEG))):
        raise FileNotFoundError(f"FFmpeg not found at {FFMPEG} (set FFMPEG_BIN or add ffmpeg to PATH)")
    TMP.mkdir(parents=True, exist_ok=True)

    proof = json.loads((ROOT / "proofs" / "live_routing_benchmark.json").read_text(encoding="utf-8"))

    # 1. Generate 1080p slides
    slide_paths = {}
    make_title_slide(TMP / "01_intro.png", proof)
    slide_paths["01_intro"] = TMP / "01_intro.png"

    make_framed_screenshot_slide(
        ASSETS / "screenshot_01_overview_architecture.png",
        TMP / "02_architecture.png",
        "ARCHITECTURE",
        "3-Hop Nym Sphinx Mixnet + Offline EIP-155 BNB Shield",
        "02 / 07",
        "Private keys sign EIP-155 txs locally · End-to-end TLS inside smolmix-wasm · Full Poisson mixing & cover traffic",
        "ENTRY: wss://gw-us-02.nym.aethergate.org:9001   |   EXIT: Node #2895 (185.100.86.107, FI)   |   ZERO FALLBACK",
    )
    slide_paths["02_architecture"] = TMP / "02_architecture.png"

    make_framed_screenshot_slide(
        ASSETS / "screenshot_02_flow_coverage_matrix.png",
        TMP / "03_flows.png",
        "FLOW COVERAGE · 30%",
        "Complete Outbound Network Flow Classification (Mixnet vs. Clearnet)",
        "03 / 07",
        "100% of BSC Mainnet/Testnet/opBNB RPCs, IP canary & DNS on Nym · Only 2 mandatory Nym bootstrap exceptions",
        "MIXNET FLOWS: 6   |   JUSTIFIED CLEARNET EXCEPTIONS: 2 (+ audit baseline)   |   EXTERNAL CDNs/ANALYTICS: 0",
    )
    slide_paths["03_flows"] = TMP / "03_flows.png"

    make_framed_screenshot_slide(
        ASSETS / "screenshot_03_ip_proof_bypass_guard.png",
        TMP / "04_ip_bypass.png",
        "IP PROOF & BYPASS · 25%",
        "Verified Nym Exit IP Match + 3-Layer Automated Bypass Guard",
        "04 / 07",
        "Same echo service (api.ipify.org): 185.100.86.107 matched live in validator.nymtech.net · Leak tripwire verified",
        "NODE net.client.socket: 0 LEAKS (PASS)   |   TRIPWIRE: CAUGHT LEAK (exit 1)   |   BROWSER CSP: ACTIVE",
    )
    slide_paths["04_ip_bypass"] = TMP / "04_ip_bypass.png"

    make_framed_screenshot_slide(
        ASSETS / "screenshot_04_bnb_latency_benchmarks.png",
        TMP / "05_benchmarks.png",
        "LATENCY PROOF · 25%",
        "Real 7-Flow BNB Chain RPC Latency: Clearnet vs. Live Nym Mixnet",
        "05 / 07",
        "Warm steady-state medians: 1.35s – 1.66s across BSC Mainnet (56), BSC Testnet (97) & opBNB Mainnet (204)",
        "TUNNEL SETUP: 17.17s   |   BSC BLOCK p50: 1353.8ms   |   BEP-20 USDT DECODED LIVE: 9,184,991,531 USDT",
    )
    slide_paths["05_benchmarks"] = TMP / "05_benchmarks.png"

    make_framed_screenshot_slide(
        ASSETS / "screenshot_05_shielded_wallet_sdk.png",
        TMP / "06_wallet_sdk.png",
        "BNB STACK & SDK · 20%",
        "Shielded BNB Privacy Agent, Offline BEP-20 / EIP-155 & ethers / anon-rpc",
        "06 / 07",
        "Python BNBPrivacyAgent + Node.js mix-fetch bridge + ethers v6 mixGetUrl + EF anon-rpc worker specifier",
        "PYTEST SUITE: 30 / 30 PASSED   |   EIP-155 OFFICIAL SPEC VECTOR: VERIFIED   |   CLI: python -m mixcloak",
    )
    slide_paths["06_wallet_sdk"] = TMP / "06_wallet_sdk.png"

    make_closing_slide(TMP / "07_outro.png", proof)
    slide_paths["07_outro"] = TMP / "07_outro.png"

    # 2. Synthesize English narration via edge-tts
    audio_items = asyncio.run(synthesize_all_audio(TMP))
    total_dur = sum(d + 0.55 for _, _, d in audio_items)
    print(f"[MixCloak Video] Total planned duration: {total_dur:.1f}s ({total_dur / 60:.2f} min)")

    # 3. Render per-scene MP4 segments with crisp fade-in/out & 0.55s breath pad
    seg_paths: List[Path] = []
    for key, mp3_path, dur in audio_items:
        seg_dur = dur + 0.55
        seg_out = TMP / f"seg_{key}.mp4"
        fade_out_t = max(0.2, seg_dur - 0.35)
        cmd = [
            str(FFMPEG),
            "-y",
            "-loop", "1",
            "-framerate", "24",
            "-i", str(slide_paths[key]),
            "-i", str(mp3_path),
            "-t", f"{seg_dur:.3f}",
            "-vf", f"scale=1920:1080,format=yuv420p,fade=t=in:st=0:d=0.35,fade=t=out:st={fade_out_t:.3f}:d=0.35",
            "-af", "apad=pad_dur=0.6",
            "-c:v", "libx264",
            "-threads", "2",
            "-preset", "fast",
            "-crf", "23",
            "-tune", "stillimage",
            "-c:a", "aac",
            "-b:a", "128k",
            "-ar", "44100",
            "-ac", "2",
            "-shortest",
            str(seg_out),
        ]
        subprocess.run(cmd, check=True, capture_output=True)
        seg_paths.append(seg_out)

    # 4. Concatenate cleanly into final _submission_assets/mixcloak_demo.mp4
    concat_file = TMP / "concat.txt"
    concat_file.write_text(
        "\n".join(f"file '{p.as_posix()}'" for p in seg_paths) + "\n",
        encoding="utf-8",
    )
    final_mp4 = ASSETS / "mixcloak_demo.mp4"
    subprocess.run(
        [
            str(FFMPEG),
            "-y",
            "-f", "concat",
            "-safe", "0",
            "-i", str(concat_file),
            "-c", "copy",
            "-movflags", "+faststart",
            str(final_mp4),
        ],
        check=True,
        capture_output=True,
    )

    # Verify final metadata (resolution, duration, audio stream, size < 25 MB)
    probe_json = subprocess.run(
        [
            str(FFPROBE),
            "-v", "error",
            "-show_entries", "format=duration,size:stream=codec_type,codec_name,width,height",
            "-of", "json",
            str(final_mp4),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    meta = json.loads(probe_json.stdout)
    size_mb = int(meta["format"]["size"]) / (1024 * 1024)
    dur_s = float(meta["format"]["duration"])
    print(f"[MixCloak Video] Built {final_mp4}")
    print(f"[MixCloak Video] Duration={dur_s:.2f}s ({dur_s/60:.2f} min), Size={size_mb:.2f} MB, Streams={meta['streams']}")
    assert size_mb < 25.0, f"Video exceeds 25 MB: {size_mb:.2f} MB"
    assert 115.0 <= dur_s <= 165.0, f"Video duration outside 2-2.5 min target: {dur_s:.1f}s"

    # Save first/mid slide previews for quick visual verification before cleanup
    shutil.copyfile(TMP / "01_intro.png", TMP / "_preview_intro.png")
    shutil.copyfile(TMP / "07_outro.png", TMP / "_preview_outro.png")


if __name__ == "__main__":
    build_video()
