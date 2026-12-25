"""Sync web/ template + real proofs/live_routing_benchmark.json into docs/ for GitHub Pages."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def sync_web_to_docs() -> None:
    proof_src = ROOT / "proofs" / "live_routing_benchmark.json"
    web_tpl = ROOT / "web" / "index.html"
    docs_dir = ROOT / "docs"
    docs_data_dir = docs_dir / "data"
    docs_data_dir.mkdir(parents=True, exist_ok=True)

    proof_data = json.loads(proof_src.read_text(encoding="utf-8"))
    # Escape '<', '>', '&' so embedded JSON can never break out of <script type="application/json">
    proof_compact = (
        json.dumps(proof_data, separators=(",", ":"))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )

    html_src = web_tpl.read_text(encoding="utf-8")
    if "__INLINE_PROOF_JSON__" not in html_src:
        raise RuntimeError("web/index.html missing __INLINE_PROOF_JSON__ placeholder")

    rendered = html_src.replace("__INLINE_PROOF_JSON__", proof_compact)
    (docs_dir / "index.html").write_text(rendered, encoding="utf-8")
    shutil.copyfile(proof_src, docs_data_dir / "live_routing_benchmark.json")
    # Also ensure GitHub Pages doesn't run Jekyll over files
    (docs_dir / ".nojekyll").write_text("", encoding="utf-8")
    print(f"[MixCloak] Synced static console -> {docs_dir / 'index.html'} + {docs_data_dir / 'live_routing_benchmark.json'}")


if __name__ == "__main__":
    sync_web_to_docs()
