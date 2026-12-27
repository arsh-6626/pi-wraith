"""Submission evidence capture: screenshot / short recording when a browser exists.

HackerOne triage often bounces a report that lacks an exploitation recording.
This helper tries Playwright first, then a system Chromium/Chrome binary.  It
never pretends to have succeeded: if no browser is installed it returns
``{"ok": False, "error": ...}`` with the binaries it checked.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from .util import now


def _find_chrome() -> str | None:
    candidates = [
        os.environ.get("WRAITH_CHROME"),
        shutil.which("chromium"), shutil.which("chromium-browser"),
        shutil.which("google-chrome"), shutil.which("google-chrome-stable"),
        shutil.which("chrome"), shutil.which("msedge"),
    ]
    for c in candidates:
        if c and Path(c).exists():
            return c
    return None


def capture(url: str, out_dir: str | Path, *, duration: float = 5.0,
            record: bool = False, width: int = 1280, height: int = 800) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    result = {"url": url, "out_dir": str(out), "ok": False,
              "screenshot": None, "video": None, "engine": None,
              "checked_at": now(), "error": ""}
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            ctx_args = {"viewport": {"width": width, "height": height}}
            if record:
                ctx_args["record_video_dir"] = str(out / "video")
                ctx_args["record_video_size"] = {"width": width, "height": height}
            ctx = browser.new_context(**ctx_args)
            page = ctx.new_page()
            page.goto(url, wait_until="networkidle", timeout=30000)
            shot = out / "screenshot.png"
            page.screenshot(path=str(shot), full_page=True)
            result.update(ok=True, screenshot=str(shot), engine="playwright")
            if record:
                page.wait_for_timeout(int(duration * 1000))
                video_dir = out / "video"
                ctx.close()
                vids = sorted(video_dir.glob("*.webm")) if video_dir.exists() else []
                if vids:
                    result["video"] = str(vids[-1])
                browser.close()
            else:
                page.wait_for_timeout(int(duration * 1000))
                browser.close()
            return result
    except ImportError:
        pass
    except Exception as e:  # noqa: BLE001
        result["error"] = f"playwright: {e}"
    chrome = _find_chrome()
    if not chrome:
        if not result["error"]:
            result["error"] = "no chromium/chrome binary and no playwright installed"
        return result
    shot = out / "screenshot.png"
    cmd = [chrome, "--headless=new", "--disable-gpu", "--no-sandbox",
           f"--window-size={width},{height}", f"--screenshot={shot}", url]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        if proc.returncode == 0 and shot.exists():
            result.update(ok=True, screenshot=str(shot), engine="chrome-headless",
                          error="")
        else:
            result["error"] = f"chrome rc={proc.returncode}: {(proc.stderr or '')[:300]}"
    except Exception as e:  # noqa: BLE001
        result["error"] = f"chrome: {e}"
    return result
