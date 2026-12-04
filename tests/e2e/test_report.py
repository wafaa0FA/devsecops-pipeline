"""Browser check (gated by DEVSECOPS_E2E=1): the vulnerable-sample pipeline report renders with its gate and findings, no script errors, and fits a phone width."""
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "reports" / "vulnerable-sample.html"
pytestmark = pytest.mark.skipif(os.environ.get("DEVSECOPS_E2E") != "1", reason="set DEVSECOPS_E2E=1 to run the browser test")


def test_vulnerable_report_renders():
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(REPORT.as_uri())
        assert "fail" in page.locator(".gate-fail").first.inner_text()
        assert page.locator(".tw").first.locator("tbody tr").count() == 8  # stage rows: lint..sbom
        assert page.locator("td.high").count() >= 5
        page.screenshot(path=str(ROOT / "screenshots" / "overview.png"), full_page=True)
        page.set_viewport_size({"width": 375, "height": 800})
        assert not page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
        browser.close()
        assert errors == []
