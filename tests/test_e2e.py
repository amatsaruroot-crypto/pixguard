"""Teste ponta a ponta com as lojas de demonstração e um navegador real (Playwright)."""

import subprocess
import sys
from pathlib import Path

import pytest

from pixguard.config import Settings, load
from pixguard.scanner import scan_store

ROOT = Path(__file__).resolve().parents[1]
DEMO_CFG = ROOT / "examples" / "demo" / "pixguard.demo.yaml"


def _chromium_ok() -> bool:
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            p.chromium.launch(args=["--no-sandbox"]).close()
        return True
    except Exception:  # noqa: BLE001
        return False


@pytest.fixture(scope="module")
def demo_cfg():
    subprocess.run([sys.executable, str(ROOT / "examples" / "make_demo.py")], check=True, cwd=ROOT)
    return load(DEMO_CFG)


@pytest.mark.skipif(not _chromium_ok(), reason="Chromium do Playwright não instalado")
def test_demo_end_to_end(demo_cfg, monkeypatch):
    monkeypatch.chdir(ROOT)
    settings = Settings(mode="browser", timeout=30)
    safe, compromised = demo_cfg.stores

    r1, _ = scan_store(safe, settings)
    assert r1.status == "OK", r1.to_dict()

    r2, _ = scan_store(compromised, settings)
    ids = {f.rule_id for f in r2.findings}
    assert r2.status == "COMPROMETIDO"
    assert {"PIX-001", "PIX-002"} <= ids


def test_static_mode_cannot_see_js_swap(demo_cfg, monkeypatch):
    """Documenta a limitação: sem navegador, o skimmer em JS não executa — por isso o padrão é 'browser'."""
    monkeypatch.chdir(ROOT)
    compromised = demo_cfg.stores[1]
    compromised.mode = "static"
    r, _ = scan_store(compromised, Settings(mode="static"))
    assert "PIX-001" not in {f.rule_id for f in r.findings}
