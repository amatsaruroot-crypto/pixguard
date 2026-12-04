"""Coleta da página de pagamento: modo estático (requests) e modo navegador (Playwright).

O modo navegador é o recomendado para checkouts reais: o skimmer que troca o QR Code
normalmente roda em JavaScript, então só aparece depois que a página é executada.
"""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse
from urllib.request import url2pathname

import requests
from bs4 import BeautifulSoup

from pixguard import __version__
from pixguard.extract import image_urls
from pixguard.models import PageSnapshot, ScriptRef

log = logging.getLogger(__name__)

USER_AGENT = f"Mozilla/5.0 (compatible; PixGuard/{__version__}; +https://github.com/amatsaruroot-crypto/pixguard)"
MAX_BODY = 5 * 1024 * 1024
MAX_IMAGES = 15
DEFAULT_TIMEOUT = 20


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_local(url: str) -> bool:
    return url.startswith("file://") or (not urlparse(url).scheme and Path(url).exists())


def _local_path(url: str) -> Path:
    if url.startswith("file://"):
        return Path(url2pathname(urlparse(url).path))
    return Path(url)


class Fetcher:
    def __init__(self, timeout: int = DEFAULT_TIMEOUT, verify_tls: bool = True, headers: dict | None = None):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.verify = verify_tls
        self.session.headers.update({"User-Agent": USER_AGENT, "Accept-Language": "pt-BR,pt;q=0.9"})
        if headers:
            self.session.headers.update(headers)

    # ------------------------------------------------------------ util

    def get_bytes(self, url: str, base: str | None = None) -> bytes | None:
        try:
            if base and _is_local(base) and not urlparse(url).scheme:
                p = (_local_path(base).parent / url).resolve()
                data = p.read_bytes()
                return data if len(data) <= MAX_BODY else None
            if _is_local(url):
                return _local_path(url).read_bytes()
            full = urljoin(base, url) if base else url
            with self.session.get(full, timeout=self.timeout, stream=True) as r:
                r.raise_for_status()
                chunks, total = [], 0
                for chunk in r.iter_content(65536):
                    total += len(chunk)
                    if total > MAX_BODY:
                        log.warning("Recurso maior que %s bytes ignorado: %s", MAX_BODY, full)
                        return None
                    chunks.append(chunk)
                return b"".join(chunks)
        except (requests.RequestException, OSError) as e:
            log.debug("Falha ao baixar %s: %s", url, e)
            return None

    def _resolve(self, ref: str, base: str) -> str:
        if _is_local(base) and not urlparse(ref).scheme:
            return (_local_path(base).parent / ref).resolve().as_uri()
        return urljoin(base, ref)

    # ------------------------------------------------------------ estático

    def fetch_static(self, url: str) -> PageSnapshot:
        if _is_local(url):
            path = _local_path(url)
            html = path.read_text(encoding="utf-8", errors="replace")
            snap = PageSnapshot(url=url, final_url=path.resolve().as_uri(), status=200, html=html, fetched_with="static")
        else:
            try:
                r = self.session.get(url, timeout=self.timeout)
                body = r.content[:MAX_BODY]
                snap = PageSnapshot(
                    url=url, final_url=r.url, status=r.status_code,
                    html=body.decode(r.encoding or "utf-8", errors="replace"), fetched_with="static",
                )
            except requests.RequestException as e:
                return PageSnapshot(url=url, final_url=url, status=0, html="", fetched_with="static", error=str(e))

        base = snap.final_url if not _is_local(url) else url
        soup = BeautifulSoup(snap.html, "lxml")
        for s in soup.find_all("script"):
            src = s.get("src")
            if src:
                abs_src = self._resolve(src, base)
                data = self.get_bytes(src, base) if _is_local(url) else self.get_bytes(abs_src)
                snap.scripts.append(ScriptRef(
                    src=abs_src, sha256=_sha256(data) if data else "indisponivel", size=len(data or b""),
                    integrity_attr=s.get("integrity"),
                ))
            elif s.string and s.string.strip():
                body = s.string.strip().encode()
                snap.scripts.append(ScriptRef(src=None, sha256=_sha256(body), size=len(body), inline=True))

        for src in image_urls(snap.html)[:MAX_IMAGES]:
            data = self.get_bytes(src, base) if _is_local(url) else self.get_bytes(self._resolve(src, base))
            if data:
                snap.images.append((self._resolve(src, base), data))
        return snap

    # ------------------------------------------------------------ navegador

    def fetch_browser(self, url: str, steps: list[dict[str, Any]] | None = None, wait_ms: int = 2500) -> PageSnapshot:
        try:
            from playwright.sync_api import Error as PWError
            from playwright.sync_api import sync_playwright
        except ImportError:
            log.warning("Playwright não instalado; usando modo estático. (pip install playwright && playwright install chromium)")
            return self.fetch_static(url)

        target = _local_path(url).resolve().as_uri() if _is_local(url) and not url.startswith("file://") else url
        scripts: dict[str, ScriptRef] = {}
        images: list[tuple[str, bytes]] = []

        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True, args=["--no-sandbox"])
                ctx = browser.new_context(
                    user_agent=USER_AGENT, locale="pt-BR", viewport={"width": 1280, "height": 1800},
                    ignore_https_errors=not self.session.verify,
                )
                page = ctx.new_page()

                def on_response(resp):
                    try:
                        rtype = resp.request.resource_type
                        if rtype == "script":
                            body = resp.body()
                            scripts[resp.url] = ScriptRef(src=resp.url, sha256=_sha256(body), size=len(body))
                        elif rtype == "image" and len(images) < MAX_IMAGES * 2:
                            body = resp.body()
                            if 0 < len(body) <= MAX_BODY:
                                images.append((resp.url, body))
                    except PWError:
                        pass

                page.on("response", on_response)
                resp = page.goto(target, wait_until="networkidle", timeout=self.timeout * 1000)
                for step in steps or []:
                    _run_step(page, step, self.timeout)
                page.wait_for_timeout(wait_ms)

                html = page.content()
                # scripts inline após execução (inclui os injetados dinamicamente)
                inline = page.eval_on_selector_all(
                    "script:not([src])", "els => els.map(e => e.textContent || '')"
                )
                sri = page.eval_on_selector_all(
                    "script[src]", "els => els.map(e => [e.src, e.getAttribute('integrity')])"
                )
                # só vale o que está na página AGORA (um skimmer troca a imagem depois que ela carregou)
                current_imgs = set(page.eval_on_selector_all("img", "els => els.map(e => e.currentSrc || e.src)"))
                images = [(u, b) for u, b in images if u in current_imgs]
                screenshot = page.screenshot(full_page=True, type="png")
                final_url = page.url
                status = resp.status if resp else 0
                browser.close()
        except Exception as e:  # noqa: BLE001 - qualquer falha do navegador vira erro reportável
            log.warning("Falha no modo navegador (%s); tentando modo estático", e)
            snap = self.fetch_static(url)
            snap.error = f"navegador: {e}"
            return snap

        for src, integ in sri:
            if src in scripts:
                scripts[src].integrity_attr = integ
            else:
                scripts[src] = ScriptRef(src=src, sha256="indisponivel", size=0, integrity_attr=integ)
        refs = list(scripts.values())
        for body in inline:
            if body.strip():
                b = body.strip().encode()
                refs.append(ScriptRef(src=None, sha256=_sha256(b), size=len(b), inline=True))

        return PageSnapshot(
            url=url, final_url=final_url, status=status, html=html, fetched_with="browser",
            scripts=refs, images=images, screenshot=screenshot,
        )


def _run_step(page, step: dict[str, Any], timeout: int) -> None:
    """Passos opcionais para chegar até a tela do Pix (ex.: clicar em 'Pagar com Pix')."""
    t = timeout * 1000
    if "click" in step:
        page.click(step["click"], timeout=t)
    elif "fill" in step:
        selector, value = step["fill"]
        page.fill(selector, str(value), timeout=t)
    elif "select" in step:
        selector, value = step["select"]
        page.select_option(selector, str(value), timeout=t)
    elif "wait_for" in step:
        page.wait_for_selector(step["wait_for"], timeout=t)
    elif "wait" in step:
        page.wait_for_timeout(int(step["wait"]))
    elif "goto" in step:
        page.goto(step["goto"], wait_until="networkidle", timeout=t)
    else:
        raise ValueError(f"Passo desconhecido: {step}")
