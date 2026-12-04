"""Orquestra uma varredura completa de uma loja."""

from __future__ import annotations

import logging

from pixguard import brcode, checker, dynamic, extract, integrity
from pixguard.config import Settings, StoreConfig
from pixguard.fetch import Fetcher
from pixguard.models import PageSnapshot, ScanResult

log = logging.getLogger(__name__)


def scan_store(store: StoreConfig, settings: Settings, baseline: list[dict] | None = None
               ) -> tuple[ScanResult, PageSnapshot]:
    result = ScanResult(store=store.name, url=store.url, started_at=ScanResult.now())
    fetcher = Fetcher(timeout=settings.timeout, verify_tls=settings.verify_tls, headers=store.headers)

    if store.mode == "browser":
        snap = fetcher.fetch_browser(store.url, steps=store.steps)
    else:
        snap = fetcher.fetch_static(store.url)

    if snap.error and not snap.html:
        result.error = snap.error
        result.finished_at = ScanResult.now()
        return result, snap
    if snap.error:
        result.error = snap.error
    if snap.status and snap.status >= 400:
        result.error = f"HTTP {snap.status} ao abrir a página"

    # 1) Pix em texto/atributos
    found = extract.find_payloads_in_html(snap.html)
    # 2) Pix em imagens (data-URI, <img>, imagens baixadas pelo navegador) e na captura de tela
    images = extract.data_uri_images(snap.html) + list(snap.images)
    if snap.screenshot:
        images.append(("captura de tela", snap.screenshot))
    # QR e Copia e Cola são mantidos separados de propósito: a regra PIX-005 compara os dois.
    found.extend(extract.decode_qr_images(images))

    # 3) Pix dinâmico: consulta a URL do PSP (somente se o domínio for autorizado — evita tocar em servidor do atacante)
    dyn: dict[str, dynamic.DynamicInfo] = {}
    if settings.resolve_dynamic:
        for fp in found:
            try:
                p = brcode.parse(fp.raw)
            except Exception:  # noqa: BLE001
                continue
            if p.location_url and p.location_url not in dyn and checker.host_allowed(
                    p.location_url, store.expected.allowed_psp_domains):
                dyn[p.location_url] = dynamic.resolve(p.location_url, session=fetcher.session,
                                                      timeout=settings.timeout)

    pix_findings, decoded = checker.evaluate(store, found, dyn)
    js_findings = integrity.compare(snap.scripts, baseline, store.scripts, snap.final_url or store.url)

    result.payloads = decoded
    result.scripts = integrity.to_records(snap.scripts)
    result.findings = pix_findings + js_findings
    result.finished_at = ScanResult.now()
    return result, snap
