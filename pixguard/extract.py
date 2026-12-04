"""Localiza payloads Pix (Copia e Cola) em HTML/texto e decodifica QR Codes de imagens."""

from __future__ import annotations

import base64
import html as htmlmod
import logging
import re
from collections.abc import Iterable

from bs4 import BeautifulSoup

from pixguard import brcode
from pixguard.models import FoundPayload

log = logging.getLogger(__name__)

MAX_IMAGE_BYTES = 8 * 1024 * 1024
_DATA_URI_RE = re.compile(r"data:image/(png|jpe?g|gif|webp|bmp);base64,([A-Za-z0-9+/=\s]+)", re.IGNORECASE)


def _walk_brcode(text: str, start: int) -> str | None:
    """A partir de um '000201', percorre o TLV até achar o campo 63 (CRC) e devolve o payload."""
    i = start
    n = len(text)
    limit = min(n, start + brcode.MAX_PAYLOAD_LEN)
    while i + 4 <= limit:
        tag, size_raw = text[i : i + 2], text[i + 2 : i + 4]
        if not (tag.isdigit() and size_raw.isdigit()):
            return None
        end = i + 4 + int(size_raw)
        if end > n:
            return None
        if tag == "63":
            return text[start:end] if int(size_raw) == 4 else None
        i = end
    return None


def find_payloads_in_text(text: str) -> list[str]:
    """Todos os BR Codes estruturalmente completos presentes no texto (sem duplicatas, em ordem)."""
    variants = {text, htmlmod.unescape(text), text.replace("\\/", "/").replace("\\u0026", "&")}
    found: list[str] = []
    for t in variants:
        for m in re.finditer("000201", t):
            cand = _walk_brcode(t, m.start())
            if cand and cand not in found and brcode.PIX_GUI in cand.lower():
                found.append(cand)
    return found


def find_payloads_in_html(html: str) -> list[FoundPayload]:
    results: list[FoundPayload] = []
    seen: set[str] = set()

    def add(source: str, location: str, raw: str) -> None:
        if raw not in seen:
            seen.add(raw)
            results.append(FoundPayload(source=source, location=location, raw=raw))

    soup = BeautifulSoup(html, "lxml")

    # Campos de formulário e atributos (o "copia e cola" costuma estar num input/textarea ou data-*)
    for el in soup.find_all(True):
        for attr, val in el.attrs.items():
            vals = val if isinstance(val, list) else [val]
            for v in vals:
                if isinstance(v, str) and "000201" in v:
                    for raw in find_payloads_in_text(v):
                        add("attribute", f"<{el.name} {attr}>", raw)
        if el.name in ("textarea", "pre", "code", "span", "p", "div", "button", "input") and el.string and "000201" in el.string:
            for raw in find_payloads_in_text(el.string):
                add("text", f"<{el.name}>", raw)

    # Qualquer coisa restante no HTML bruto (scripts JSON, etc.)
    for raw in find_payloads_in_text(html):
        add("text", "documento", raw)

    return results


def data_uri_images(html: str) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    for i, m in enumerate(_DATA_URI_RE.finditer(html)):
        try:
            data = base64.b64decode(re.sub(r"\s", "", m.group(2)), validate=False)
        except Exception:  # noqa: BLE001
            continue
        if 0 < len(data) <= MAX_IMAGE_BYTES:
            out.append((f"data-uri #{i + 1}", data))
    return out


def image_urls(html: str) -> list[str]:
    """URLs de imagens que podem ser QR Codes (heurística por nome/atributos + todas as <img> pequenas)."""
    soup = BeautifulSoup(html, "lxml")
    urls: list[str] = []
    for img in soup.find_all("img"):
        src = img.get("src") or img.get("data-src")
        if not src or src.startswith("data:"):
            continue
        hint = " ".join(str(img.get(a, "")) for a in ("alt", "class", "id", "src", "title")).lower()
        if any(w in hint for w in ("qr", "pix", "pagamento", "payment", "checkout")):
            urls.insert(0, src)
        else:
            urls.append(src)
    return urls


def decode_qr_images(images: Iterable[tuple[str, bytes]]) -> list[FoundPayload]:
    """Decodifica QR Codes com OpenCV. Retorna apenas os que contêm um BR Code Pix."""
    try:
        import cv2
        import numpy as np
    except ImportError:  # pragma: no cover
        log.warning("OpenCV não instalado: leitura de QR Code desativada (pip install opencv-python-headless)")
        return []

    detector = cv2.QRCodeDetector()
    results: list[FoundPayload] = []
    seen: set[str] = set()
    for origin, data in images:
        if not data or len(data) > MAX_IMAGE_BYTES:
            continue
        arr = np.frombuffer(data, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is None:
            continue
        for texts in _decode_variants(cv2, detector, img):
            for txt in texts:
                if not txt:
                    continue
                for raw in find_payloads_in_text(txt):
                    if raw not in seen:
                        seen.add(raw)
                        results.append(FoundPayload(source="qr-image", location=origin, raw=raw))
    return results


def _decode_variants(cv2, detector, img):
    """Tenta a imagem original e variações (cinza, binarizada, ampliada) — QR pequenos ou com borda falham fácil."""
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    candidates = [img, gray]
    h, w = gray.shape[:2]
    if max(h, w) < 600:
        candidates.append(cv2.resize(gray, (w * 3, h * 3), interpolation=cv2.INTER_NEAREST))
    _, bw = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    candidates.append(bw)
    for cand in candidates:
        try:
            ok, texts, _, _ = detector.detectAndDecodeMulti(cand)
            if ok and any(texts):
                yield list(texts)
                return
        except cv2.error:
            pass
        try:
            txt, _, _ = detector.detectAndDecode(cand)
            if txt:
                yield [txt]
                return
        except cv2.error:
            pass
