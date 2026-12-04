"""Pix dinâmico: o QR Code aponta para uma URL (location) do PSP que devolve um JWS assinado
com os dados da cobrança (incluindo a chave Pix do recebedor).

Aqui buscamos esse JWS, validamos a assinatura com a chave pública publicada no `jku`
do cabeçalho e extraímos a chave Pix real que receberá o pagamento.
"""

from __future__ import annotations

import base64
import json
import logging
from dataclasses import dataclass, field
from urllib.parse import urlparse

import requests

log = logging.getLogger(__name__)


@dataclass
class DynamicInfo:
    location_url: str
    ok: bool = False
    chave: str | None = None
    txid: str | None = None
    valor: str | None = None
    status: str | None = None
    jku: str | None = None
    signature_valid: bool | None = None
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _b64url_json(part: str) -> dict:
    pad = "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part + pad))


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def resolve(location_url: str, session: requests.Session | None = None, timeout: int = 15,
            verify_signature: bool = True) -> DynamicInfo:
    info = DynamicInfo(location_url=location_url)
    s = session or requests.Session()
    if urlparse(location_url).scheme != "https":
        info.errors.append("URL do Pix dinâmico não usa HTTPS")
        return info
    try:
        r = s.get(location_url, timeout=timeout, headers={"Accept": "application/jose"})
        r.raise_for_status()
        token = r.text.strip()
    except requests.RequestException as e:
        info.errors.append(f"Não foi possível consultar a URL do Pix dinâmico: {e}")
        return info

    parts = token.split(".")
    if len(parts) != 3:
        info.errors.append("Resposta não é um JWS compacto (header.payload.assinatura)")
        return info
    try:
        header = _b64url_json(parts[0])
        payload = _b64url_json(parts[1])
    except (ValueError, json.JSONDecodeError) as e:
        info.errors.append(f"JWS ilegível: {e}")
        return info

    info.jku = header.get("jku")
    info.chave = payload.get("chave")
    info.txid = payload.get("txid")
    info.status = payload.get("status")
    valor = payload.get("valor")
    info.valor = valor.get("original") if isinstance(valor, dict) else (str(valor) if valor else None)

    if not info.jku:
        info.errors.append("Cabeçalho do JWS sem 'jku' (URL das chaves públicas do PSP)")
    elif urlparse(info.jku).scheme != "https":
        info.errors.append("'jku' não usa HTTPS")
    elif _host(info.jku) != _host(location_url) and not _host(info.jku).endswith("." + _host(location_url).split(".", 1)[-1]):
        info.errors.append(f"Domínio do 'jku' ({_host(info.jku)}) difere do domínio da cobrança ({_host(location_url)})")

    if verify_signature and info.jku and urlparse(info.jku).scheme == "https":
        try:
            import jwt
            jwk_client = jwt.PyJWKClient(info.jku, timeout=timeout)
            key = jwk_client.get_signing_key_from_jwt(token)
            jwt.decode(token, key.key, algorithms=[header.get("alg", "PS256")],
                       options={"verify_aud": False, "verify_exp": False, "verify_iat": False})
            info.signature_valid = True
        except Exception as e:  # noqa: BLE001
            info.signature_valid = False
            info.errors.append(f"Assinatura do JWS não confere: {e}")

    info.ok = not info.errors
    return info
