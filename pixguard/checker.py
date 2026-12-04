"""Regras de detecção para os Pix encontrados na página."""

from __future__ import annotations

import difflib
import re
import unicodedata
from urllib.parse import urlparse

from pixguard import brcode
from pixguard.config import StoreConfig
from pixguard.dynamic import DynamicInfo
from pixguard.models import Finding, FoundPayload, Severity

RULES = {
    "PIX-001": "Chave Pix diferente da cadastrada",
    "PIX-002": "Nome do recebedor diferente do esperado",
    "PIX-003": "Pix dinâmico apontando para domínio não autorizado",
    "PIX-004": "CRC do BR Code inválido",
    "PIX-005": "QR Code e Copia e Cola divergentes na mesma página",
    "PIX-006": "Nenhum Pix encontrado na página",
    "PIX-007": "Cidade do recebedor diferente da esperada",
    "PIX-008": "Pix dinâmico com dados/assinatura inválidos",
    "PIX-009": "BR Code malformado",
}


def normalize_text(s: str) -> str:
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    return re.sub(r"[^A-Z0-9]+", " ", s.upper()).strip()


def name_matches(actual: str, expected: list[str], threshold: float = 0.85) -> bool:
    a = normalize_text(actual)
    if not a:
        return False
    for e in expected:
        n = normalize_text(e)
        if not n:
            continue
        # o campo 59 tem no máximo 25 caracteres: aceita nome truncado
        if a == n or (len(a) >= 10 and n.startswith(a)):
            return True
        if difflib.SequenceMatcher(None, a, n).ratio() >= threshold:
            return True
    return False


def host_allowed(url: str, domains: list[str]) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in domains)


def _mask(value: str | None) -> str | None:
    """Mascara parcialmente CPF/telefone em relatórios para não expor dados pessoais completos."""
    if not value:
        return value
    kind = brcode.classify_pix_key(value)
    if kind == "cpf":
        return f"***.{value[3:6]}.{value[6:9]}-**"
    if kind == "phone":
        return value[:5] + "*****" + value[-4:]
    return value


def evaluate(
    store: StoreConfig,
    found: list[FoundPayload],
    dynamic: dict[str, DynamicInfo],
) -> tuple[list[Finding], list[dict]]:
    """Aplica as regras PIX-*. Retorna (achados, payloads decodificados para o relatório)."""
    exp = store.expected
    findings: list[Finding] = []
    decoded: list[dict] = []
    parsed_by_source: dict[str, set[str]] = {}

    if not found and exp.require_pix:
        findings.append(Finding(
            "PIX-006", Severity.MEDIUM, RULES["PIX-006"],
            "A página foi carregada, mas nenhum QR Code ou Copia e Cola Pix foi localizado. "
            "Pode ser mudança no layout, passo de navegação faltando (configure 'steps') ou remoção do Pix.",
            {"url": store.url},
        ))

    for fp in found:
        try:
            p = brcode.parse(fp.raw)
        except brcode.BRCodeError as e:
            findings.append(Finding("PIX-009", Severity.MEDIUM, RULES["PIX-009"], str(e),
                                    {"source": fp.source, "location": fp.location, "raw": fp.raw[:120]}))
            continue

        entry = {"source": fp.source, "location": fp.location, **p.to_dict()}
        entry["pix_key_masked"] = _mask(p.pix_key)
        decoded.append(entry)
        parsed_by_source.setdefault(fp.source, set()).add(p.pix_key or p.location_url or "")
        ev_base = {"source": fp.source, "location": fp.location}

        if not p.crc_ok:
            findings.append(Finding("PIX-004", Severity.MEDIUM, RULES["PIX-004"],
                                    "O código foi alterado depois de gerado ou está corrompido. "
                                    + "; ".join(w for w in p.warnings if "CRC" in w),
                                    {**ev_base, "crc_declared": p.crc_declared, "crc_computed": p.crc_computed}))

        # --- Pix estático: chave
        if p.pix_key and exp.keys and brcode.normalize_key(p.pix_key) not in exp.keys:
            findings.append(Finding(
                "PIX-001", Severity.CRITICAL, RULES["PIX-001"],
                f"O Pix exibido envia o dinheiro para a chave {_mask(p.pix_key)} ({p.pix_key_type}), "
                "que NÃO está entre as chaves autorizadas da loja. Forte indício de QR Code trocado por malware.",
                {**ev_base, "found_key": p.pix_key, "found_key_type": p.pix_key_type},
            ))

        # --- Pix dinâmico: domínio + conteúdo do JWS
        if p.location_url:
            if exp.allowed_psp_domains and not host_allowed(p.location_url, exp.allowed_psp_domains):
                findings.append(Finding(
                    "PIX-003", Severity.CRITICAL, RULES["PIX-003"],
                    f"O QR Code dinâmico consulta {urlparse(p.location_url).hostname}, que não está na lista "
                    f"de PSPs autorizados ({', '.join(exp.allowed_psp_domains)}).",
                    {**ev_base, "location_host": urlparse(p.location_url).hostname},
                ))
            elif not exp.allowed_psp_domains:
                findings.append(Finding(
                    "PIX-003", Severity.HIGH, RULES["PIX-003"],
                    "Pix dinâmico encontrado, mas a loja não tem 'allowed_psp_domains' configurado — "
                    "não é possível confirmar se o PSP é legítimo.",
                    {**ev_base, "location_host": urlparse(p.location_url).hostname},
                ))
            dyn = dynamic.get(p.location_url)
            if dyn is not None:
                entry["dynamic"] = dyn.to_dict()
                if dyn.errors:
                    findings.append(Finding("PIX-008", Severity.HIGH, RULES["PIX-008"], "; ".join(dyn.errors),
                                            {**ev_base, "location_host": urlparse(p.location_url).hostname}))
                if dyn.chave and exp.keys and brcode.normalize_key(dyn.chave) not in exp.keys:
                    findings.append(Finding(
                        "PIX-001", Severity.CRITICAL, RULES["PIX-001"],
                        f"A cobrança dinâmica credita a chave {_mask(dyn.chave)}, que não está entre as autorizadas.",
                        {**ev_base, "found_key": dyn.chave, "via": "jws"},
                    ))

        # --- nome / cidade
        if p.merchant_name and exp.merchant_names and not name_matches(p.merchant_name, exp.merchant_names):
            findings.append(Finding(
                "PIX-002", Severity.HIGH, RULES["PIX-002"],
                f"O BR Code declara o recebedor '{p.merchant_name}', esperado: {', '.join(exp.merchant_names)}.",
                {**ev_base, "found_name": p.merchant_name},
            ))
        if p.merchant_city and exp.cities and not name_matches(p.merchant_city, exp.cities, threshold=0.8):
            findings.append(Finding(
                "PIX-007", Severity.LOW, RULES["PIX-007"],
                f"Cidade declarada '{p.merchant_city}', esperada: {', '.join(exp.cities)}.",
                {**ev_base, "found_city": p.merchant_city},
            ))

    # --- QR (imagem) x Copia e Cola (texto) divergentes
    img = parsed_by_source.get("qr-image", set())
    txt = set().union(*(v for k, v in parsed_by_source.items() if k != "qr-image")) if parsed_by_source else set()
    if img and txt and img.isdisjoint(txt):
        findings.append(Finding(
            "PIX-005", Severity.HIGH, RULES["PIX-005"],
            "O QR Code da imagem aponta para um destino e o Copia e Cola da mesma página para outro. "
            "Um deles provavelmente foi substituído.",
            {"qr": sorted(_mask(x) or "" for x in img), "copia_e_cola": sorted(_mask(x) or "" for x in txt)},
        ))

    return _merge(findings), decoded


_SOURCE_KEYS = ("source", "location")


def _merge(findings: list[Finding]) -> list[Finding]:
    """Junta achados iguais vindos de origens diferentes (ex.: QR e Copia e Cola com a mesma chave falsa)."""
    merged: dict[tuple, Finding] = {}
    for f in findings:
        ident = (f.rule_id, tuple(sorted((k, str(v)) for k, v in f.evidence.items() if k not in _SOURCE_KEYS)))
        src = " / ".join(str(f.evidence[k]) for k in _SOURCE_KEYS if k in f.evidence)
        if ident in merged:
            ev = merged[ident].evidence
            if src and src not in ev.setdefault("found_in", []):
                ev["found_in"].append(src)
            continue
        ev = {k: v for k, v in f.evidence.items() if k not in _SOURCE_KEYS}
        if src:
            ev["found_in"] = [src]
        merged[ident] = Finding(f.rule_id, f.severity, f.title, f.detail, ev)
    return list(merged.values())
