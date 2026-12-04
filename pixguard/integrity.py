"""Monitor de integridade dos scripts da página de checkout.

Ataques do tipo "skimmer" (Magecart) que trocam o QR Code do Pix são injetados como
JavaScript. Mesmo antes do Pix aparecer trocado, um script novo ou alterado no checkout
já é um sinal precoce de comprometimento.
"""

from __future__ import annotations

from urllib.parse import urlparse

from pixguard.config import ScriptPolicy
from pixguard.models import Finding, ScriptRef, Severity

RULES = {
    "JS-001": "Script de domínio desconhecido no checkout",
    "JS-002": "Novo script externo no checkout",
    "JS-003": "Conteúdo de script externo alterado",
    "JS-004": "Novo script inline no checkout",
    "JS-005": "Script de terceiro sem SRI",
}


def _host(src: str) -> str:
    return (urlparse(src).hostname or "").lower()


def _allowed(host: str, domains: list[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def script_key(s: ScriptRef) -> str:
    return f"inline:{s.sha256}" if s.inline else f"src:{s.src}"


def to_records(scripts: list[ScriptRef]) -> list[dict]:
    return [
        {"key": script_key(s), "src": s.src, "sha256": s.sha256, "size": s.size,
         "inline": s.inline, "integrity": s.integrity_attr}
        for s in scripts
    ]


def compare(current: list[ScriptRef], baseline: list[dict] | None, policy: ScriptPolicy, page_url: str) -> list[Finding]:
    """Compara os scripts atuais com a linha de base aprovada.

    Sem linha de base (primeira execução), só verifica a allowlist de domínios.
    """
    findings: list[Finding] = []
    page_host = _host(page_url)
    base_map = {b["key"]: b for b in (baseline or [])}
    base_hosts = {_host(b["src"]) for b in (baseline or []) if b.get("src")}

    for s in current:
        if s.inline:
            if baseline is not None and policy.track_inline and policy.alert_on_new and script_key(s) not in base_map:
                findings.append(Finding("JS-004", Severity.LOW, RULES["JS-004"],
                                        f"Script inline novo ({s.size} bytes) que não existia na linha de base.",
                                        {"sha256": s.sha256}))
            continue

        host = _host(s.src or "")
        first_party = host == page_host or (page_host and host.endswith("." + ".".join(page_host.split(".")[-2:])))
        known = first_party or _allowed(host, policy.allowed_domains) or host in base_hosts or (s.src or "").startswith("file:")

        if not known:
            findings.append(Finding(
                "JS-001", Severity.HIGH, RULES["JS-001"],
                f"O checkout carrega JavaScript de {host}, domínio que não está na allowlist nem na linha de base. "
                "Skimmers de pagamento costumam usar domínios parecidos com os de serviços legítimos.",
                {"src": s.src, "host": host},
            ))
        elif baseline is not None and policy.alert_on_new and script_key(s) not in base_map:
            findings.append(Finding("JS-002", Severity.MEDIUM, RULES["JS-002"],
                                    f"Script novo no checkout: {s.src}", {"src": s.src}))

        prev = base_map.get(script_key(s))
        if (prev and policy.alert_on_change and prev.get("sha256") not in (None, "indisponivel")
                and s.sha256 != "indisponivel" and prev["sha256"] != s.sha256):
            sev = Severity.HIGH if not first_party and not s.integrity_attr else Severity.MEDIUM
            findings.append(Finding(
                "JS-003", sev, RULES["JS-003"],
                f"O conteúdo de {s.src} mudou desde a linha de base. Se não houve deploy/atualização, investigue.",
                {"src": s.src, "old_sha256": prev["sha256"], "new_sha256": s.sha256},
            ))

        if not first_party and not s.integrity_attr and not (s.src or "").startswith("file:"):
            findings.append(Finding(
                "JS-005", Severity.INFO, RULES["JS-005"],
                f"{s.src} é de terceiro e não usa Subresource Integrity (atributo integrity).",
                {"src": s.src},
            ))
    return findings
