"""Estruturas de dados compartilhadas."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return {
            0: "INFO",
            1: "BAIXA",
            2: "MÉDIA",
            3: "ALTA",
            4: "CRÍTICA",
        }[int(self)]

    @property
    def emoji(self) -> str:
        return {0: "ℹ️", 1: "🟢", 2: "🟡", 3: "🟠", 4: "🔴"}[int(self)]

    @classmethod
    def parse(cls, value: str) -> Severity:
        v = value.strip().upper()
        aliases = {"BAIXA": "LOW", "MEDIA": "MEDIUM", "MÉDIA": "MEDIUM", "ALTA": "HIGH", "CRITICA": "CRITICAL", "CRÍTICA": "CRITICAL"}
        return cls[aliases.get(v, v)]


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Identificador estável usado para não repetir o mesmo alerta a cada ciclo."""
        stable = sorted(k for k in self.evidence if k != "found_in")
        basis = self.rule_id + "|" + "|".join(f"{k}={self.evidence.get(k)}" for k in stable)
        return hashlib.sha256(basis.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        d["fingerprint"] = self.fingerprint
        return d


@dataclass
class ScriptRef:
    src: str | None          # URL absoluta ou None para script inline
    sha256: str
    size: int
    inline: bool = False
    integrity_attr: str | None = None  # atributo SRI, se houver


@dataclass
class FoundPayload:
    source: str                 # "text", "qr-image", "data-uri", "attribute", "input"
    location: str               # descrição de onde foi achado
    raw: str


@dataclass
class PageSnapshot:
    url: str
    final_url: str
    status: int
    html: str
    fetched_with: str           # "static" ou "browser"
    scripts: list[ScriptRef] = field(default_factory=list)
    images: list[tuple[str, bytes]] = field(default_factory=list)   # (origem, bytes)
    screenshot: bytes | None = None
    error: str | None = None


@dataclass
class ScanResult:
    store: str
    url: str
    started_at: str
    finished_at: str = ""
    payloads: list[dict] = field(default_factory=list)
    scripts: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None

    @staticmethod
    def now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    @property
    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    @property
    def status(self) -> str:
        if self.error and not self.payloads:
            return "ERRO"
        sev = self.max_severity
        if sev is None or sev <= Severity.LOW:
            return "OK"
        if sev >= Severity.HIGH:
            return "COMPROMETIDO" if any(f.rule_id.startswith("PIX-0") and f.severity >= Severity.HIGH for f in self.findings) else "SUSPEITO"
        return "ATENÇÃO"

    def to_dict(self) -> dict:
        return {
            "store": self.store,
            "url": self.url,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "max_severity": self.max_severity.name if self.max_severity is not None else None,
            "payloads": self.payloads,
            "scripts": self.scripts,
            "findings": [f.to_dict() for f in self.findings],
            "error": self.error,
        }
