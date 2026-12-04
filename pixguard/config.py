"""Carregamento e validação do arquivo de configuração (YAML).

Segredos (tokens, senhas) devem vir de variáveis de ambiente: use ${NOME_DA_VARIAVEL}.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from pixguard.brcode import classify_pix_key, normalize_key
from pixguard.models import Severity

_ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)(?::-([^}]*))?\}")


class ConfigError(ValueError):
    pass


def _expand_env(value: Any) -> Any:
    if isinstance(value, str):
        def repl(m: re.Match) -> str:
            name, default = m.group(1), m.group(2)
            if name in os.environ:
                return os.environ[name]
            if default is not None:
                return default
            raise ConfigError(f"Variável de ambiente ${{{name}}} não definida")
        return _ENV_RE.sub(repl, value)
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    return value


@dataclass
class Expected:
    keys: list[str] = field(default_factory=list)
    merchant_names: list[str] = field(default_factory=list)
    cities: list[str] = field(default_factory=list)
    allowed_psp_domains: list[str] = field(default_factory=list)
    require_pix: bool = True


@dataclass
class ScriptPolicy:
    allowed_domains: list[str] = field(default_factory=list)
    track_inline: bool = True
    alert_on_new: bool = True
    alert_on_change: bool = True


@dataclass
class StoreConfig:
    name: str
    url: str
    mode: str = "browser"
    steps: list[dict[str, Any]] = field(default_factory=list)
    expected: Expected = field(default_factory=Expected)
    scripts: ScriptPolicy = field(default_factory=ScriptPolicy)
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class Settings:
    interval_minutes: int = 10
    mode: str = "browser"
    timeout: int = 20
    verify_tls: bool = True
    database: str = "pixguard.db"
    reports_dir: str = "reports"
    min_alert_severity: Severity = Severity.HIGH
    realert_hours: int = 6
    resolve_dynamic: bool = True


@dataclass
class Config:
    settings: Settings
    stores: list[StoreConfig]
    alerts: dict[str, Any]
    path: Path | None = None


def _req(d: dict, key: str, ctx: str) -> Any:
    if key not in d or d[key] in (None, ""):
        raise ConfigError(f"{ctx}: campo obrigatório '{key}' ausente")
    return d[key]


def load(path: str | Path) -> Config:
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"Arquivo de configuração não encontrado: {p}")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"YAML inválido em {p}: {e}") from e
    data = _expand_env(data)
    cfg = from_dict(data)
    cfg.path = p
    return cfg


def from_dict(data: dict) -> Config:
    s = data.get("settings", {}) or {}
    settings = Settings(
        interval_minutes=int(s.get("interval_minutes", 10)),
        mode=str(s.get("mode", "browser")),
        timeout=int(s.get("timeout", 20)),
        verify_tls=bool(s.get("verify_tls", True)),
        database=str(s.get("database", "pixguard.db")),
        reports_dir=str(s.get("reports_dir", "reports")),
        min_alert_severity=Severity.parse(str(s.get("min_alert_severity", "HIGH"))),
        realert_hours=int(s.get("realert_hours", 6)),
        resolve_dynamic=bool(s.get("resolve_dynamic", True)),
    )
    if settings.mode not in ("browser", "static"):
        raise ConfigError("settings.mode deve ser 'browser' ou 'static'")
    if settings.interval_minutes < 1:
        raise ConfigError("settings.interval_minutes deve ser >= 1")

    stores_raw = data.get("stores") or []
    if not stores_raw:
        raise ConfigError("Nenhuma loja configurada em 'stores'")

    stores: list[StoreConfig] = []
    names: set[str] = set()
    for i, st in enumerate(stores_raw):
        ctx = f"stores[{i}]"
        name = str(_req(st, "name", ctx))
        if name in names:
            raise ConfigError(f"{ctx}: nome de loja duplicado '{name}'")
        names.add(name)
        exp = st.get("expected", {}) or {}
        keys = [str(k) for k in exp.get("keys", [])]
        names_exp = [str(n) for n in exp.get("merchant_names", [])]
        domains = [str(d).lower() for d in exp.get("allowed_psp_domains", [])]
        if not keys and not domains:
            raise ConfigError(f"{ctx} ({name}): informe expected.keys (Pix estático) e/ou expected.allowed_psp_domains (Pix dinâmico)")
        for k in keys:
            if classify_pix_key(k) == "unknown":
                raise ConfigError(f"{ctx} ({name}): chave Pix '{k}' tem formato inválido (CPF/CNPJ só números, telefone +55..., e-mail ou chave aleatória)")
        sc = st.get("scripts", {}) or {}
        mode = str(st.get("mode", settings.mode))
        if mode not in ("browser", "static"):
            raise ConfigError(f"{ctx}: mode deve ser 'browser' ou 'static'")
        stores.append(StoreConfig(
            name=name,
            url=str(_req(st, "url", ctx)),
            mode=mode,
            steps=list(st.get("steps", []) or []),
            headers=dict(st.get("headers", {}) or {}),
            expected=Expected(
                keys=[normalize_key(k) for k in keys],
                merchant_names=names_exp,
                cities=[str(c) for c in exp.get("cities", [])],
                allowed_psp_domains=domains,
                require_pix=bool(exp.get("require_pix", True)),
            ),
            scripts=ScriptPolicy(
                allowed_domains=[str(d).lower() for d in sc.get("allowed_domains", [])],
                track_inline=bool(sc.get("track_inline", True)),
                alert_on_new=bool(sc.get("alert_on_new", True)),
                alert_on_change=bool(sc.get("alert_on_change", True)),
            ),
        ))

    return Config(settings=settings, stores=stores, alerts=data.get("alerts", {}) or {})
