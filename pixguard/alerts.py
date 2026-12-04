"""Canais de alerta: Telegram, e-mail (SMTP) e webhook (Discord, Slack ou JSON genérico)."""

from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any

import requests

from pixguard.models import Finding, ScanResult, Severity

log = logging.getLogger(__name__)


def format_text(result: ScanResult, findings: list[Finding]) -> str:
    sev = max(f.severity for f in findings)
    lines = [
        f"{sev.emoji} PixGuard — {result.status}: {result.store}",
        f"Página: {result.url}",
        f"Horário (UTC): {result.started_at}",
        "",
    ]
    for f in sorted(findings, key=lambda x: -x.severity):
        lines.append(f"[{f.severity.label}] {f.rule_id} — {f.title}")
        lines.append(f"  {f.detail}")
    if sev >= Severity.HIGH:
        lines += ["", "Ação recomendada: retire o Pix do ar / ative o modo manutenção e verifique os scripts do checkout."]
    return "\n".join(lines)


class Alerter:
    def __init__(self, cfg: dict[str, Any], timeout: int = 15):
        self.cfg = cfg or {}
        self.timeout = timeout

    @property
    def channels(self) -> list[str]:
        return [c for c in ("telegram", "email", "webhook") if self.cfg.get(c)]

    def send(self, result: ScanResult, findings: list[Finding]) -> dict[str, str]:
        text = format_text(result, findings)
        status: dict[str, str] = {}
        for ch in self.channels:
            try:
                getattr(self, f"_send_{ch}")(text, result, findings)
                status[ch] = "enviado"
            except Exception as e:  # noqa: BLE001 - um canal com falha não pode derrubar os outros
                log.error("Falha ao enviar alerta via %s: %s", ch, e)
                status[ch] = f"falhou: {e}"
        return status

    def _send_telegram(self, text: str, result: ScanResult, findings: list[Finding]) -> None:
        c = self.cfg["telegram"]
        url = f"https://api.telegram.org/bot{c['bot_token']}/sendMessage"
        r = requests.post(url, json={"chat_id": c["chat_id"], "text": text[:4000],
                                     "disable_web_page_preview": True}, timeout=self.timeout)
        r.raise_for_status()

    def _send_email(self, text: str, result: ScanResult, findings: list[Finding]) -> None:
        c = self.cfg["email"]
        msg = EmailMessage()
        sev = max(f.severity for f in findings)
        msg["Subject"] = f"[PixGuard] {sev.label} — {result.status}: {result.store}"
        msg["From"] = c["from"]
        to = c["to"] if isinstance(c["to"], list) else [c["to"]]
        msg["To"] = ", ".join(to)
        msg.set_content(text)
        host, port = c["smtp_host"], int(c.get("smtp_port", 587))
        ctx = ssl.create_default_context()
        if port == 465:
            with smtplib.SMTP_SSL(host, port, context=ctx, timeout=self.timeout) as s:
                if c.get("username"):
                    s.login(c["username"], c["password"])
                s.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=self.timeout) as s:
                if c.get("starttls", True):
                    s.starttls(context=ctx)
                if c.get("username"):
                    s.login(c["username"], c["password"])
                s.send_message(msg)

    def _send_webhook(self, text: str, result: ScanResult, findings: list[Finding]) -> None:
        c = self.cfg["webhook"]
        fmt = c.get("format", "generic")
        if fmt == "discord":
            body = {"content": text[:1900]}
        elif fmt == "slack":
            body = {"text": text}
        else:
            body = {"text": text, "result": result.to_dict()}
        r = requests.post(c["url"], json=body, timeout=self.timeout)
        r.raise_for_status()
