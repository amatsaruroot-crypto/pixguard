"""Relatórios JSON e HTML (autossuficiente, pode ser enviado ao cliente)."""

from __future__ import annotations

import base64
import json
import re
import unicodedata
from pathlib import Path

from jinja2 import Environment, select_autoescape

from pixguard import __author__, __version__
from pixguard.models import ScanResult, Severity

TEMPLATE = """<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PixGuard — {{ r.store }}</title>
<style>
:root{--bg:#0b0f14;--card:#121821;--line:#1f2a37;--txt:#e6edf3;--mut:#8b98a5;--ok:#2ea043;--warn:#d29922;--high:#db6d28;--crit:#f85149;--info:#58a6ff}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 -apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--txt)}
.wrap{max-width:980px;margin:0 auto;padding:32px 20px}
h1{font-size:26px;margin:0}h2{font-size:18px;margin:32px 0 12px;border-bottom:1px solid var(--line);padding-bottom:8px}
.top{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}
.badge{display:inline-block;padding:6px 14px;border-radius:999px;font-weight:700;letter-spacing:.5px}
.s-OK{background:#12361f;color:#56d364}.s-ATENÇÃO{background:#3b2e0a;color:#e3b341}.s-SUSPEITO{background:#3d2410;color:#f0883e}
.s-COMPROMETIDO,.s-ERRO{background:#3d1214;color:#ff7b72}
.meta{color:var(--mut);font-size:13px;margin-top:6px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:12px 0}
.f-CRITICAL{border-left:4px solid var(--crit)}.f-HIGH{border-left:4px solid var(--high)}.f-MEDIUM{border-left:4px solid var(--warn)}
.f-LOW{border-left:4px solid var(--ok)}.f-INFO{border-left:4px solid var(--info)}
.sev{font-size:12px;font-weight:700;color:var(--mut)}code,pre{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
pre{white-space:pre-wrap;word-break:break-all;background:#0d1117;padding:10px;border-radius:6px;border:1px solid var(--line);margin:8px 0 0}
table{width:100%;border-collapse:collapse;font-size:13.5px}td,th{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600;width:190px}.empty{color:var(--mut)}
img.shot{max-width:100%;border:1px solid var(--line);border-radius:8px}
footer{margin-top:40px;color:var(--mut);font-size:12.5px;text-align:center}
</style></head><body><div class="wrap">
<div class="top"><div><h1>🛡️ PixGuard — {{ r.store }}</h1>
<div class="meta">{{ r.url }}<br>Varredura (UTC): {{ r.started_at }} → {{ r.finished_at }}</div></div>
<span class="badge s-{{ r.status }}">{{ r.status }}</span></div>

{% if r.error %}<div class="card f-HIGH"><b>Erro na coleta:</b> {{ r.error }}</div>{% endif %}

<h2>Achados ({{ findings|length }})</h2>
{% for f in findings %}
<div class="card f-{{ f.severity.name }}"><div class="sev">{{ f.severity.label }} · {{ f.rule_id }}</div>
<b>{{ f.title }}</b><div>{{ f.detail }}</div>
{% if f.evidence %}<pre>{{ f.evidence|pretty }}</pre>{% endif %}</div>
{% else %}<p class="empty">Nenhum problema encontrado. ✅</p>{% endfor %}

<h2>Pix encontrados na página ({{ r.payloads|length }})</h2>
{% for p in r.payloads %}
<div class="card"><table>
<tr><th>Origem</th><td>{{ p.source }} — {{ p.location }}</td></tr>
<tr><th>Tipo</th><td>{{ "Dinâmico (URL)" if p.is_dynamic else "Estático (chave)" }}</td></tr>
{% if p.pix_key %}<tr><th>Chave Pix</th><td><code>{{ p.pix_key_masked }}</code> ({{ p.pix_key_type }})</td></tr>{% endif %}
{% if p.location_url %}<tr><th>URL da cobrança</th><td><code>{{ p.location_url }}</code></td></tr>{% endif %}
<tr><th>Recebedor</th><td>{{ p.merchant_name or "—" }} / {{ p.merchant_city or "—" }}</td></tr>
<tr><th>Valor</th><td>{{ ("R$ " ~ p.amount) if p.amount else "livre" }}</td></tr>
<tr><th>CRC</th><td>{{ "✅ válido" if p.crc_ok else "❌ inválido" }}</td></tr>
</table></div>
{% else %}<p class="empty">Nenhum Pix localizado.</p>{% endfor %}

<h2>Scripts carregados no checkout ({{ r.scripts|length }})</h2>
{% if r.scripts %}<div class="card"><table><tr><th>Script</th><td><b>SHA-256</b></td></tr>
{% for s in r.scripts %}<tr><th style="width:auto;color:var(--txt);font-weight:400"><code>{{ s.src or "(inline)" }}</code></th><td><code>{{ s.sha256[:16] }}…</code></td></tr>{% endfor %}
</table></div>{% else %}<p class="empty">—</p>{% endif %}

{% if screenshot %}<h2>Captura da página</h2><img class="shot" alt="captura" src="data:image/png;base64,{{ screenshot }}">{% endif %}

<footer>Gerado por PixGuard v{{ version }} · Desenvolvido por {{ author }}</footer>
</div></body></html>"""

_env = Environment(autoescape=select_autoescape(default=True))
_env.filters["pretty"] = lambda v: json.dumps(v, ensure_ascii=False, indent=2)
_tpl = _env.from_string(TEMPLATE)


def render_html(result: ScanResult, screenshot: bytes | None = None) -> str:
    findings = sorted(result.findings, key=lambda f: -f.severity)
    return _tpl.render(
        r=result.to_dict() | {"status": result.status},
        findings=findings,
        screenshot=base64.b64encode(screenshot).decode() if screenshot else None,
        version=__version__, author=__author__, Severity=Severity,
    )


def write(result: ScanResult, out_dir: str | Path, screenshot: bytes | None = None) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ascii_name = unicodedata.normalize("NFKD", result.store).encode("ascii", "ignore").decode().lower()
    slug = re.sub(r"-+", "-", "".join(ch if ch.isalnum() else "-" for ch in ascii_name)).strip("-")[:60] or "loja"
    stamp = result.started_at.replace(":", "").replace("+0000", "Z").replace("-", "")
    base = out / f"{slug}_{stamp}"
    json_path = base.with_suffix(".json")
    html_path = base.with_suffix(".html")
    json_path.write_text(json.dumps(result.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    html_path.write_text(render_html(result, screenshot), encoding="utf-8")
    return json_path, html_path
