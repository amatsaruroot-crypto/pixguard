"""Interface de linha de comando do PixGuard."""

from __future__ import annotations

import json
import logging
import signal
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import click

from pixguard import __author__, __version__, brcode, extract, report
from pixguard import config as cfgmod
from pixguard.alerts import Alerter
from pixguard.config import Expected, ScriptPolicy, Settings, StoreConfig
from pixguard.integrity import to_records
from pixguard.models import Finding, ScanResult, Severity
from pixguard.scanner import scan_store
from pixguard.store import Store

EXIT_OK, EXIT_ERROR, EXIT_ALERT = 0, 1, 2

BANNER = r"""
  ____  _       ____                     _
 |  _ \(_)_  __/ ___|_   _  __ _ _ __ __| |
 | |_) | \ \/ / |  _| | | |/ _` | '__/ _` |
 |  __/| |>  <| |_| | |_| | (_| | | | (_| |
 |_|   |_/_/\_\\____|\__,_|\__,_|_|  \__,_|
"""

SEV_COLOR = {Severity.INFO: "blue", Severity.LOW: "green", Severity.MEDIUM: "yellow",
             Severity.HIGH: "bright_red", Severity.CRITICAL: "red"}
STATUS_COLOR = {"OK": "green", "ATENÇÃO": "yellow", "SUSPEITO": "bright_red", "COMPROMETIDO": "red", "ERRO": "red"}

EXAMPLE_CONFIG = """# PixGuard — arquivo de configuração
# Segredos via variáveis de ambiente: ${NOME} ou ${NOME:-valor_padrao}

settings:
  interval_minutes: 10        # de quanto em quanto tempo verificar (modo monitor)
  mode: browser               # browser (recomendado, executa o JavaScript) ou static
  timeout: 25
  verify_tls: true
  database: pixguard.db       # histórico, linha de base e controle de alertas
  reports_dir: reports        # relatórios HTML/JSON de cada varredura
  min_alert_severity: HIGH    # INFO | LOW | MEDIUM | HIGH | CRITICAL
  realert_hours: 6            # não repete o mesmo alerta antes desse prazo
  resolve_dynamic: true       # consulta a URL do Pix dinâmico (só em PSPs autorizados)

alerts:
  telegram:
    bot_token: ${PIXGUARD_TELEGRAM_TOKEN}
    chat_id: ${PIXGUARD_TELEGRAM_CHAT}
  # email:
  #   smtp_host: smtp.gmail.com
  #   smtp_port: 587
  #   username: ${PIXGUARD_SMTP_USER}
  #   password: ${PIXGUARD_SMTP_PASS}    # no Gmail use "senha de app"
  #   from: alertas@sualoja.com.br
  #   to: [dono@sualoja.com.br]
  # webhook:
  #   url: ${PIXGUARD_WEBHOOK_URL}
  #   format: discord                     # discord | slack | generic

stores:
  - name: Minha Loja
    url: https://www.minhaloja.com.br/checkout/pix-exemplo
    # mode: static                        # sobrescreve o modo global
    # steps:                              # passos até a tela do Pix, se necessário
    #   - click: "#metodo-pix"
    #   - wait_for: "img.qrcode-pix"
    expected:
      keys:                               # chaves Pix AUTORIZADAS da loja
        - "12345678000195"
      merchant_names: ["MINHA LOJA LTDA"]
      cities: ["ITUMBIARA"]
      allowed_psp_domains: []             # p/ Pix dinâmico, ex.: [pix.santander.com.br, qrpix.bradesco.com.br]
      require_pix: true
    scripts:
      allowed_domains:                    # terceiros legítimos usados no checkout
        - www.googletagmanager.com
        - www.google-analytics.com
      track_inline: true
"""


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def _print_result(result: ScanResult, min_sev: Severity = Severity.INFO) -> None:
    st = result.status
    click.echo()
    click.secho(f"  {result.store}", bold=True, nl=False)
    click.echo("  →  ", nl=False)
    click.secho(f" {st} ", bold=True, fg="white", bg=STATUS_COLOR.get(st, "white"))
    click.secho(f"  {result.url}", dim=True)
    if result.error:
        click.secho(f"  ⚠ {result.error}", fg="yellow")
    for p in result.payloads:
        kind = "dinâmico" if p["is_dynamic"] else "estático"
        dest = p.get("pix_key_masked") or p.get("location_url")
        crc = "CRC ok" if p["crc_ok"] else "CRC INVÁLIDO"
        click.echo(f"  • Pix {kind} [{p['source']}] → {dest} | {p.get('merchant_name') or '—'} | {crc}")
    shown = [f for f in sorted(result.findings, key=lambda x: -x.severity) if f.severity >= min_sev]
    if not shown:
        click.secho("  ✔ Nenhum problema encontrado.", fg="green")
    for f in shown:
        click.secho(f"  [{f.severity.label:7}] {f.rule_id} {f.title}", fg=SEV_COLOR[f.severity], bold=f.severity >= Severity.HIGH)
        click.echo(f"            {f.detail}")
    hidden = len(result.findings) - len(shown)
    if hidden:
        click.secho(f"  (+{hidden} achado(s) informativo(s) — veja o relatório)", dim=True)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="PixGuard")
@click.option("-v", "--verbose", is_flag=True, help="Log detalhado (debug).")
def main(verbose: bool) -> None:
    """🛡️ PixGuard — detecta QR Code / Pix Copia e Cola adulterado em lojas online.

    Desenvolvido por Mr. Robot (Pedro Reis).
    """
    _setup_logging(verbose)


# ------------------------------------------------------------------ decode
@main.command()
@click.argument("code", required=False)
@click.option("-i", "--image", type=click.Path(exists=True, dir_okay=False), help="Imagem com QR Code Pix.")
@click.option("--json", "as_json", is_flag=True, help="Saída em JSON.")
def decode(code: str | None, image: str | None, as_json: bool) -> None:
    """Decodifica um Pix Copia e Cola (ou QR Code em imagem) e mostra para quem vai o dinheiro."""
    payloads: list[str] = []
    if image:
        payloads = [fp.raw for fp in extract.decode_qr_images([(image, Path(image).read_bytes())])]
        if not payloads:
            raise click.ClickException("Nenhum QR Code Pix encontrado na imagem.")
    elif code:
        payloads = [code]
    elif not sys.stdin.isatty():
        payloads = [sys.stdin.read().strip()]
    else:
        raise click.UsageError("Informe o código, --image ARQUIVO ou envie pelo stdin.")

    out = []
    for raw in payloads:
        try:
            p = brcode.parse(raw)
        except brcode.BRCodeError as e:
            raise click.ClickException(f"BR Code inválido: {e}") from e
        out.append(p.to_dict())
        if as_json:
            continue
        click.secho("\n  Pix decodificado", bold=True)
        rows = [
            ("Tipo", "Dinâmico (URL do banco)" if p.is_dynamic else "Estático (chave)"),
            ("Chave Pix", f"{p.pix_key} ({p.pix_key_type})" if p.pix_key else "—"),
            ("URL da cobrança", p.location_url or "—"),
            ("Recebedor", p.merchant_name or "—"),
            ("Cidade", p.merchant_city or "—"),
            ("Valor", f"R$ {p.amount}" if p.amount else "livre (pagador digita)"),
            ("TXID", p.txid or "—"),
            ("Descrição", p.info or "—"),
        ]
        for k, v in rows:
            click.echo(f"  {k:16} {v}")
        click.secho(f"  {'CRC':16} {'✔ válido' if p.crc_ok else '✘ INVÁLIDO (código alterado/corrompido)'}",
                    fg="green" if p.crc_ok else "red")
        for w in p.warnings:
            click.secho(f"  ⚠ {w}", fg="yellow")
    if as_json:
        click.echo(json.dumps(out if len(out) > 1 else out[0], ensure_ascii=False, indent=2))


# ------------------------------------------------------------------ scan (avulso)
@main.command()
@click.argument("url")
@click.option("-k", "--key", "keys", multiple=True, help="Chave Pix autorizada (pode repetir).")
@click.option("-n", "--name", "names", multiple=True, help="Nome do recebedor esperado (pode repetir).")
@click.option("--city", "cities", multiple=True, help="Cidade esperada.")
@click.option("--psp-domain", "domains", multiple=True, help="Domínio de PSP autorizado (Pix dinâmico).")
@click.option("--static", "static_mode", is_flag=True, help="Não usa navegador (mais rápido, não executa JS).")
@click.option("-r", "--report", "report_dir", type=click.Path(file_okay=False), help="Salva relatório HTML/JSON nesta pasta.")
@click.option("--json", "as_json", is_flag=True, help="Saída em JSON.")
@click.option("--timeout", default=25, show_default=True)
@click.option("--insecure", is_flag=True, help="Não valida o certificado TLS (somente testes).")
def scan(url, keys, names, cities, domains, static_mode, report_dir, as_json, timeout, insecure) -> None:
    """Verifica uma página uma única vez, sem arquivo de configuração."""
    keys = [brcode.normalize_key(k) for k in keys]
    for k in keys:
        if brcode.classify_pix_key(k) == "unknown":
            raise click.BadParameter(f"chave '{k}' com formato inválido", param_hint="--key")
    parsed = urlparse(url)
    store = StoreConfig(
        name=parsed.hostname or Path(parsed.path or url).name or url, url=url, mode="static" if static_mode else "browser",
        expected=Expected(keys=keys, merchant_names=list(names), cities=list(cities),
                          allowed_psp_domains=[d.lower() for d in domains], require_pix=True),
        scripts=ScriptPolicy(),
    )
    settings = Settings(timeout=timeout, verify_tls=not insecure)
    if not as_json:
        click.secho("  🔎 Analisando a página…", dim=True)
    result, snap = scan_store(store, settings)
    if not keys and not domains:
        result.findings.append(Finding("CFG-001", Severity.INFO, "Nenhuma chave de referência informada",
                                       "Use --key (e/ou --psp-domain) para o PixGuard comparar com o Pix exibido.", {}))
    if as_json:
        click.echo(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        _print_result(result)
    if report_dir:
        j, h = report.write(result, report_dir, snap.screenshot)
        if not as_json:
            click.secho(f"\n  📄 Relatório: {h}", fg="cyan")
    sys.exit(EXIT_ALERT if (result.max_severity or Severity.INFO) >= Severity.HIGH else EXIT_OK)


# ------------------------------------------------------------------ check / monitor
def _run_cycle(cfg, db: Store, alerter: Alerter, only: str | None, write_reports: bool, quiet: bool) -> int:
    worst = EXIT_OK
    for st in cfg.stores:
        if only and st.name != only:
            continue
        baseline = db.get_baseline(st.name)
        result, snap = scan_store(st, cfg.settings, baseline)
        db.save_scan(result.to_dict())
        if baseline is None and snap.html and not snap.error:
            # Nunca aprovar automaticamente uma página que já parece comprometida:
            # isso "esconderia" o script malicioso para sempre.
            if (result.max_severity or Severity.INFO) >= Severity.HIGH:
                if not quiet:
                    click.secho(f"  ⚠ Linha de base NÃO criada para '{st.name}': a página já tem achados graves. "
                                "Corrija e rode 'pixguard baseline'.", fg="yellow")
            else:
                db.set_baseline(st.name, to_records(snap.scripts))
                if not quiet:
                    click.secho(f"  ℹ Linha de base de scripts criada para '{st.name}' "
                                f"({len(snap.scripts)} scripts).", fg="blue")
        if not quiet:
            _print_result(result, Severity.LOW)
        if write_reports:
            _, html_path = report.write(result, cfg.settings.reports_dir, snap.screenshot)
            if not quiet:
                click.secho(f"  📄 {html_path}", dim=True)

        to_alert = [f for f in result.findings if f.severity >= cfg.settings.min_alert_severity
                    and db.should_alert(st.name, f.fingerprint, cfg.settings.realert_hours)]
        if to_alert:
            worst = EXIT_ALERT
            if alerter.channels:
                status = alerter.send(result, to_alert)
                for f in to_alert:
                    db.mark_alerted(st.name, f.fingerprint)
                if not quiet:
                    click.secho(f"  🚨 Alerta enviado: {status}", fg="red", bold=True)
            elif not quiet:
                click.secho("  🚨 Achado grave — nenhum canal de alerta configurado!", fg="red", bold=True)
        elif any(f.severity >= cfg.settings.min_alert_severity for f in result.findings):
            worst = EXIT_ALERT
    return worst


def _load(config_path: str):
    try:
        return cfgmod.load(config_path)
    except cfgmod.ConfigError as e:
        raise click.ClickException(str(e)) from e


@main.command()
@click.option("-c", "--config", "config_path", default="pixguard.yaml", show_default=True, type=click.Path())
@click.option("-s", "--store", "only", help="Verifica só esta loja.")
@click.option("--no-report", is_flag=True, help="Não grava relatórios HTML/JSON.")
def check(config_path: str, only: str | None, no_report: bool) -> None:
    """Executa uma verificação de todas as lojas do arquivo de configuração (ideal para cron)."""
    cfg = _load(config_path)
    db = Store(cfg.settings.database)
    try:
        code = _run_cycle(cfg, db, Alerter(cfg.alerts, cfg.settings.timeout), only, not no_report, quiet=False)
    finally:
        db.close()
    sys.exit(code)


@main.command()
@click.option("-c", "--config", "config_path", default="pixguard.yaml", show_default=True, type=click.Path())
@click.option("--no-report", is_flag=True)
def monitor(config_path: str, no_report: bool) -> None:
    """Monitora continuamente as lojas no intervalo configurado (Ctrl+C para parar)."""
    cfg = _load(config_path)
    click.secho(BANNER, fg="green")
    click.secho(f"  v{__version__} · by {__author__}", dim=True)
    click.echo(f"  Monitorando {len(cfg.stores)} loja(s) a cada {cfg.settings.interval_minutes} min. "
               f"Alertas: {', '.join(Alerter(cfg.alerts).channels) or 'nenhum'}.")
    stop = {"flag": False}

    def _stop(*_):
        stop["flag"] = True
        click.secho("\n  Encerrando após o ciclo atual…", fg="yellow")

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    db = Store(cfg.settings.database)
    alerter = Alerter(cfg.alerts, cfg.settings.timeout)
    try:
        while not stop["flag"]:
            click.secho(f"\n── Ciclo {ScanResult.now()} ──", dim=True)
            try:
                _run_cycle(cfg, db, alerter, None, not no_report, quiet=False)
            except Exception as e:
                logging.getLogger("pixguard").exception("Erro no ciclo: %s", e)
            for _ in range(cfg.settings.interval_minutes * 60):
                if stop["flag"]:
                    break
                time.sleep(1)
    finally:
        db.close()


@main.command()
@click.option("-c", "--config", "config_path", default="pixguard.yaml", show_default=True, type=click.Path())
@click.option("-s", "--store", "only", help="Somente esta loja.")
@click.confirmation_option(prompt="Aprovar os scripts ATUAIS do checkout como confiáveis?")
def baseline(config_path: str, only: str | None) -> None:
    """Aprova os scripts atuais do checkout como linha de base (use após um deploy legítimo)."""
    cfg = _load(config_path)
    db = Store(cfg.settings.database)
    try:
        for st in cfg.stores:
            if only and st.name != only:
                continue
            _, snap = scan_store(st, cfg.settings, None)
            db.set_baseline(st.name, to_records(snap.scripts))
            click.secho(f"  ✔ {st.name}: {len(snap.scripts)} scripts aprovados.", fg="green")
    finally:
        db.close()


@main.command()
@click.option("-c", "--config", "config_path", default="pixguard.yaml", show_default=True, type=click.Path())
@click.option("-s", "--store", "only")
@click.option("-n", "--limit", default=20, show_default=True)
def history(config_path: str, only: str | None, limit: int) -> None:
    """Mostra o histórico das últimas verificações."""
    cfg = _load(config_path)
    db = Store(cfg.settings.database)
    try:
        rows = db.history(only, limit)
    finally:
        db.close()
    if not rows:
        click.echo("  Nenhuma verificação registrada ainda.")
    for r in rows:
        click.echo(f"  #{r['id']:<5} {r['started_at']}  ", nl=False)
        click.secho(f"{r['status']:13}", fg=STATUS_COLOR.get(r["status"], "white"), nl=False)
        click.echo(f" {r['store']}")


@main.command(name="test-alert")
@click.option("-c", "--config", "config_path", default="pixguard.yaml", show_default=True, type=click.Path())
def test_alert(config_path: str) -> None:
    """Envia um alerta de TESTE para todos os canais configurados."""
    cfg = _load(config_path)
    alerter = Alerter(cfg.alerts, cfg.settings.timeout)
    if not alerter.channels:
        raise click.ClickException("Nenhum canal de alerta configurado em 'alerts'.")
    res = ScanResult(store="TESTE", url="https://exemplo", started_at=ScanResult.now())
    f = Finding("TEST-000", Severity.INFO, "Alerta de teste", "Se você recebeu esta mensagem, os alertas do PixGuard estão funcionando. ✅", {})
    for ch, st in alerter.send(res, [f]).items():
        click.secho(f"  {ch}: {st}", fg="green" if st == "enviado" else "red")


@main.command()
@click.argument("path", default="pixguard.yaml", type=click.Path(dir_okay=False))
def init(path: str) -> None:
    """Cria um arquivo de configuração de exemplo."""
    p = Path(path)
    if p.exists():
        raise click.ClickException(f"{p} já existe — não vou sobrescrever.")
    p.write_text(EXAMPLE_CONFIG, encoding="utf-8")
    click.secho(f"  ✔ Configuração criada em {p}. Edite as chaves Pix e a URL da sua loja.", fg="green")


if __name__ == "__main__":
    main()
