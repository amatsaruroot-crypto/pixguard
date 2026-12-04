import json
from pathlib import Path

from click.testing import CliRunner

from pixguard import brcode
from pixguard.cli import main
from pixguard.store import Store

CODE = brcode.build(key="11222333000181", name="EMPORIO DO PAO LTDA", city="ITUMBIARA")


def test_decode_json():
    r = CliRunner().invoke(main, ["decode", CODE, "--json"])
    assert r.exit_code == 0
    assert json.loads(r.output)["pix_key"] == "11222333000181"


def test_decode_invalid():
    r = CliRunner().invoke(main, ["decode", "isso nao e pix"])
    assert r.exit_code != 0 and "inválido" in r.output


def test_init_refuses_overwrite(tmp_path: Path):
    runner = CliRunner()
    target = str(tmp_path / "pixguard.yaml")
    assert runner.invoke(main, ["init", target]).exit_code == 0
    assert runner.invoke(main, ["init", target]).exit_code != 0


def test_infected_page_is_never_auto_baselined(tmp_path: Path):
    """Regressão: se a 1ª verificação já encontra script malicioso, ele não pode virar 'confiável'."""
    page = tmp_path / "checkout.html"
    page.write_text(f'<html><head><script src="https://cdn-jquery-pagamentos.com/x.js"></script></head>'
                    f'<body><textarea>{CODE}</textarea></body></html>', encoding="utf-8")
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"settings: {{mode: static, database: {tmp_path / 'db.sqlite'}, reports_dir: {tmp_path / 'r'}}}\n"
                   f"stores:\n  - name: L\n    url: {page}\n    expected: {{keys: ['11222333000181']}}\n",
                   encoding="utf-8")
    r = CliRunner().invoke(main, ["check", "-c", str(cfg), "--no-report"])
    assert r.exit_code == 2, r.output
    assert "NÃO criada" in r.output
    db = Store(tmp_path / "db.sqlite")
    assert db.get_baseline("L") is None
    db.close()
