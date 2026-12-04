from pathlib import Path

import cv2
import pytest

from pixguard import brcode, checker, extract, integrity
from pixguard.config import ConfigError, Expected, ScriptPolicy, StoreConfig, from_dict
from pixguard.models import FoundPayload, ScriptRef, Severity

LEGIT = brcode.build(key="11222333000181", name="EMPORIO DO PAO LTDA", city="ITUMBIARA", amount="89.90")
FAKE = brcode.build(key="52998224725", name="LOJA OFICIAL PAGAMENTOS", city="SAO PAULO", amount="89.90")


def store(**exp) -> StoreConfig:
    base = dict(keys=["11222333000181"], merchant_names=["EMPORIO DO PAO LTDA"], cities=["ITUMBIARA"])
    base.update(exp)
    return StoreConfig(name="t", url="https://loja.com.br/checkout", expected=Expected(**base))


def rules(findings):
    return {f.rule_id for f in findings}


def test_legit_has_no_findings():
    f, decoded = checker.evaluate(store(), [FoundPayload("text", "textarea", LEGIT)], {})
    assert f == [] and len(decoded) == 1


def test_swapped_key_is_critical():
    f, _ = checker.evaluate(store(), [FoundPayload("text", "textarea", FAKE)], {})
    assert "PIX-001" in rules(f) and "PIX-002" in rules(f)
    assert max(x.severity for x in f) == Severity.CRITICAL


def test_qr_and_text_divergent():
    found = [FoundPayload("text", "textarea", LEGIT), FoundPayload("qr-image", "img", FAKE)]
    f, _ = checker.evaluate(store(), found, {})
    assert "PIX-005" in rules(f)


def test_duplicate_findings_are_merged():
    found = [FoundPayload("text", "textarea", FAKE), FoundPayload("qr-image", "img", FAKE)]
    f, _ = checker.evaluate(store(), found, {})
    assert sum(1 for x in f if x.rule_id == "PIX-001") == 1
    assert len(next(x for x in f if x.rule_id == "PIX-001").evidence["found_in"]) == 2


def test_missing_pix():
    f, _ = checker.evaluate(store(), [], {})
    assert rules(f) == {"PIX-006"}


def test_dynamic_unauthorized_domain():
    code = brcode.build(name="EMPORIO DO PAO LTDA", city="ITUMBIARA", location_url="https://pix-banco-seguro.xyz/qr/1")
    f, _ = checker.evaluate(store(keys=[], allowed_psp_domains=["pix.santander.com.br"]),
                            [FoundPayload("text", "x", code)], {})
    assert "PIX-003" in rules(f)


def test_dynamic_authorized_domain_ok():
    code = brcode.build(name="EMPORIO DO PAO LTDA", city="ITUMBIARA", location_url="https://pix.santander.com.br/qr/v2/1")
    f, _ = checker.evaluate(store(keys=[], allowed_psp_domains=["santander.com.br"]),
                            [FoundPayload("text", "x", code)], {})
    assert f == []


def test_truncated_name_accepted():
    assert checker.name_matches("EMPORIO DO PAO COMERCIO D", ["Empório do Pão Comércio de Alimentos LTDA"])
    assert not checker.name_matches("A", ["ABC LTDA"])


def test_find_payloads_in_html():
    html = f'<html><body><textarea id="pix">{LEGIT}</textarea><script>var x = "{FAKE}";</script></body></html>'
    raws = {p.raw for p in extract.find_payloads_in_html(html)}
    assert raws == {LEGIT, FAKE}


def test_find_payload_with_internal_6304():
    # "6304" aparece dentro do txid — o parser não pode cortar o código ali
    code = brcode.build(key="11222333000181", name="LOJA", city="ITUMBIARA", txid="A6304B")
    assert extract.find_payloads_in_text(f"xx {code} yy") == [code]


def test_decode_qr_image():
    img = cv2.QRCodeEncoder.create().encode(FAKE)
    img = cv2.resize(img, (img.shape[1] * 6, img.shape[0] * 6), interpolation=cv2.INTER_NEAREST)
    img = cv2.copyMakeBorder(img, 24, 24, 24, 24, cv2.BORDER_CONSTANT, value=255)
    ok, buf = cv2.imencode(".png", img)
    found = extract.decode_qr_images([("qr.png", buf.tobytes())])
    assert [f.raw for f in found] == [FAKE]


def test_script_integrity():
    policy = ScriptPolicy(allowed_domains=["www.googletagmanager.com"])
    base = integrity.to_records([
        ScriptRef(src="https://loja.com.br/app.js", sha256="aaa", size=1),
        ScriptRef(src="https://www.googletagmanager.com/gtm.js", sha256="bbb", size=1, integrity_attr=None),
    ])
    now = [
        ScriptRef(src="https://loja.com.br/app.js", sha256="CHANGED", size=1),
        ScriptRef(src="https://www.googletagmanager.com/gtm.js", sha256="bbb", size=1),
        ScriptRef(src="https://cdn-jquery-pagamentos.com/min.js", sha256="ccc", size=1),
    ]
    f = integrity.compare(now, base, policy, "https://loja.com.br/checkout")
    r = rules(f)
    assert "JS-001" in r and "JS-003" in r
    js1 = next(x for x in f if x.rule_id == "JS-001")
    assert js1.evidence["host"] == "cdn-jquery-pagamentos.com"


def test_config_validation():
    with pytest.raises(ConfigError):
        from_dict({"stores": [{"name": "x", "url": "u", "expected": {"keys": ["123"]}}]})
    with pytest.raises(ConfigError):
        from_dict({"stores": []})
    cfg = from_dict({"stores": [{"name": "x", "url": "u", "expected": {"keys": ["CONTATO@Loja.com.br"]}}]})
    assert cfg.stores[0].expected.keys == ["contato@loja.com.br"]


def test_env_expansion(monkeypatch, tmp_path: Path):
    from pixguard.config import load
    monkeypatch.setenv("TG_TOKEN", "segredo123")
    p = tmp_path / "c.yaml"
    p.write_text("alerts:\n  telegram:\n    bot_token: ${TG_TOKEN}\n    chat_id: ${TG_CHAT:-42}\n"
                 "stores:\n  - name: a\n    url: u\n    expected:\n      keys: ['11222333000181']\n")
    cfg = load(p)
    assert cfg.alerts["telegram"] == {"bot_token": "segredo123", "chat_id": "42"}
