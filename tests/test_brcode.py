import pytest

from pixguard import brcode

# Exemplo oficial do Manual de Padrões para Iniciação do Pix (BCB)
BCB_SAMPLE = ("00020126580014br.gov.bcb.pix0136123e4567-e12b-12d1-a456-426655440000"
              "5204000053039865802BR5913Fulano de Tal6008BRASILIA62070503***63041D3D")


def test_crc_matches_bcb_sample():
    assert brcode.crc16_ccitt(BCB_SAMPLE[:-4]) == "1D3D"


def test_parse_bcb_sample():
    p = brcode.parse(BCB_SAMPLE)
    assert p.crc_ok
    assert p.pix_key == "123e4567-e12b-12d1-a456-426655440000"
    assert p.pix_key_type == "evp"
    assert p.merchant_name == "Fulano de Tal"
    assert p.merchant_city == "BRASILIA"
    assert p.txid == "***"
    assert not p.is_dynamic


def test_build_roundtrip():
    code = brcode.build(key="11222333000181", name="PADARIA", city="ITUMBIARA", amount="10.50", txid="ABC")
    p = brcode.parse(code)
    assert p.crc_ok and p.pix_key_type == "cnpj" and p.amount == "10.50" and p.txid == "ABC"


def test_dynamic_payload():
    code = brcode.build(name="LOJA", city="GOIANIA", location_url="https://pix.banco.com.br/qr/v2/abc123")
    p = brcode.parse(code)
    assert p.is_dynamic and p.location_url == "https://pix.banco.com.br/qr/v2/abc123" and p.pix_key is None


def test_tampered_crc_detected():
    code = brcode.build(key="11222333000181", name="PADARIA", city="ITUMBIARA")
    tampered = code.replace("PADARIA", "PADARIX")
    p = brcode.parse(tampered)
    assert not p.crc_ok
    assert any("CRC" in w for w in p.warnings)


@pytest.mark.parametrize("bad", [
    "",
    "hello",
    "000201" + "26990014br.gov.bcb.pix",          # tamanho declarado maior que o conteúdo
    "0002010102125204000053039865802BR6304ABCD",  # sem conta Pix
    "0002010" * 100,                               # grande demais
])
def test_malformed_raises(bad):
    with pytest.raises(brcode.BRCodeError):
        brcode.parse(bad)


@pytest.mark.parametrize("key,kind", [
    ("52998224725", "cpf"),
    ("11222333000181", "cnpj"),
    ("12ABC34501DE35", "cnpj"),          # CNPJ alfanumérico (Receita, 2026)
    ("+5564981318012", "phone"),
    ("contato@loja.com.br", "email"),
    ("123e4567-e12b-12d1-a456-426655440000", "evp"),
    ("12345678900", "unknown"),         # CPF com dígito errado
    ("11111111111", "unknown"),
])
def test_classify_keys(key, kind):
    assert brcode.classify_pix_key(key) == kind
