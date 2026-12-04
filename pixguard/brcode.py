"""Parser e validador de BR Code (padrão EMV® QRCPS-MPM usado pelo Pix).

Referência: Manual de Padrões para Iniciação do Pix — Banco Central do Brasil.

O BR Code é uma sequência TLV (ID de 2 dígitos + tamanho de 2 dígitos + valor),
terminada pelo campo 63 com um CRC16-CCITT (polinômio 0x1021, valor inicial 0xFFFF)
calculado sobre todo o conteúdo anterior, incluindo os caracteres "6304".
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field

PIX_GUI = "br.gov.bcb.pix"

# Campos raiz relevantes
ID_PAYLOAD_FORMAT = "00"
ID_POINT_OF_INITIATION = "01"
ID_MCC = "52"
ID_CURRENCY = "53"
ID_AMOUNT = "54"
ID_COUNTRY = "58"
ID_MERCHANT_NAME = "59"
ID_MERCHANT_CITY = "60"
ID_POSTAL_CODE = "61"
ID_ADDITIONAL_DATA = "62"
ID_CRC = "63"

# Subcampos do Merchant Account Information (26..51) para Pix
SUB_GUI = "00"
SUB_KEY = "01"
SUB_INFO = "02"
SUB_URL = "25"

# Subcampo do Additional Data Field Template (62)
SUB_TXID = "05"

MAX_PAYLOAD_LEN = 512  # o padrão limita o BR Code; usado como defesa contra entradas abusivas


class BRCodeError(ValueError):
    """Payload malformado (estrutura TLV inválida)."""


def crc16_ccitt(data: str) -> str:
    """CRC16-CCITT-FALSE em hexadecimal maiúsculo de 4 dígitos."""
    crc = 0xFFFF
    for byte in data.encode("utf-8"):
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if (crc & 0x8000) else (crc << 1)
            crc &= 0xFFFF
    return f"{crc:04X}"


def parse_tlv(data: str) -> dict[str, str]:
    """Converte uma sequência TLV em dicionário {id: valor}. Levanta BRCodeError se malformada."""
    out: dict[str, str] = {}
    i = 0
    n = len(data)
    while i < n:
        if i + 4 > n:
            raise BRCodeError(f"TLV truncado na posição {i}")
        tag = data[i : i + 2]
        size_raw = data[i + 2 : i + 4]
        if not (tag.isdigit() and size_raw.isdigit()):
            raise BRCodeError(f"ID/tamanho não numérico na posição {i}: {tag!r}{size_raw!r}")
        size = int(size_raw)
        start = i + 4
        end = start + size
        if end > n:
            raise BRCodeError(f"Campo {tag} declara {size} caracteres, mas o payload acaba antes")
        if tag in out:
            raise BRCodeError(f"Campo {tag} duplicado")
        out[tag] = data[start:end]
        i = end
    return out


def build_tlv(tag: str, value: str) -> str:
    if len(value) > 99:
        raise ValueError(f"Valor do campo {tag} excede 99 caracteres")
    return f"{tag}{len(value):02d}{value}"


# ---------------------------------------------------------------- chaves Pix


def _only_digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def is_valid_cpf(cpf: str) -> bool:
    d = _only_digits(cpf)
    if len(d) != 11 or d == d[0] * 11:
        return False
    for pos in (9, 10):
        total = sum(int(d[i]) * ((pos + 1) - i) for i in range(pos))
        check = (total * 10) % 11 % 10
        if check != int(d[pos]):
            return False
    return True


def is_valid_cnpj(cnpj: str) -> bool:
    """Valida CNPJ numérico e o novo CNPJ alfanumérico (Receita Federal, a partir de jul/2026)."""
    c = re.sub(r"[.\-/\s]", "", cnpj).upper()
    if not re.fullmatch(r"[0-9A-Z]{12}[0-9]{2}", c) or c == c[0] * 14:
        return False
    values = [ord(ch) - 48 for ch in c]  # '0'..'9' -> 0..9, 'A'..'Z' -> 17..42
    w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    w2 = [6] + w1
    for weights, pos in ((w1, 12), (w2, 13)):
        total = sum(v * w for v, w in zip(values[:pos], weights))
        rest = total % 11
        check = 0 if rest < 2 else 11 - rest
        if check != values[pos]:
            return False
    return True


_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_PHONE_RE = re.compile(r"^\+55\d{10,11}$")


def classify_pix_key(key: str) -> str:
    """Retorna o tipo da chave: cpf, cnpj, phone, email, evp ou unknown."""
    k = key.strip()
    if _PHONE_RE.match(k):
        return "phone"
    if _EMAIL_RE.match(k) and len(k) <= 77:
        return "email"
    try:
        if str(uuid.UUID(k)) == k.lower():
            return "evp"
    except ValueError:
        pass
    if re.fullmatch(r"\d{11}", k) and is_valid_cpf(k):
        return "cpf"
    if re.fullmatch(r"[0-9A-Za-z]{12}\d{2}", k) and is_valid_cnpj(k):
        return "cnpj"
    return "unknown"


def normalize_key(key: str) -> str:
    k = key.strip()
    kind = classify_pix_key(k)
    if kind in ("email", "evp"):
        return k.lower()
    if kind == "cnpj":
        return k.upper()
    return k


# ---------------------------------------------------------------- modelo


@dataclass
class PixPayload:
    raw: str
    fields: dict[str, str]
    crc_declared: str | None
    crc_computed: str | None
    pix_key: str | None = None
    pix_key_type: str | None = None
    location_url: str | None = None
    info: str | None = None
    merchant_name: str | None = None
    merchant_city: str | None = None
    postal_code: str | None = None
    amount: str | None = None
    txid: str | None = None
    currency: str | None = None
    country: str | None = None
    is_dynamic: bool = False
    warnings: list[str] = field(default_factory=list)

    @property
    def crc_ok(self) -> bool:
        return bool(self.crc_declared) and self.crc_declared == self.crc_computed

    def to_dict(self) -> dict:
        return {
            "pix_key": self.pix_key,
            "pix_key_type": self.pix_key_type,
            "location_url": self.location_url,
            "is_dynamic": self.is_dynamic,
            "merchant_name": self.merchant_name,
            "merchant_city": self.merchant_city,
            "postal_code": self.postal_code,
            "amount": self.amount,
            "txid": self.txid,
            "info": self.info,
            "currency": self.currency,
            "country": self.country,
            "crc_ok": self.crc_ok,
            "crc_declared": self.crc_declared,
            "crc_computed": self.crc_computed,
            "warnings": list(self.warnings),
            "raw": self.raw,
        }


def parse(payload: str) -> PixPayload:
    """Decodifica um Pix Copia e Cola / conteúdo de QR Code Pix.

    Levanta BRCodeError se a estrutura TLV for inválida ou não houver conta Pix.
    Problemas não-estruturais (CRC errado, chave mal formada) viram `warnings`.
    """
    raw = payload.strip()
    if len(raw) > MAX_PAYLOAD_LEN:
        raise BRCodeError(f"Payload com {len(raw)} caracteres excede o limite de {MAX_PAYLOAD_LEN}")
    if not raw.startswith("000201"):
        raise BRCodeError("Payload não começa com '000201' (Payload Format Indicator)")

    fields = parse_tlv(raw)

    crc_declared = fields.get(ID_CRC)
    crc_computed = None
    idx = raw.rfind("6304")
    if crc_declared is not None and idx != -1 and idx + 8 == len(raw):
        crc_computed = crc16_ccitt(raw[: idx + 4])

    p = PixPayload(raw=raw, fields=fields, crc_declared=crc_declared, crc_computed=crc_computed)

    if crc_declared is None:
        p.warnings.append("Campo 63 (CRC) ausente")
    elif not raw.endswith(ID_CRC + "04" + crc_declared):
        p.warnings.append("Campo 63 (CRC) não é o último campo")
    elif not p.crc_ok:
        p.warnings.append(f"CRC inválido: declarado {crc_declared}, calculado {crc_computed}")

    # Merchant Account Information com GUI do Pix
    for tag in sorted(fields):
        if "26" <= tag <= "51":
            try:
                sub = parse_tlv(fields[tag])
            except BRCodeError as e:
                p.warnings.append(f"Template {tag} malformado: {e}")
                continue
            if sub.get(SUB_GUI, "").lower() == PIX_GUI:
                p.pix_key = sub.get(SUB_KEY)
                p.info = sub.get(SUB_INFO)
                url = sub.get(SUB_URL)
                if url:
                    p.location_url = url if url.startswith("http") else f"https://{url}"
                break

    if p.pix_key is None and p.location_url is None:
        raise BRCodeError("Nenhuma conta Pix (GUI br.gov.bcb.pix) encontrada no payload")

    p.is_dynamic = p.location_url is not None
    if p.pix_key:
        p.pix_key_type = classify_pix_key(p.pix_key)
        if p.pix_key_type == "unknown":
            p.warnings.append(f"Chave Pix com formato não reconhecido: {p.pix_key!r}")

    p.merchant_name = fields.get(ID_MERCHANT_NAME)
    p.merchant_city = fields.get(ID_MERCHANT_CITY)
    p.postal_code = fields.get(ID_POSTAL_CODE)
    p.amount = fields.get(ID_AMOUNT)
    p.currency = fields.get(ID_CURRENCY)
    p.country = fields.get(ID_COUNTRY)

    if ID_ADDITIONAL_DATA in fields:
        try:
            add = parse_tlv(fields[ID_ADDITIONAL_DATA])
            p.txid = add.get(SUB_TXID)
        except BRCodeError as e:
            p.warnings.append(f"Campo 62 malformado: {e}")

    if p.currency and p.currency != "986":
        p.warnings.append(f"Moeda diferente de BRL (986): {p.currency}")
    if p.country and p.country != "BR":
        p.warnings.append(f"País diferente de BR: {p.country}")

    return p


def build(
    key: str | None = None,
    name: str = "",
    city: str = "",
    amount: str | None = None,
    txid: str = "***",
    location_url: str | None = None,
    info: str | None = None,
) -> str:
    """Gera um BR Code válido (útil para testes, demonstração e cadastro de referência)."""
    mai = build_tlv(SUB_GUI, PIX_GUI)
    if key:
        mai += build_tlv(SUB_KEY, key)
    if info:
        mai += build_tlv(SUB_INFO, info)
    if location_url:
        mai += build_tlv(SUB_URL, location_url.removeprefix("https://"))
    body = build_tlv(ID_PAYLOAD_FORMAT, "01")
    if location_url:
        body += build_tlv(ID_POINT_OF_INITIATION, "12")
    body += build_tlv("26", mai)
    body += build_tlv(ID_MCC, "0000")
    body += build_tlv(ID_CURRENCY, "986")
    if amount:
        body += build_tlv(ID_AMOUNT, amount)
    body += build_tlv(ID_COUNTRY, "BR")
    body += build_tlv(ID_MERCHANT_NAME, name[:25])
    body += build_tlv(ID_MERCHANT_CITY, city[:15])
    body += build_tlv(ID_ADDITIONAL_DATA, build_tlv(SUB_TXID, txid))
    body += ID_CRC + "04"
    return body + crc16_ccitt(body)
