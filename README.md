<div align="center">

# 🛡️ PixGuard

**Detecta QR Code Pix e Pix Copia e Cola adulterados por malware em lojas online.**

[![CI](https://github.com/amatsaruroot-crypto/pixguard/actions/workflows/ci.yml/badge.svg)](https://github.com/amatsaruroot-crypto/pixguard/actions)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-green)
![Feito no Brasil](https://img.shields.io/badge/feito%20no-Brasil%20🇧🇷-009c3b)

*Desenvolvido por **Mr. Robot** (Pedro Reis)*

</div>

---

## 🚨 O problema

Em setembro de 2026 foi descoberto no Brasil um golpe em que um **malware injetado no site da loja troca o QR Code do Pix e o código Copia e Cola** na página de pagamento. A página parece normal, o cliente paga, mas o dinheiro vai para a conta do criminoso. O lojista só vê "carrinho abandonado". O caso foi confirmado em dezenas de lojas virtuais.

O consumidor tem pouca chance de perceber, e **o lojista não tem nenhum alarme**. O PixGuard é esse alarme.

## ✨ O que o PixGuard faz

| | |
|---|---|
| 🔍 **Abre o checkout como um cliente real** | Usa um navegador de verdade (Chromium headless), executa o JavaScript da página e, se preciso, clica até a tela do Pix. |
| 🧾 **Decodifica todo Pix que aparece** | Lê o **Copia e Cola** (texto, inputs, atributos, JSON) e o **QR Code** (imagens, data-URI e a própria captura de tela da página). |
| ✅ **Compara com os dados reais da loja** | Chave Pix, nome do recebedor, cidade e, para Pix dinâmico, o domínio do banco/PSP. |
| 🔐 **Valida Pix dinâmico de verdade** | Consulta a URL da cobrança, **verifica a assinatura JWS** com a chave pública do PSP (`jku`) e confere a chave Pix real. |
| 🧬 **Vigia os scripts do checkout** | Cria uma linha de base (hash SHA-256) e avisa sobre script novo, alterado ou vindo de domínio desconhecido, muitas vezes **antes** do Pix ser trocado. |
| 📣 **Alerta na hora** | Telegram, e-mail ou webhook (Discord/Slack), sem repetir o mesmo alerta a cada ciclo. |
| 📄 **Relatório profissional** | HTML (com captura da tela) e JSON para cada verificação, prontos para mandar ao cliente ou anexar num B.O. |

## 🧠 Como funciona

```mermaid
flowchart LR
    A[Agendador<br/>monitor / cron] --> B[Navegador headless<br/>abre o checkout]
    B --> C[Extrai Pix<br/>texto + QR Code + screenshot]
    B --> D[Inventário de scripts<br/>SHA-256]
    C --> E{Regras PIX-*}
    D --> F{Regras JS-*<br/>vs. linha de base}
    C -->|Pix dinâmico| G[Consulta PSP<br/>valida assinatura JWS]
    G --> E
    E --> H[Achados + severidade]
    F --> H
    H --> I[(SQLite<br/>histórico)]
    H --> J[Relatório HTML/JSON]
    H -->|≥ severidade mínima| K[🚨 Telegram / E-mail / Webhook]
```

## 📦 Instalação

```bash
git clone https://github.com/amatsaruroot-crypto/pixguard.git
cd pixguard
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e .
playwright install chromium                            # navegador usado nas verificações
```

## ⚡ Uso rápido

**1. Descobrir para quem vai um Pix** (útil até para você conferir um Pix suspeito no WhatsApp):

```bash
pixguard decode "00020126360014br.gov.bcb.pix0114112223330001815204..."
pixguard decode --image print-do-qrcode.png
```

**2. Verificar uma página agora, sem configurar nada:**

```bash
pixguard scan https://www.minhaloja.com.br/pedido/123/pix \
    --key 11222333000181 --name "MINHA LOJA LTDA" --report relatorios/
```

**3. Ver o PixGuard pegando um ataque (demonstração local):**

```bash
python examples/make_demo.py
pixguard check -c examples/demo/pixguard.demo.yaml
```

Saída:

```
  Empório do Pão (segura)  →   OK
  • Pix estático [text] → 11222333000181 | EMPORIO DO PAO LTDA | CRC ok
  ✔ Nenhum problema encontrado.

  Empório do Pão (invadida)  →   COMPROMETIDO
  • Pix estático [text] → ***.982.247-** | LOJA OFICIAL PAGAMENTOS | CRC ok
  [CRÍTICA] PIX-001 Chave Pix diferente da cadastrada
  [ALTA   ] PIX-002 Nome do recebedor diferente do esperado
```

## 🛠️ Monitoramento contínuo

```bash
pixguard init                       # cria pixguard.yaml de exemplo
nano pixguard.yaml                  # coloque URL, chaves Pix e nome da loja
export PIXGUARD_TELEGRAM_TOKEN=...  # segredos ficam em variáveis de ambiente
export PIXGUARD_TELEGRAM_CHAT=...
pixguard test-alert                 # confirma que o alerta chega no seu celular
pixguard monitor                    # roda 24/7 (Ctrl+C para parar)
```

Outros comandos:

| Comando | Para que serve |
|---|---|
| `pixguard check` | Uma verificação e sai. Código de saída `2` se houver achado grave (ideal para **cron**). |
| `pixguard baseline` | Aprova os scripts atuais como confiáveis (use depois de um deploy legítimo). |
| `pixguard history` | Histórico das últimas verificações. |
| `pixguard test-alert` | Envia um alerta de teste para todos os canais. |

### Configuração (`pixguard.yaml`)

```yaml
settings:
  interval_minutes: 10
  mode: browser               # browser (recomendado) | static
  min_alert_severity: HIGH
alerts:
  telegram:
    bot_token: ${PIXGUARD_TELEGRAM_TOKEN}
    chat_id: ${PIXGUARD_TELEGRAM_CHAT}
stores:
  - name: Minha Loja
    url: https://www.minhaloja.com.br/checkout/pix-exemplo
    steps:                    # opcional: como chegar até a tela do Pix
      - click: "#pagar-com-pix"
      - wait_for: "img.qrcode"
    expected:
      keys: ["11222333000181"]              # chaves AUTORIZADAS
      merchant_names: ["MINHA LOJA LTDA"]
      cities: ["ITUMBIARA"]
      allowed_psp_domains: []               # Pix dinâmico: ex. [pix.santander.com.br]
    scripts:
      allowed_domains: [www.googletagmanager.com]
```

> 💡 **Dica para lojas reais:** crie no painel da loja um **pedido de teste fixo** (ex.: produto de R$ 0,01 escondido) e aponte o PixGuard para a página de pagamento dele.

### Rodando 24/7

<details><summary><b>Docker</b></summary>

```bash
docker build -t pixguard .
docker run -d --name pixguard --restart unless-stopped \
  -v $PWD/pixguard.yaml:/app/pixguard.yaml -v $PWD/data:/app/data \
  -e PIXGUARD_TELEGRAM_TOKEN -e PIXGUARD_TELEGRAM_CHAT pixguard
```
</details>

<details><summary><b>cron (Linux)</b></summary>

```cron
*/10 * * * * cd /opt/pixguard && .venv/bin/pixguard check --no-report >> pixguard.log 2>&1
```
</details>

<details><summary><b>systemd</b></summary>

Veja [`deploy/pixguard.service`](deploy/pixguard.service).
</details>

## 📋 Regras de detecção

| ID | Severidade | O que significa |
|---|---|---|
| **PIX-001** | 🔴 Crítica | A chave Pix exibida não é uma das chaves autorizadas da loja |
| **PIX-002** | 🟠 Alta | O nome do recebedor no BR Code não é o da loja |
| **PIX-003** | 🔴 Crítica | Pix dinâmico consultando um domínio que não é de PSP autorizado |
| **PIX-004** | 🟡 Média | CRC do BR Code inválido (código editado depois de gerado) |
| **PIX-005** | 🟠 Alta | QR Code e Copia e Cola da mesma página apontam para destinos diferentes |
| **PIX-006** | 🟡 Média | Nenhum Pix encontrado na página |
| **PIX-007** | 🟢 Baixa | Cidade do recebedor diferente |
| **PIX-008** | 🟠 Alta | Pix dinâmico com assinatura JWS inválida ou dados inconsistentes |
| **PIX-009** | 🟡 Média | BR Code malformado |
| **JS-001** | 🟠 Alta | Checkout carregando JavaScript de domínio desconhecido |
| **JS-002** | 🟡 Média | Script externo novo desde a linha de base |
| **JS-003** | 🟡/🟠 | Conteúdo de script alterado desde a linha de base |
| **JS-004** | 🟢 Baixa | Script inline novo |
| **JS-005** | ℹ️ Info | Script de terceiro sem Subresource Integrity (SRI) |

## 🔒 Decisões de segurança do próprio PixGuard

- **Segredos fora do arquivo**: tokens e senhas via `${VARIAVEL_DE_AMBIENTE}`.
- **Não conversa com o atacante**: a URL de um Pix dinâmico só é consultada se o domínio estiver na lista de PSPs autorizados.
- **Limites defensivos**: tamanho máximo de payload (512), de página (5 MB) e de imagem (8 MB), além de timeouts em toda requisição.
- **Privacidade**: CPF e telefone aparecem mascarados no terminal e no relatório (`***.982.247-**`).
- **Somente leitura**: o PixGuard apenas visualiza a página, como um cliente. Não envia formulários de pagamento nem explora vulnerabilidades.

## ⚠️ Limitações conhecidas

- O modo `static` não executa JavaScript e **não enxerga** skimmers que trocam o Pix em tempo de execução. Use `browser`.
- Skimmers que só atacam visitantes específicos (por país, celular, horário ou cookie) podem escapar de uma verificação pontual. O monitoramento contínuo e a vigilância de scripts (`JS-*`) reduzem esse risco.
- Checkouts atrás de login ou captcha exigem configurar `steps` ou usar um pedido de teste.

## 🧪 Testes

```bash
pip install -e ".[dev]"
pytest -v
```

Inclui o exemplo oficial do Manual do Pix (CRC `1D3D`), CNPJ alfanumérico, QR Code real decodificado por visão computacional e um teste ponta a ponta com navegador detectando o skimmer da demonstração.

## 🗺️ Roadmap

- [ ] Extensão de navegador para o **consumidor** ver "esse Pix vai para FULANO" antes de pagar
- [ ] Painel web com histórico e gráficos
- [ ] Verificação a partir de múltiplas regiões/dispositivos (celular x desktop)
- [ ] Plugin para Magento, WooCommerce e Nuvemshop

## ⚖️ Uso responsável

Use o PixGuard apenas em lojas **suas** ou de **clientes que autorizaram** o monitoramento. A ferramenta é defensiva e não deve ser usada para sobrecarregar sites de terceiros.

## 👤 Autor

**Mr. Robot (Pedro Reis)**: Técnico em Segurança do Trabalho, estudante de Cibersegurança e desenvolvedor.
Se o PixGuard te ajudou, deixe uma ⭐ no repositório!

Licença [MIT](LICENSE).
