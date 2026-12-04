# Changelog

## [1.0.0] — 2026-12-03
### Adicionado
- Parser/validador completo de BR Code (EMV) com CRC16-CCITT, Pix estático e dinâmico.
- Validação de chaves Pix: CPF, CNPJ (incluindo o novo CNPJ alfanumérico), telefone, e-mail e chave aleatória.
- Coleta em modo navegador (Playwright) e estático, com passos configuráveis até a tela do Pix.
- Leitura de QR Code em imagens, data-URI e captura de tela (OpenCV).
- Verificação de Pix dinâmico com validação da assinatura JWS via `jku`.
- Monitor de integridade de scripts do checkout com linha de base.
- Regras PIX-001..009 e JS-001..005 com severidade.
- Alertas por Telegram, e-mail e webhook (Discord/Slack), com deduplicação.
- Relatórios HTML (com screenshot) e JSON; histórico em SQLite.
- CLI: decode, scan, check, monitor, baseline, history, test-alert, init.
- Lojas de demonstração (segura x invadida) e testes ponta a ponta.
