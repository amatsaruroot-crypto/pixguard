FROM mcr.microsoft.com/playwright/python:v1.49.0-noble

LABEL org.opencontainers.image.title="PixGuard" \
      org.opencontainers.image.authors="Mr. Robot (Pedro Reis)" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY pixguard ./pixguard
RUN pip install --no-cache-dir . && playwright install chromium

# roda como usuário sem privilégios
RUN useradd -m pixguard && mkdir -p /app/data && chown -R pixguard /app
USER pixguard

ENV PYTHONUNBUFFERED=1
CMD ["pixguard", "monitor", "-c", "/app/pixguard.yaml"]
