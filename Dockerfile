# Dockerfile - secscan (non-root, multi-stage)

# --- Stage 1: Builder ---
FROM python:3.12-slim AS builder

# Installer uv
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

# Définir le répertoire de travail
WORKDIR /app

# Copier les fichiers de config
COPY pyproject.toml uv.lock* ./

# Installer les dépendances (avec cache)
RUN uv sync --frozen --no-install-project --no-dev

# Copier le code source
COPY src/ ./src/
COPY README.md LICENSE NOTICE ./

# Installer le projet
RUN uv sync --frozen --no-dev

# --- Stage 2: Runtime ---
FROM python:3.12-slim AS runtime

# Créer utilisateur non-root
RUN groupadd -r secscan && useradd -r -g secscan -d /app -s /bin/bash secscan

WORKDIR /app

# Copier depuis builder
COPY --from=builder --chown=secscan:secscan /app/.venv ./.venv
COPY --from=builder --chown=secscan:secscan /app/src ./src
COPY --from=builder --chown=secscan:secscan /app/README.md /app/LICENSE /app/NOTICE ./

# Variables d'environnement
ENV PATH="/app/.venv/bin:$PATH"
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# Passer à l'utilisateur non-root
USER secscan

# Point d'entrée
ENTRYPOINT ["secscan"]
CMD ["--help"]