# Stegomalware Detection Toolkit — multi-stage Dockerfile
# Python 3.11 (proposal mandate). Datasets are NOT baked in: bind-mount
# ./datasets at runtime so we never rebuild the image to update test data
# and we never ship benign/embedded files inside a container layer.
#
# Author: Nawal Ebnetaib Mohammed (COMP1682)

# ----------------------------------------------------------------------------
# Stage 1 — builder: compile any wheels that need gcc so the runtime stage
# can stay slim.
# ----------------------------------------------------------------------------
FROM python:3.11-slim-bookworm AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential \
      libmagic1 \
      libjpeg62-turbo-dev \
      zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /wheels
COPY requirements.txt .
RUN pip wheel --wheel-dir=/wheels -r requirements.txt

# ----------------------------------------------------------------------------
# Stage 2 — runtime: no compilers, just the system libs binwalk/libmagic need
# ----------------------------------------------------------------------------
FROM python:3.11-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# System dependencies:
#   libmagic1         -> python-magic
#   libjpeg62-turbo   -> Pillow
#   binwalk           -> embedded-signature detector
#   ca-certificates   -> httpx TLS to virustotal.com
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      libmagic1 \
      libjpeg62-turbo \
      binwalk \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --system app && useradd --system --gid app --home /app app

WORKDIR /app

# Install Python deps from pre-built wheels (no compilers in this stage)
COPY --from=builder /wheels /wheels
COPY requirements.txt .
RUN pip install --no-index --find-links=/wheels -r requirements.txt \
 && rm -rf /wheels

# Copy application source. Datasets are NOT copied — they live on a bind mount.
COPY backend/ ./backend/
COPY frontend/ ./frontend/
COPY scripts/ ./scripts/
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh \
 && mkdir -p /app/datasets /app/benchmark_results \
 && chown -R app:app /app

USER app

EXPOSE 8000
ENV APP_HOST=0.0.0.0 \
    APP_PORT=8000 \
    VT_API_KEY=""

ENTRYPOINT ["/entrypoint.sh"]
