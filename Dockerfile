FROM python:3.12-slim

WORKDIR /app

# System deps for psycopg2, rarfile, and QR code decoding
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc g++ cmake libpq-dev unrar-free libzbar0 && \
    rm -rf /var/lib/apt/lists/*

# Unprivileged runtime user.  The workers unpack, deobfuscate and scan
# hostile phishing kits, and nothing at runtime needs root.  The UID/GID
# are fixed so named-volume ownership stays valid across rebuilds; the
# volume-init service in docker-compose.yml chowns existing volumes to it.
RUN groupadd --gid 10001 darla && \
    useradd --uid 10001 --gid darla --create-home --shell /usr/sbin/nologin darla

# A first build downloads everything at once (the browser image fetches a
# ~1 GB browser alongside these installs).  pip's default 15 s read timeout
# then makes it silently skip index pages and fail with ResolutionImpossible.
ENV PIP_DEFAULT_TIMEOUT=120

# Dependencies first, against a stub package, so editing src/ reuses this
# layer instead of reinstalling (and recompiling yara/tlsh) on every build.
COPY pyproject.toml .
RUN mkdir -p src/darla && touch src/darla/__init__.py && \
    pip install --no-cache-dir ".[tlsh,yara,qr]" && \
    rm -rf src

COPY src/ src/
COPY alembic/ alembic/
COPY alembic.ini .

RUN pip install --no-cache-dir --no-deps .

# Dirs for kit downloads, extraction, and private config (volume-mounted in
# compose).  Owned by the runtime user, so a new named volume inherits that
# ownership; the code under /app stays root-owned and read-only to it.
RUN mkdir -p /app/downloads /app/extracted /app/rules /app/private && \
    chown darla:darla /app/downloads /app/extracted /app/rules /app/private

# Numeric, so runtimes that enforce runAsNonRoot can verify it.
USER 10001:10001
