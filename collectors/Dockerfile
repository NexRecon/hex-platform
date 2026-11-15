# Collection layer image - the framework and every connector.
# Build from project root:
#   docker build -t osint-collectors -f collectors/Dockerfile .
# Compose builds it automatically when the image is missing.
# Pinned by digest, so a rebuild is the same image; the CI `images` job says when to move it.
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
# shortcut: zlib1g CVE-2026-76844/-85091 fix (deb13u1) not in the base yet; drop when a newer digest has it
RUN apt-get update && apt-get install -y --no-install-recommends --only-upgrade zlib1g \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY collectors/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home --uid 10001 collector \
    && mkdir -p /var/spool/ingest && chown collector /var/spool/ingest
COPY ingestion/ /app/ingestion/
COPY collectors/ /app/collectors/
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
USER collector
CMD ["python", "-m", "collectors.framework.runner"]
