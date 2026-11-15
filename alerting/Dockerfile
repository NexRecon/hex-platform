# Alerter - rules over what the pipeline stored, written to ti-alerts.
# Build from project root:
#   docker build -t osint-alerter -f alerting/Dockerfile .
# Compose builds it automatically when the image is missing.
# Pinned by digest, so a rebuild is the same image; the CI `images` job says when to move it.
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
# shortcut: zlib1g CVE-2026-76844/-85091 fix (deb13u1) not in the base yet; drop when a newer digest has it
RUN apt-get update && apt-get install -y --no-install-recommends --only-upgrade zlib1g \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY alerting/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home --uid 10003 alerter
# the store names only; not the rest of the ingestion package
RUN mkdir -p /app/ingestion && touch /app/ingestion/__init__.py
COPY ingestion/datamode.py /app/ingestion/
COPY alerting/__init__.py alerting/alerter.py alerting/notify.py alerting/report.py /app/alerting/
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
USER alerter
CMD ["python", "-m", "alerting.alerter"]
