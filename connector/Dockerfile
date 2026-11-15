# syntax=docker/dockerfile:1
# OpenCTI connector for the OSINT pipeline.
# Build from project root:
#   docker build -t osint-connector -f connector/Dockerfile .
#
# NOTE: this image installs nothing through apt, on purpose.
#   - No compiler: every pycti dependency ships a manylinux wheel for cp312.
#   - No libmagic: see compat/magic.py for why, and what replaces it.
# The only network this build needs is PyPI.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="osint-connector" \
      org.opencontainers.image.description="Converts processed pipeline events into STIX 2.1 and imports them into OpenCTI"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/compat

WORKDIR /app

# Retries and a long timeout because this is pulled over a home connection.
COPY connector/requirements.txt /app/requirements.txt
COPY build-wheels /wheels
ARG OFFLINE_BUILD=0
RUN if [ "$OFFLINE_BUILD" = "1" ]; then pip install --no-index --find-links=/wheels --no-cache-dir -r /app/requirements.txt; else pip install --no-cache-dir --retries 10 --timeout 60 -r /app/requirements.txt; fi

# /app/compat comes before site-packages on PYTHONPATH, so compat/magic.py wins
# over the real python-magic. Drop it when the image genuinely has libmagic, so
# this shim never displaces a working library.
COPY connector/compat /app/compat
RUN python -c "import ctypes.util, sys; sys.exit(0 if ctypes.util.find_library('magic') else 1)" \
    && rm -f /app/compat/magic.py \
    && echo "libmagic found: using the real python-magic" \
    || echo "libmagic absent: using the puremagic-backed shim in /app/compat"

COPY connector/app /app/app
COPY connector/tools /app/tools
COPY connector/tests /app/tests

RUN useradd --create-home --uid 10002 connector && chown -R connector:connector /app
USER connector

# Importing pycti is what breaks when a system library is missing, so check
# that rather than a trivial import.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import pycti, app.stix_mapper" || exit 1

CMD ["python", "-m", "app.main"]
