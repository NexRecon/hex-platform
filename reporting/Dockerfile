FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY reporting/requirements.txt /app/requirements.txt
COPY build-wheels /wheels
ARG OFFLINE_BUILD=0
RUN if [ "$OFFLINE_BUILD" = "1" ]; then pip install --no-index --find-links=/wheels --no-cache-dir -r requirements.txt; else pip install --no-cache-dir -r requirements.txt; fi
# Install only the CPU translation runtime pieces. Argos lists optional NLP
# toolkits such as spaCy/Stanza as package dependencies; they are not needed
# for the bundled sentence-boundary model and would pull in PyTorch.
RUN pip install --no-cache-dir --no-deps argostranslate==1.11.0 && \
    pip install --no-cache-dir ctranslate2==4.8.5 minisbd==0.9.5 sacremoses==0.1.1 sentencepiece==0.2.2
RUN useradd --create-home --uid 10002 reporter && mkdir -p /var/lib/reporting && chown reporter:reporter /var/lib/reporting
ENV HOME=/home/reporter
COPY reporting/install_translation_model.py /app/install_translation_model.py
COPY reporting/patch_argos_optional_stanza.py /app/patch_argos_optional_stanza.py
RUN python /app/patch_argos_optional_stanza.py
USER reporter
# The package and model are downloaded only while building the image. Runtime
# translation is local and never sends news text to an external service.
RUN python /app/install_translation_model.py
COPY shared/platform_common /app/platform_common
COPY collectors/leakradar /app/leakradar
COPY reporting/server.py reporting/reports.py /app/
COPY reporting/intelligence.py reporting/intelligence_pdf.py reporting/intelligence_routes.py /app/
COPY reporting/vulnerability_report.py reporting/vulnerability_routes.py reporting/vulnerability_exposure.py reporting/vulnerability_links.py /app/
COPY reporting/intelligence_workspace.py /app/
COPY reporting/news.py /app/news.py
COPY reporting/news_translation.py /app/news_translation.py
COPY reporting/news_report.py /app/news_report.py
# Shared page mechanics and the asset-centric report. Listed here
# because this Dockerfile names its files one by one: a module added
# to the source tree and not added to this list is simply absent from
# the image, and the service dies on import with the container gone
# before anyone reads the traceback.
COPY reporting/report_layout.py reporting/asset_report.py /app/
COPY reporting/verify_live.py /app/verify_live.py
# Runs here and not in the pipeline container because this is where the
# evidence key is mounted; it also needs LEAKRADAR_TOKEN, which this service
# already has for the single-event re-read in server.py.
COPY reporting/bulk_reread.py /app/bulk_reread.py
COPY geography /app/geography
COPY opencti-custom/countries.json /app/geography/countries.json
COPY reporting/templates /app/templates
COPY reporting/static /app/static
COPY reporting/fonts /app/fonts
HEALTHCHECK --interval=30s --timeout=8s --start-period=20s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/health',timeout=5)"
CMD ["gunicorn", "--bind", "0.0.0.0:8090", "--workers", "1", "--threads", "4", "--timeout", "180", "server:create_app()"]
