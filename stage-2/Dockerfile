# Standard-library Python only: nothing to install, so the image builds and runs
# with no outbound network at run time.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8080 \
    DATA_DIR=/data

WORKDIR /srv

COPY app ./app

RUN mkdir -p /data && useradd --create-home --uid 10001 exposure \
    && chown -R exposure:exposure /data /srv
USER exposure

VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=12 \
    CMD python -c "import os,urllib.request,sys; \
sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8080')+'/health', timeout=2).status==200 else 1)"

CMD ["python", "-m", "app"]
