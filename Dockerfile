FROM python:3.12-slim

RUN useradd --create-home --uid 10001 watchpost \
 && mkdir /data && chown watchpost /data
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[server]"

ENV WATCHPOST_DATA_DIR=/data \
    WATCHPOST_HOST=0.0.0.0
VOLUME /data
USER watchpost
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz').status==200 else 1)"
CMD ["watchpost", "server", "run"]
