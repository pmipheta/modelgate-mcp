FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MODELGATE_DATA_DIR=/data \
    MODELGATE_DB_PATH=/data/modelgate.db \
    MODELGATE_ARTIFACT_DIR=/data/artifacts \
    MODELGATE_ARTIFACT_ROOTS=/data/artifacts \
    MODELGATE_HOST=0.0.0.0 \
    MODELGATE_PORT=8787

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin app \
    && mkdir -p /data/artifacts \
    && chown -R app:app /app /data

USER 10001:10001
EXPOSE 8787
VOLUME ["/data"]
ENTRYPOINT ["modelgate"]
CMD ["serve", "--transport", "http"]
