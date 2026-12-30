FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE COPYRIGHT ./
COPY src ./src
# A longer timeout than pip's 15 seconds, so one stalled download does not fail the build.
RUN pip install --no-cache-dir --default-timeout=120 --retries=10 . \
    && useradd --create-home --uid 10001 app \
    && mkdir /data && chown app /data

USER app
ENV TGCLI_WEB_DATA=/data PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8080
# 0.0.0.0 is inside the container. Publish the port to 127.0.0.1 only (see the README).
CMD ["tgcli-web", "serve", "--host", "0.0.0.0", "--port", "8080"]
