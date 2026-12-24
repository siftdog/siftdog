FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
# With Playwright, which drives the Chromium in the Compose files' browser service (BROWSER_URL;
# see render.py): the version docker/browser/Dockerfile downloads Chromium with, so the two
# speak the same DevTools protocol. Its Node needs libatomic1 on arm64.
ARG PLAYWRIGHT_VERSION=1.66.1
RUN apt-get update && apt-get install --yes --no-install-recommends libatomic1 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir ".[browser]" "playwright==${PLAYWRIGHT_VERSION}"

# Keys made with `siftdog keys create <agent-name>` (`docker exec <container> siftdog keys ...`)
# are kept here, as hashes; until one exists, every request is refused (see keys.py). Mount a
# volume at /data to keep them across containers.
ENV KEY_STORE=/data/keys.json
# Signs the audit log; made at first start (see signing.py).
ENV AUDIT_SIGNING_KEY=/data/audit-signing-key.pem
# Not root: a bug in a parser that reads web pages shouldn't hand out more than this.
RUN useradd --system --uid 10001 --no-create-home siftdog \
    && install -d -o siftdog -g siftdog -m 700 /data
USER siftdog

EXPOSE 8000
CMD ["siftdog", "--host", "0.0.0.0", "--port", "8000"]
