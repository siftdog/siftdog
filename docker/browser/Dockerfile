# Chromium for Siftdog's JavaScript rendering (BROWSER_URL=http://browser:9222; see render.py).
#
# It has no way out to the web. Siftdog intercepts every request a page makes and fetches it
# itself, with its usual checks, and Chromium runs with flags that leave it no DNS, a proxy that
# leads nowhere (loopback addresses included) and no WebRTC UDP: Siftdog reads the command line
# and won't use a browser started without them (render.py's LOCKDOWN_FLAGS, which
# tests/test_render.py keeps in step with this file). The Compose files also put this container
# on a network that reaches only the API.

# Playwright only downloads its build of Chromium's headless shell. Match the version to the
# Python package in the API image (pyproject.toml's browser extra) to keep the DevTools protocol
# versions close.
FROM python:3.12-slim AS download
ARG PLAYWRIGHT_VERSION=1.66.1
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/browsers
# libatomic1: Playwright's Node, which does the download, needs it on arm64.
RUN apt-get update && apt-get install --yes --no-install-recommends libatomic1 \
    && pip install --no-cache-dir "playwright==${PLAYWRIGHT_VERSION}" \
    && playwright install --only-shell chromium \
    && mv "$(dirname "$(find /opt/browsers -type f -name chrome-headless-shell | head -n 1)")" \
        /opt/chromium

FROM debian:trixie-slim
# The libraries the headless shell links to, one font (text is read, never drawn), and socat
# for forward-devtools. libgbm1 requires Mesa's GPU drivers and LLVM (150 MB), which are loaded
# only for a GPU: there is none here, and headless Chromium draws with its own SwiftShader.
RUN apt-get update && apt-get install --yes --no-install-recommends \
        socat libasound2t64 libatk1.0-0t64 libatk-bridge2.0-0t64 libatspi2.0-0t64 libcups2t64 \
        libdbus-1-3 libdrm2 libexpat1 libgbm1 libglib2.0-0t64 libnspr4 libnss3 libpango-1.0-0 \
        libcairo2 libx11-6 libxcb1 libxcomposite1 libxdamage1 libxext6 libxfixes3 libxi6 \
        libxkbcommon0 libxrandr2 libxrender1 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/* \
    && dpkg --remove --force-depends mesa-libgallium libllvm19 libz3-4
COPY --from=download /opt/chromium /opt/chromium
COPY forward-devtools /usr/local/bin/forward-devtools

# Not root, like the API. Chromium's own sandbox needs privileges Docker doesn't give a container
# by default (user namespaces), hence --no-sandbox: this container holds no secrets, and its only
# network reaches the API.
RUN useradd --system --uid 10002 --no-create-home browser \
    && /opt/chromium/chrome-headless-shell --version
USER browser

EXPOSE 9222
ENTRYPOINT ["forward-devtools"]
CMD ["/opt/chromium/chrome-headless-shell", "--remote-debugging-port=9221", \
    "--enable-automation", \
    "--host-resolver-rules=MAP * ~NOTFOUND", \
    "--proxy-server=http://127.0.0.1:9", \
    "--proxy-bypass-list=<-loopback>", \
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", \
    "--webrtc-ip-handling-policy=disable_non_proxied_udp", \
    "--dns-prefetch-disable", \
    "--no-sandbox", "--disable-dev-shm-usage", "--user-data-dir=/tmp/chromium", \
    "--disable-background-networking", "--disable-component-update", "--disable-sync", \
    "--no-first-run", "about:blank"]
