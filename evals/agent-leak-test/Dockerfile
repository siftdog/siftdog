# One image for the agent and for Siftdog, so the two setups differ only in networks and web tools.
FROM python:3.12
ARG SIFTDOG_VERSION
RUN pip install --no-cache-dir "siftdog[detector]==${SIFTDOG_VERSION}" markdownify
RUN mkdir /data /work
