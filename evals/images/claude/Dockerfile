# Eval image for the claude harness: ghcr.io/dshakes/eval-claude:<CLI version>.
# Build: docker build --build-arg CLI_VERSION=2.1.280 -t ghcr.io/dshakes/eval-claude:2.1.280 evals/images/claude
# Bases are pinned by digest; bump tag and digest together.
FROM golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS go

FROM node:22-bookworm-slim@sha256:43ac6c60b8f89723f746e8a92ce91abd5017e627ce1ddfe4238355d3a30b772c
# The postinstall script links the native binary, so scripts must run (build time, pinned version).
ARG CLI_VERSION=2.1.280
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && apt-get clean && find /var/lib/apt/lists -type f -delete \
 && npm install -g "@anthropic-ai/claude-code@${CLI_VERSION}" && npm cache clean --force
COPY --from=go /usr/local/go /usr/local/go
# DockerRunner runs as 1000:1000 (the image's default node user is replaced) with
# -w /work; /work must exist and be owned by that user for docker cp.
RUN userdel -r node && useradd -m -u 1000 -s /bin/bash eval \
 && install -d -o eval -g eval /work
ENV PATH=/usr/local/go/bin:$PATH GOTOOLCHAIN=local HOME=/home/eval
USER eval
WORKDIR /work
