# syntax=docker/dockerfile:1.7

# Optional build context for local multi-repo development (`--build-context plat5=../plat5`).
# In standalone CI/release builds (without --build-context plat5=...), this stays an empty stage.
FROM scratch AS plat5

FROM golang:1.25-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437 AS builder

WORKDIR /src/operator

COPY --from=plat5 / /src/plat5/
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=linux go build -trimpath \
      -ldflags="-s -w -X github.com/plat5dev/operator/internal/telemetry.Version=${VERSION}" \
      -o /out/operator ./cmd/operator && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath \
      -ldflags="-s -w -X github.com/plat5dev/operator/internal/telemetry.Version=${VERSION}" \
      -o /out/operator-audit ./cmd/operator-audit

# ======================================================================
# Shared distroless runtime base (UID 65532)
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS base

ARG VERSION=dev
ARG REVISION=unknown
ARG SOURCE=https://github.com/plat5dev/operator

LABEL org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT"

# The operator audit log store: ghcr.io/plat5dev/operator-audit. Contract: docs/reference/api/operator-audit.md.
FROM base AS operator-audit

LABEL org.opencontainers.image.title="operator-audit" \
      org.opencontainers.image.description="Plat5 operator audit log"

COPY --from=builder /out/operator-audit /usr/local/bin/operator-audit

ENV PORT=5005
ENV INTERNAL_PORT=8005
EXPOSE 5005 8005
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/operator-audit"]
CMD ["serve"]

# The gateway: ghcr.io/plat5dev/operator. Last, so it is the default target.
FROM base AS prod

LABEL org.opencontainers.image.title="operator" \
      org.opencontainers.image.description="Plat5 headless operator gateway"

COPY --from=builder /out/operator /usr/local/bin/operator
COPY operator.yml /operator.yml

ENV PORT=5004
ENV INTERNAL_PORT=8004
ENV CONFIG_FILE=/operator.yml
EXPOSE 5004 8004
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/operator"]
