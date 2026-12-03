# syntax=docker/dockerfile:1.7

# ======================================================================
# Local Stage for development
FROM golang:1.25-bookworm AS local

WORKDIR /plat5/services/identity

RUN GOTOOLCHAIN=auto go install github.com/air-verse/air@v1.62.0

COPY --from=plat5 internal/svc /plat5/internal/svc
COPY go.mod go.sum ./
RUN go mod download

COPY . .

CMD ["air", "-c", ".air.toml"]

# ======================================================================
# Builder Stage
FROM golang:1.25-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437 AS builder

WORKDIR /plat5/services/identity

COPY --from=plat5 internal/svc /plat5/internal/svc
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.Version=${VERSION}" \
    -o /out/identity ./

# ======================================================================
# Prod Stage (distroless static nonroot, UID 65532)
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS prod

ARG VERSION=dev
ARG REVISION=unknown
ARG SOURCE=https://github.com/plat5dev/plat5

LABEL org.opencontainers.image.title="identity" \
      org.opencontainers.image.description="Plat5 identity service" \
      org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/identity /usr/local/bin/identity

USER 65532:65532

EXPOSE 3000 3001

ENTRYPOINT ["/usr/local/bin/identity"]
CMD ["serve"]
