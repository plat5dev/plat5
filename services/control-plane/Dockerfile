# syntax=docker/dockerfile:1.7

# ======================================================================
# Local Stage for development
FROM golang:1.25-bookworm AS local

WORKDIR /plat5/services/control-plane

RUN GOTOOLCHAIN=auto go install github.com/air-verse/air@v1.62.0

COPY --from=plat5 go.mod go.sum /plat5/
COPY --from=plat5 schema /plat5/schema
COPY --from=plat5 pkg/config /plat5/pkg/config

COPY go.mod go.sum ./
RUN go mod download

COPY . .

CMD ["air", "-c", ".air.toml"]

# ======================================================================
# Builder Stage
FROM golang:1.25-bookworm AS builder

WORKDIR /plat5/services/control-plane

COPY --from=plat5 go.mod go.sum /plat5/
COPY --from=plat5 schema /plat5/schema
COPY --from=plat5 pkg/config /plat5/pkg/config

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/server ./

# ======================================================================
# Prod Stage
FROM debian:bookworm-slim AS prod

ARG VERSION=dev
ARG REVISION=unknown
ARG SOURCE=https://github.com/plat5dev/plat5

LABEL org.opencontainers.image.title="control-plane" \
      org.opencontainers.image.description="Plat5 control-plane service" \
      org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r app && useradd -r -g app app

COPY --from=builder /out/server ./server

USER app

EXPOSE 5002 5003

ENTRYPOINT ["./server"]
CMD ["serve"]
