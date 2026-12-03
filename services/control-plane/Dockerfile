# syntax=docker/dockerfile:1.7

# ======================================================================
# Local Stage for development
FROM golang:1.26-bookworm AS local

WORKDIR /plat5/services/control-plane

RUN GOTOOLCHAIN=auto go install github.com/air-verse/air@v1.62.0

COPY --from=plat5 go.mod go.sum /plat5/
COPY --from=plat5 schema /plat5/schema
COPY --from=plat5 pkg/config /plat5/pkg/config
COPY --from=plat5 internal/svc /plat5/internal/svc

COPY go.mod go.sum ./
RUN go mod download

COPY . .

CMD ["air", "-c", ".air.toml"]

# ======================================================================
# Builder Stage
FROM golang:1.26-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS builder

WORKDIR /plat5/services/control-plane

COPY --from=plat5 go.mod go.sum /plat5/
COPY --from=plat5 schema /plat5/schema
COPY --from=plat5 pkg/config /plat5/pkg/config
COPY --from=plat5 internal/svc /plat5/internal/svc

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X github.com/plat5dev/plat5/control-plane/telemetry.Version=${VERSION}" \
    -o /out/control-plane ./

# ======================================================================
# Prod Stage (distroless static nonroot, UID 65532)
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS prod

ARG VERSION=dev
ARG REVISION=unknown
ARG SOURCE=https://github.com/plat5dev/plat5

LABEL org.opencontainers.image.title="control-plane" \
      org.opencontainers.image.description="Plat5 control-plane service" \
      org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/control-plane /usr/local/bin/control-plane

USER 65532:65532

EXPOSE 5002 5003

ENTRYPOINT ["/usr/local/bin/control-plane"]
CMD ["serve"]
