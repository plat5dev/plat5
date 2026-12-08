# Plat5 Cross-Language Golden Conformance Suite

Shared wire-protocol and security-hygiene fixtures verified across Rust (`gateway`), Go (`plat5` & `operator`), and TypeScript (`sdk/ts`).

## Fixtures

- `signing_v2.json` — `X-Plat5-Signature` v2 Ed25519 signing, UTF-8 byte-order header canonicalization, plane isolation, authority binding, RFC 9530 `Content-Digest` 64 KiB boundary, and duplicate-header rejection (`gateway`, `internal/svc/signing`, `pkg/plat5http`, `sdk/ts`, `operator/internal/signing`).
- `idp_config.json` — `IDP_CONFIG_FILE` validation, strict URL checks, audience trimming, and `allowed_typ` normalization (`gateway`, `pkg/config/auth`, `operator/internal/auth`).
- `path_hygiene.json` — Path canonicalization, traversal/delimiter/UTF-8 rejection, and semicolon hygiene (`gateway` `route_map`, `operator/internal/routes`).
- `client_ip_obs_text.json` — Raw-byte `obs-text` (`0x80..=0xFF`) handling in `X-Forwarded-For` and `X-Forwarded-Proto` (`gateway` `client_ip`, `operator/internal/gateway`).
- `authzen_payloads.json` — OpenID AuthZEN 1.0 evaluation wire JSON shape, `roles_property` conventions, and `AUTHORIZER_AUTH_SCHEME` formatting (`gateway` `authorizer`, `services/identity/access`, `operator/internal/{authorizer,gateway}`).

## Running Conformance Tests

```sh
# Go (plat5 root, internal/svc, identity)
cd plat5 && go test -race -count=1 -run Conformance ./pkg/plat5http/... ./pkg/config/auth/...
cd plat5/internal/svc && go test -race -count=1 -run Conformance ./signing/...
cd plat5/services/identity && go test -race -count=1 -run Conformance ./access/...

# TypeScript (@plat5/http)
cd plat5/sdk/ts && bun test test/conformance.test.ts

# Rust (gateway)
cd plat5/services/gateway && cargo test --offline conformance

# Go (operator — reads sibling ../plat5/testdata/conformance when present)
cd operator && go test -race -count=1 -run Conformance ./internal/signing ./internal/auth ./internal/routes ./internal/gateway ./internal/authorizer
```
