# IdP contract

Plat5's gateway accepts signed JWT access tokens from one or more issuers (OAuth 2.0 JWT access tokens, RFC 9068). An OIDC provider qualifies because it issues signed JWTs; ID tokens and userinfo endpoints are never required.

## Gateway configuration

Configure JWT trust in one of **two mutually exclusive modes** (setting both refuses boot):

1. **Multi-issuer file (`IDP_CONFIG_FILE`, recommended for production and IdP migrations):** A read-only YAML/JSON file validated against `schema/idp_auth.json` (`plat5 validate --idp-config <file>`). Declares 1–32 trusted issuers, each with its own `audiences`, `jwks_uri`, and claim mappings:

```yaml
issuers:
  - name: auth0
    issuer: https://acme.us.auth0.com/
    audiences: [https://api.example.com]
    subject_claim: sub
    name_claims: [name, preferred_username]
    email_claim: email
    email_verified_claim: email_verified
    trust_email_claim: false
    scope_claim: scope
    policy_claims:
      idp_connection: https://api.example.com/connection
      amr: amr
```

2. **Single-issuer env shorthand (`AUTH_*`):** Convenient for single-issuer deployments and local development:

| Requirement | `IDP_CONFIG_FILE` field | Single-issuer gateway env |
|---|---|---|
| Issuer URL (`iss`) | `issuer` (required) | `AUTH_ISSUER` (required) |
| JWKS | `jwks_uri` (optional; discovered via `{issuer}/.well-known/openid-configuration`, falling back to `/.well-known/oauth-authorization-server`) | `AUTH_JWKS_URI` (optional; same discovery) |
| Allowed audiences (`aud`) | `audiences` (required, 1–16 explicit values; wildcard `*` is forbidden) | `AUTH_ALLOWED_AUDIENCES` (required, comma-separated explicit values; wildcard `*` is forbidden) |
| Subject claim key | `subject_claim` (default `sub`) | `AUTH_SUBJECT_CLAIM` (default `sub`) |
| Name claim keys | `name_claims` (default `["name", "preferred_username"]`) | `AUTH_NAME_CLAIMS` (comma-separated, default `name,preferred_username`) |
| Email claim key | `email_claim` (default `email`; `""` disables email sync) | `AUTH_EMAIL_CLAIM` (default `email`; `off` or `""` disables email sync) |
| Email verified claim key | `email_verified_claim` (default `email_verified`) | `AUTH_EMAIL_VERIFIED_CLAIM` (default `email_verified`) |
| Trust unverified email | `trust_email_claim` (default `false`) | `AUTH_TRUST_EMAIL_CLAIM` (default `false`) |
| Scope claim key | `scope_claim` (optional; space-delimited string or string array intersected with member permissions on kind routes) | `AUTH_SCOPE_CLAIM` (optional) |
| Logical policy claim mapping | `policy_claims` (optional map of `plat5.yml` logical name → IdP-specific claim key) | Logical names from `plat5.yml` `policy_claims` looked up directly |

Policy claim logical names forwarded to admit for per-org `required_idp_claims` checks are declared in control-plane config via top-level `policy_claims` ([settings](config/plat5-yml.md#settings)).

Each token is checked for an allowed asymmetric signature algorithm (`RS256/384/512`, `PS256/384/512`, `ES256/384`, `EdDSA`), an `iss` matching a configured issuer, an `aud` matching one of that issuer's explicit `audiences`, `exp`, `nbf` (when present, 60 seconds of clock leeway), a `kid` header matching a key in that issuer's JWKS, signature validity, and a non-empty subject claim.

## Claim lookup (URI, colon, and nested claims)

All claim keys (`subject_claim`, `name_claims`, `email_claim`, `email_verified_claim`, `scope_claim`, and `policy_claims`) are resolved **exact top-level key first**, then dot-separated nested JSON path traversal. That means URI-namespaced claims (`https://app.example/roles`) and colon-namespaced claims (`cognito:groups`) work directly without escaping, while nested objects (`org.sso`, `user.id`) traverse cleanly.

## Subject claim

`subject_claim` / `AUTH_SUBJECT_CLAIM` names the claim holding the user's stable subject at the IdP. The gateway sends `(iss, subject)` to identity's admit; a new pair creates the user. Services never see the IdP's subject — they see a per-tree member id on tree routes, and a user id on user routes.

- Most IdPs (Auth0, Okta, Entra ID, Keycloak, Cognito, Plat5 Auth) put a stable subject in `sub` (the default).
- Issuers that place the stable id in a custom or nested claim specify that claim key (for example `https://acme.com/user_id` or `user.id`).

Missing or empty subject claim → **401**.

## A user's name
<a id="a-persons-name"></a>

A user has one display name across every tree, shown in member lookups and `GET /user`. It is `null` until known.

- **Seeded on first sign-in:** On admit, the gateway reads the claims in `name_claims` / `AUTH_NAME_CLAIMS` in order and sends identity the first non-empty value (trimmed, truncated to 128 chars). Identity stores it only if the user's name is currently empty.
- **Editable in Plat5:** Once created, the user can set or clear their name with `PATCH /user { name }` (and an operator can with `PATCH /users/{user_id} { name }`). Clearing it to `null` lets a later sign-in with a claim seed it again.

An org admin cannot edit a user's name, because it applies across every tree. Service accounts have their own names, managed by their tree.

## Verified email syncing

A user also has a read-only `email` field (projected onto `GET /user` and every `Member` response, and checked when redeeming email-pinned invites).

- By default, the gateway forwards `email_claim` (default `email`, lowercased and trimmed) to admit **only when `email_verified_claim` (default `email_verified`) is strictly boolean `true`**.
- Set `trust_email_claim: true` / `AUTH_TRUST_EMAIL_CLAIM=true` only for IdPs that guarantee verified emails without emitting an `email_verified` claim.
- Set `email_claim: ""` / `AUTH_EMAIL_CLAIM=off` to disable email syncing completely.
- `email` is IdP-attested and read-only in Plat5 — there is no `PATCH` endpoint for email.

## Zero-downtime IdP migration

Because users are linked to `(issuer, subject)` rows in `idp_links` rather than a single column on `principals`, you can migrate from one IdP to another (for example from Plat5 Auth to Okta or Auth0) without downtime or re-creating memberships:

1. Switch the gateway to `IDP_CONFIG_FILE` containing **both** the old issuer and the new issuer.
2. Link each existing user's new `(issuer, subject)` via identity's internal/operator API (`POST /users/{user_id}/idp-links { issuer, subject }`, [`reference/api/identity.md`](api/identity.md#users)).
3. Cut clients over to sign in against the new IdP — existing users authenticate into the exact same `user_id` and `member_id`s across every tree.
4. Once all traffic uses the new issuer, unlink old links (`DELETE /users/{user_id}/idp-links/{link_id}`) if desired and remove the old issuer from `IDP_CONFIG_FILE`.

Requests may also authenticate with API keys on the same `Authorization: Bearer` header. The gateway still requires at least one valid JWT issuer (`IDP_CONFIG_FILE` or `AUTH_ISSUER` + `AUTH_ALLOWED_AUDIENCES`) to boot.
