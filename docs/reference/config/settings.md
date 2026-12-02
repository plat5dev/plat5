# Settings

Deployment-wide settings in the control-plane config, beside `kinds`, `roles` (or `authorizer`), `rate_limits` and `services`. All fields here are optional. Concept: [config](../../concepts/config.md).

```yaml
deletion_grace: 30d
permission_separator: ":"
reserved_slugs: [new, settings, api, admin]
policy_claims: [acr, amr]
defaults:
  rate_limit: [standard]
  timeouts: { connect: 10s, read: 30s }
  max_body_bytes: 10485760
```

<!-- generated from schema: settings.json#/properties/deletion_grace settings.json#/properties/permission_separator settings.json#/properties/reserved_slugs settings.json#/properties/policy_claims settings.json#/properties/defaults settings.json#/$defs/defaults/properties -->
| Field | Rule |
|-------|------|
| `deletion_grace` | How long a deleted node stays restorable before it's purged. One value for every kind. A duration: a whole number and `s`, `m`, `h` or `d` (`30d`, `12h`). Default `30d`. A change applies to new deletes only |
| `permission_separator` | Separator joining permission segments in built-in `identity` and `audit` routes (`:` default, or `_`, `.`, `-`). Example: `:` produces `organization:read`, `_` produces `organization_read` |
| `reserved_slugs` | Slugs no node may take, deployment-wide |
| `policy_claims` | Logical JWT claim keys (exact top-level key or dot-separated path, e.g. `amr`, `acr`, `org.sso`, `https://app.example/roles`, `cognito:groups`) extracted by the gateway for root security policy `required_idp_claims` checks. Identity rejects `required_idp_claims` keys not listed here. Applies to JWTs only; set `allow_personal_keys: false`, `allow_member_keys: false`, and/or `allow_service_account_keys: false` on the root security policy to restrict API keys as well |
| `defaults` | What a route or a service gets for a field it leaves out |
| `rate_limit` | One or more policies from `rate_limits` (single policy name or list), unique, none with `count_at`: what a route without `rate_limit` uses, and what the gateway counts `/access/routes` against ([rate limits](rate-limits.md#on-a-route)). Omitted: routes without `rate_limit` are unlimited |
| `timeouts` | `{ connect, read }`, each a duration. Default `10s` and `30s` |
| `max_body_bytes` | The largest request body the gateway forwards, in bytes. Default `10485760` (10 MiB) |
<!-- end generated -->

A route's own `rate_limit`, and a service's own `timeouts` and `max_body_bytes`, override these ([services](services.md#service-fields)).

IdP trust anchors and claim mappings (`IDP_CONFIG_FILE` or single-issuer `AUTH_ISSUER`, `AUTH_JWKS_URI`, `AUTH_ALLOWED_AUDIENCES`, `AUTH_SUBJECT_CLAIM`, `AUTH_NAME_CLAIMS`, `AUTH_EMAIL_*`, `AUTH_SCOPE_CLAIM`) and module switches (`AUDIT_MODE`, `RATE_LIMIT_ENABLED`) are kept in the gateway's environment ([`reference/env.md`](../env.md#gateway)).
