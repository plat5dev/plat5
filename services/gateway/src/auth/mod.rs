//! Who presented a request: the `Authorization: Bearer` value, as a verified JWT's
//! issuer and subject or as a key (docs/concepts/access.md#credentials). Admit then
//! says whose it is.

pub mod admit;
pub mod call;
pub mod invalidations;
pub mod jwt;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use pingora::http::RequestHeader;
use serde_json::Value;
use tokio::sync::watch;

use self::jwt::{
    extract_kid, extract_unverified_issuer, is_unexpired, precheck_unverified_for_refresh,
    validate_token, JwtCache, JwtValidatorState, DEFAULT_JWKS_MAX_STALE_TTL,
};

const JWT_CACHE_CAPACITY: u64 = 10_000;
const JWT_CACHE_TTL_BUFFER_SECS: u64 = 60;
const MAX_NAME_CHARS: usize = 128;
const MAX_EMAIL_CHARS: usize = 254;
const MAX_SUBJECT_BYTES: usize = 256;

/// Credential kind, as logs and audit events name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthType {
    Jwt,
    /// Pre-admit key token (format unknown until identity answers).
    ApiKey,
    /// Personal user API key (`{brand}-uk-1-...`).
    UserKey,
    /// Org-scoped human member API key (`{brand}-mk-1-...`).
    MemberKey,
    /// Node-owned service account API key (`{brand}-sa-1-...`).
    ServiceAccountKey,
}

impl AuthType {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthType::Jwt => "jwt",
            AuthType::ApiKey => "apikey",
            AuthType::UserKey => "user_key",
            AuthType::MemberKey => "member_key",
            AuthType::ServiceAccountKey => "service_account_key",
        }
    }

    pub fn from_key_type(key_type: Option<&str>, fallback: AuthType) -> AuthType {
        match key_type {
            Some("user_key") => AuthType::UserKey,
            Some("member_key") => AuthType::MemberKey,
            Some("service_account_key") => AuthType::ServiceAccountKey,
            _ => fallback,
        }
    }
}

/// Configuration for one trusted OIDC/JWT issuer (Contract 2: `idp_auth.json`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerConfig {
    pub name: String,
    pub issuer: String,
    pub jwks_uri: Option<String>,
    pub audiences: Vec<String>,
    pub subject_claim: String,
    pub name_claims: Vec<String>,
    /// `None` disables email syncing for this issuer.
    pub email_claim: Option<String>,
    pub email_verified_claim: String,
    pub trust_email_claim: bool,
    pub scope_claim: Option<String>,
    /// Optional allowlist of accepted JWT `typ` header values (`S-1`).
    pub allowed_typ: Option<Vec<String>>,
    /// Logical `plat5.yml` `policy_claims` name -> IdP-specific JWT claim key.
    pub policy_claims: BTreeMap<String, String>,
}

/// One configured issuer together with its JWKS validation state.
#[derive(Clone)]
pub struct IssuerValidator {
    pub config: Arc<IssuerConfig>,
    pub state: JwtValidatorState,
}

/// Pool of 1..N trusted issuers, cheaply cloneable across `Authenticator` and `/health/ready`.
#[derive(Clone)]
pub struct MultiIssuerValidator {
    issuers: Arc<Vec<IssuerValidator>>,
    by_issuer: Arc<HashMap<String, usize>>,
}

impl MultiIssuerValidator {
    pub fn new(configs: Vec<IssuerConfig>) -> Self {
        Self::with_max_stale_ttl(configs, DEFAULT_JWKS_MAX_STALE_TTL)
    }

    pub fn with_max_stale_ttl(configs: Vec<IssuerConfig>, max_stale_ttl: Duration) -> Self {
        let mut issuers = Vec::with_capacity(configs.len());
        let mut by_issuer = HashMap::with_capacity(configs.len());
        for (idx, cfg) in configs.into_iter().enumerate() {
            let state = JwtValidatorState::with_max_stale_ttl(
                cfg.name.clone(),
                cfg.issuer.clone(),
                cfg.jwks_uri.clone(),
                cfg.audiences.clone(),
                max_stale_ttl,
            );
            by_issuer.insert(cfg.issuer.clone(), idx);
            issuers.push(IssuerValidator {
                config: Arc::new(cfg),
                state,
            });
        }
        Self {
            issuers: Arc::new(issuers),
            by_issuer: Arc::new(by_issuer),
        }
    }

    pub fn spawn_refresh_loops(
        &self,
        runtime: &tokio::runtime::Handle,
        shutdown: watch::Receiver<bool>,
    ) {
        for v in self.issuers.iter() {
            v.state.spawn_refresh_loop(runtime, shutdown.clone());
        }
    }

    /// True once every configured issuer has loaded its JWKS.
    pub fn is_ready(&self) -> bool {
        !self.issuers.is_empty() && self.issuers.iter().all(|v| v.state.is_ready())
    }

    pub fn get(&self, issuer: &str) -> Option<&IssuerValidator> {
        let &idx = self.by_issuer.get(issuer)?;
        self.issuers.get(idx)
    }
}

/// The credential on a request, before admit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Presented {
    /// A bearer value that isn't a JWT, as sent: identity owns the key format.
    Key(String),
    /// A verified JWT.
    Jwt {
        issuer: String,
        subject: String,
        name: Option<String>,
        email: Option<String>,
        email_synced: bool,
        scopes: Option<Vec<String>>,
        policy_claims: BTreeMap<String, Vec<String>>,
        kid: Option<String>,
    },
}

impl Presented {
    pub fn auth_type(&self) -> AuthType {
        match self {
            Presented::Key(_) => AuthType::ApiKey,
            Presented::Jwt { .. } => AuthType::Jwt,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    MissingAuthorization,
    InvalidAuthorizationHeader,
    InvalidToken {
        reason: &'static str,
    },
    MissingSubject,
    /// Identity answered `valid: false`.
    InvalidCredential,
    /// JWKS isn't loaded: **503**.
    JwtValidationUnavailable,
}

impl AuthError {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthError::MissingAuthorization => "missing_authorization",
            AuthError::InvalidAuthorizationHeader => "invalid_authorization",
            AuthError::InvalidToken { reason } => reason,
            AuthError::MissingSubject => "missing_subject",
            AuthError::InvalidCredential => "invalid_credential",
            AuthError::JwtValidationUnavailable => "jwks_unavailable",
        }
    }

    /// A **401**; anything else is the gateway's own trouble.
    pub fn is_client_error(&self) -> bool {
        !matches!(self, AuthError::JwtValidationUnavailable)
    }

    /// `details` on the 401: the reason for a bad JWT only.
    pub fn details(&self) -> Option<Value> {
        match self {
            AuthError::InvalidToken { reason } => Some(serde_json::json!({ "reason": *reason })),
            _ => None,
        }
    }

    /// Credential kind when known locally before admit (locally refused JWTs).
    pub fn auth_type(&self) -> Option<AuthType> {
        match self {
            AuthError::InvalidToken { .. } | AuthError::MissingSubject => Some(AuthType::Jwt),
            _ => None,
        }
    }
}

/// Three dot-separated segments is a JWT; anything else is a key.
pub fn is_jwt(token: &str) -> bool {
    token.split('.').count() == 3
}

/// Multi-issuer JWT verification and its claim cache.
pub struct Authenticator {
    validators: MultiIssuerValidator,
    jwt_cache: JwtCache,
}

impl Authenticator {
    pub fn new(validators: MultiIssuerValidator) -> Self {
        Self {
            validators,
            jwt_cache: JwtCache::new(JWT_CACHE_CAPACITY, JWT_CACHE_TTL_BUFFER_SECS),
        }
    }

    /// The request's credential, from `Authorization: Bearer`.
    /// `policy_claims` is the logical claim list from the live control-plane snapshot;
    /// each issuer's optional `policy_claims` map translates logical names to IdP-specific claim keys.
    pub async fn present(
        &self,
        req: &RequestHeader,
        policy_claims: &[String],
    ) -> Result<Presented, AuthError> {
        let authorization = req
            .headers
            .get("Authorization")
            .ok_or(AuthError::MissingAuthorization)?
            .to_str()
            .map_err(|_| AuthError::InvalidAuthorizationHeader)?;
        let mut parts = authorization.split_whitespace();
        let token = match (parts.next(), parts.next(), parts.next()) {
            (Some("Bearer"), Some(token), None) => token,
            _ => return Err(AuthError::InvalidAuthorizationHeader),
        };
        if !is_jwt(token) {
            return Ok(Presented::Key(token.to_string()));
        }

        let (validator, claims, kid) = match self.jwt_cache.get(token).await {
            Some(cached) => {
                if !is_unexpired(&cached.claims) {
                    self.jwt_cache.invalidate(token).await;
                    return Err(AuthError::InvalidToken {
                        reason: "token_expired",
                    });
                }
                let iss = cached.claims.get("iss").and_then(Value::as_str).ok_or(
                    AuthError::InvalidToken {
                        reason: "invalid_issuer",
                    },
                )?;
                let validator = self.validators.get(iss).ok_or(AuthError::InvalidToken {
                    reason: "invalid_issuer",
                })?;
                let jwks = match validator.state.fresh_jwks() {
                    Some(jwks) => jwks,
                    None => validator
                        .state
                        .get_jwks()
                        .await
                        .map_err(|_| AuthError::JwtValidationUnavailable)?,
                };
                if let Some(ref kid) = cached.header.kid {
                    if jwks.find(kid).is_none() {
                        self.jwt_cache.invalidate(token).await;
                        return Err(AuthError::InvalidToken {
                            reason: "invalid_signature",
                        });
                    }
                }
                let kid = cached.header.kid.clone();
                (validator, cached.claims, kid)
            }
            None => {
                let iss = extract_unverified_issuer(token)
                    .map_err(|reason| AuthError::InvalidToken { reason })?
                    .ok_or(AuthError::InvalidToken {
                        reason: "invalid_issuer",
                    })?;
                let validator = self.validators.get(&iss).ok_or(AuthError::InvalidToken {
                    reason: "invalid_issuer",
                })?;
                let mut jwks = validator
                    .state
                    .get_jwks()
                    .await
                    .map_err(|_| AuthError::JwtValidationUnavailable)?;
                if let Some(kid) = extract_kid(token) {
                    if jwks.find(&kid).is_none()
                        && precheck_unverified_for_refresh(
                            token,
                            &validator.config.issuer,
                            validator.state.get_allowed_audiences(),
                            validator.config.allowed_typ.as_deref(),
                        )
                    {
                        if let Some(refreshed) = validator.state.refresh_for_unknown_kid(&kid).await
                        {
                            jwks = refreshed;
                        }
                    }
                }
                let (data, kid) = validate_token(
                    token,
                    validator.state.get_issuer(),
                    jwks,
                    validator.state.get_allowed_audiences().to_vec(),
                    validator.config.allowed_typ.clone(),
                )
                .await
                .map_err(|e| AuthError::InvalidToken { reason: e.reason() })?;
                self.jwt_cache.put(token, data.clone()).await;
                (validator, data.claims, Some(kid))
            }
        };

        let cfg = &validator.config;
        let raw_subject =
            extract_claim(&claims, &cfg.subject_claim).ok_or(AuthError::MissingSubject)?;
        let subject = raw_subject.trim();
        if subject.is_empty() {
            return Err(AuthError::MissingSubject);
        }
        if subject.len() > MAX_SUBJECT_BYTES || subject.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(AuthError::InvalidToken {
                reason: "invalid_subject",
            });
        }
        let subject = subject.to_string();
        let name = first_name(&claims, &cfg.name_claims);
        let email = extract_verified_email(
            &claims,
            cfg.email_claim.as_deref(),
            &cfg.email_verified_claim,
            cfg.trust_email_claim,
        );
        // S-1: fail closed (`Some(vec![])`) whenever `scope_claim` is configured on an issuer
        // and the claim is absent, null, empty, or malformed.
        let scopes = cfg
            .scope_claim
            .as_deref()
            .map(|key| extract_scopes(&claims, key).unwrap_or_default());
        let policy_claims = extract_policy_claims(&claims, policy_claims, &cfg.policy_claims);

        Ok(Presented::Jwt {
            issuer: cfg.issuer.clone(),
            subject,
            name,
            email,
            email_synced: cfg.email_claim.is_some(),
            scopes,
            policy_claims,
            kid,
        })
    }
}

pub fn jwt_error_reason(err: &jsonwebtoken::errors::Error) -> &'static str {
    use jsonwebtoken::errors::ErrorKind;
    match err.kind() {
        ErrorKind::ExpiredSignature => "token_expired",
        ErrorKind::InvalidSignature => "invalid_signature",
        ErrorKind::InvalidToken => "malformed_token",
        ErrorKind::InvalidIssuer => "invalid_issuer",
        ErrorKind::InvalidAudience => "invalid_audience",
        ErrorKind::InvalidSubject => "invalid_subject",
        _ => "invalid_token",
    }
}

/// Look up a claim in JWT JSON checking the exact top-level key first (supporting
/// namespaced URI claims such as `https://app.example/roles` and Cognito
/// `cognito:groups`), then falling back to dot-separated nested traversal
/// (Level 3.1).
pub fn lookup_claim<'a>(claims: &'a Value, key: &str) -> Option<&'a Value> {
    if key.is_empty() {
        return None;
    }
    if let Some(v) = claims.get(key) {
        return Some(v);
    }
    if !key.contains('.') {
        return None;
    }
    let mut cur = claims;
    for seg in key.split('.') {
        if seg.is_empty() {
            return None;
        }
        cur = cur.get(seg)?;
    }
    Some(cur)
}

/// Extract a non-empty string claim via exact-key-first lookup.
pub fn extract_claim(claims: &Value, key: &str) -> Option<String> {
    let s = lookup_claim(claims, key)?.as_str()?;
    (!s.is_empty()).then(|| s.to_string())
}

/// Extract a verified email address (Pillar 2 / Contract 2):
/// - `email_claim == None` disables extraction.
/// - Requires `trust_email_claim == true` OR `lookup_claim(claims, email_verified_claim) == Some(Bool(true))`.
/// - Trims and lowercases; rejects empty, overly long, or malformed values.
pub fn extract_verified_email(
    claims: &Value,
    email_claim: Option<&str>,
    email_verified_claim: &str,
    trust_email_claim: bool,
) -> Option<String> {
    let key = email_claim?.trim();
    if key.is_empty() {
        return None;
    }
    if !trust_email_claim {
        let verified = lookup_claim(claims, email_verified_claim)
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !verified {
            return None;
        }
    }
    let raw = lookup_claim(claims, key)?.as_str()?.trim();
    if raw.is_empty() || raw.len() > MAX_EMAIL_CHARS {
        return None;
    }
    if !raw.contains('@') || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    Some(raw.to_ascii_lowercase())
}

/// Extract OAuth scopes from a JWT claim (space-delimited string or string array),
/// returning sorted, deduplicated values with wildcard `"*"` stripped (credential
/// permissions never treat `*` as a wildcard; a claim containing only `"*"` still
/// returns `Some(vec![])` so the token stays narrowed to zero permissions rather
/// than widening to unrestricted `None`).
pub fn extract_scopes(claims: &Value, key: &str) -> Option<Vec<String>> {
    let cur = lookup_claim(claims, key)?;
    let mut scopes: Vec<String> = match cur {
        Value::String(s) => s
            .split_whitespace()
            .filter(|s| *s != "*")
            .map(str::to_string)
            .collect(),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*")
            .map(str::to_string)
            .collect(),
        _ => return None,
    };
    scopes.sort();
    scopes.dedup();
    Some(scopes)
}

/// Extract discrete claim values configured by `policy_claims` from JWT
/// claims JSON. Each logical claim name is optionally mapped through the
/// issuer's `claim_map` (logical -> IdP-specific claim key) before exact-key-first
/// lookup. Accepts string, bool, number, or an array of those values, returning
/// sorted, deduplicated strings keyed by logical claim name.
pub fn extract_policy_claims(
    claims: &Value,
    logical_names: &[String],
    claim_map: &BTreeMap<String, String>,
) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for logical in logical_names {
        let idp_key = claim_map
            .get(logical)
            .map(String::as_str)
            .unwrap_or(logical.as_str());
        let Some(cur) = lookup_claim(claims, idp_key) else {
            continue;
        };
        let mut vals: Vec<String> = match cur {
            Value::String(s) => {
                let t = s.trim();
                if t.is_empty() {
                    Vec::new()
                } else {
                    vec![t.to_string()]
                }
            }
            Value::Bool(b) => vec![b.to_string()],
            Value::Number(n) => vec![n.to_string()],
            Value::Array(items) => items
                .iter()
                .filter_map(|item| match item {
                    Value::String(s) => {
                        let t = s.trim();
                        (!t.is_empty()).then(|| t.to_string())
                    }
                    Value::Bool(b) => Some(b.to_string()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        vals.sort();
        vals.dedup();
        if !vals.is_empty() {
            out.insert(logical.clone(), vals);
        }
    }
    out
}

/// The first of `keys` that holds a string with something besides spaces,
/// trimmed and truncated to 128 characters: the person's name
/// (docs/reference/idp.md#a-persons-name).
pub fn first_name(claims: &Value, keys: &[String]) -> Option<String> {
    keys.iter().find_map(|key| {
        let name = extract_claim(claims, key)?;
        let truncated: String = name.trim().chars().take(MAX_NAME_CHARS).collect();
        let trimmed = truncated.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    })
}

/// Validates a claim key (`^[\x21-\x7e]{1,256}$`, Level 3.1).
pub fn is_valid_claim_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 256 && key.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use serde_json::json;

    fn sample_issuer_config(name: &str, issuer: &str) -> IssuerConfig {
        IssuerConfig {
            name: name.into(),
            issuer: issuer.into(),
            jwks_uri: Some("http://127.0.0.1:1/jwks".into()),
            audiences: vec!["api".into()],
            subject_claim: "sub".into(),
            name_claims: vec!["name".into(), "preferred_username".into()],
            email_claim: Some("email".into()),
            email_verified_claim: "email_verified".into(),
            trust_email_claim: false,
            scope_claim: None,
            allowed_typ: None,
            policy_claims: BTreeMap::new(),
        }
    }

    fn authenticator() -> Authenticator {
        Authenticator::new(MultiIssuerValidator::new(vec![sample_issuer_config(
            "default",
            "https://auth",
        )]))
    }

    #[test]
    fn exact_key_first_lookup_supports_uri_colon_and_nested_claims() {
        let claims = json!({
            "https://myapp.example/roles": ["admin"],
            "cognito:groups": ["eng"],
            "properties": { "user_id": "01ABC" },
            "sub": "auth0|1",
            "name": ""
        });
        assert_eq!(
            lookup_claim(&claims, "https://myapp.example/roles"),
            Some(&json!(["admin"]))
        );
        assert_eq!(
            lookup_claim(&claims, "cognito:groups"),
            Some(&json!(["eng"]))
        );
        assert_eq!(
            extract_claim(&claims, "properties.user_id").as_deref(),
            Some("01ABC")
        );
        assert_eq!(extract_claim(&claims, "sub").as_deref(), Some("auth0|1"));
        assert!(extract_claim(&claims, "missing").is_none());
        assert!(extract_claim(&claims, "name").is_none());
    }

    #[test]
    fn verified_email_extraction_respects_verification_and_trust_flags() {
        let verified = json!({"email": "  Dana@Example.COM ", "email_verified": true});
        assert_eq!(
            extract_verified_email(&verified, Some("email"), "email_verified", false).as_deref(),
            Some("dana@example.com")
        );

        let unverified = json!({"email": "dana@example.com", "email_verified": false});
        assert_eq!(
            extract_verified_email(&unverified, Some("email"), "email_verified", false),
            None
        );
        assert_eq!(
            extract_verified_email(&unverified, Some("email"), "email_verified", true).as_deref(),
            Some("dana@example.com")
        );

        let missing_flag = json!({"email": "dana@example.com"});
        assert_eq!(
            extract_verified_email(&missing_flag, Some("email"), "email_verified", false),
            None
        );
        assert_eq!(
            extract_verified_email(&missing_flag, Some("email"), "email_verified", true).as_deref(),
            Some("dana@example.com")
        );

        // Disabled via None or "".
        assert_eq!(
            extract_verified_email(&verified, None, "email_verified", true),
            None
        );
        assert_eq!(
            extract_verified_email(&verified, Some(""), "email_verified", true),
            None
        );
    }

    #[test]
    fn the_name_is_the_first_non_empty_claim_in_order() {
        let claims = json!({
            "name": "  ", "nickname": "", "preferred_username": "  dana ",
            "profile": { "display_name": "Dana Q", "n": 3 }, "email": "dana@example.com"
        });
        let keys = |list: &[&str]| list.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert_eq!(
            first_name(
                &claims,
                &keys(&[
                    "name",
                    "nickname",
                    "missing",
                    "profile.n",
                    "preferred_username"
                ])
            )
            .as_deref(),
            Some("dana")
        );
        assert_eq!(
            first_name(
                &claims,
                &keys(&["profile.display_name", "preferred_username"])
            )
            .as_deref(),
            Some("Dana Q")
        );
        assert_eq!(first_name(&claims, &keys(&["name", "nickname"])), None);
        assert_eq!(first_name(&claims, &[]), None);
    }

    #[test]
    fn extract_policy_claims_handles_per_issuer_mapping_and_uri_keys() {
        let claims = json!({
            "amr": ["mfa", "pwd", "mfa", " "],
            "https://app.example/tier": "enterprise",
            "cognito:groups": ["admins", "staff"],
            "email_verified": true,
            "org": { "idp_connection": "okta-acme" },
            "empty": "",
            "obj": { "a": 1 }
        });
        let logical = vec![
            "amr".into(),
            "tier".into(),
            "groups".into(),
            "email_verified".into(),
            "org.idp_connection".into(),
            "empty".into(),
            "missing".into(),
            "obj".into(),
        ];
        let map = BTreeMap::from([
            ("tier".into(), "https://app.example/tier".into()),
            ("groups".into(), "cognito:groups".into()),
        ]);
        let got = extract_policy_claims(&claims, &logical, &map);
        assert_eq!(got.get("amr"), Some(&vec!["mfa".into(), "pwd".into()]));
        assert_eq!(got.get("tier"), Some(&vec!["enterprise".into()]));
        assert_eq!(
            got.get("groups"),
            Some(&vec!["admins".into(), "staff".into()])
        );
        assert_eq!(got.get("email_verified"), Some(&vec!["true".into()]));
        assert_eq!(
            got.get("org.idp_connection"),
            Some(&vec!["okta-acme".into()])
        );
        assert!(!got.contains_key("empty"));
        assert!(!got.contains_key("missing"));
        assert!(!got.contains_key("obj"));
    }

    #[test]
    fn extract_scopes_handles_strings_arrays_and_missing() {
        let claims = json!({
            "scope": "project:write project:read project:write",
            "scp": ["b:read", " a:read ", "", "a:read", 7],
            "nested": { "scopes": "org:read" },
            "empty_str": "   ",
            "empty_arr": [],
            "null_val": null,
            "num": 42
        });
        assert_eq!(
            extract_scopes(&claims, "scope"),
            Some(vec!["project:read".into(), "project:write".into()])
        );
        assert_eq!(
            extract_scopes(&claims, "scp"),
            Some(vec!["a:read".into(), "b:read".into()])
        );
        assert_eq!(
            extract_scopes(&claims, "nested.scopes"),
            Some(vec!["org:read".into()])
        );
        assert_eq!(extract_scopes(&claims, "empty_str"), Some(vec![]));
        assert_eq!(extract_scopes(&claims, "empty_arr"), Some(vec![]));
        assert_eq!(extract_scopes(&claims, "missing"), None);
        assert_eq!(extract_scopes(&claims, "null_val"), None);
        assert_eq!(extract_scopes(&claims, "num"), None);
        assert_eq!(extract_scopes(&claims, ""), None);
    }

    #[test]
    fn extract_scopes_strips_wildcard_without_widening_to_none() {
        let claims = json!({
            "star_str": "*",
            "star_multi": " *   * ",
            "star_mixed": "* project:read *",
            "star_arr": ["*"],
            "star_arr_mixed": [" * ", "project:write", "*", "project:read"]
        });
        assert_eq!(extract_scopes(&claims, "star_str"), Some(vec![]));
        assert_eq!(extract_scopes(&claims, "star_multi"), Some(vec![]));
        assert_eq!(
            extract_scopes(&claims, "star_mixed"),
            Some(vec!["project:read".into()])
        );
        assert_eq!(extract_scopes(&claims, "star_arr"), Some(vec![]));
        assert_eq!(
            extract_scopes(&claims, "star_arr_mixed"),
            Some(vec!["project:read".into(), "project:write".into()])
        );
    }

    fn request(authorization: Option<&str>) -> RequestHeader {
        let mut req = RequestHeader::build("GET", b"/x", None).unwrap();
        if let Some(value) = authorization {
            req.insert_header("Authorization", value).unwrap();
        }
        req
    }

    fn fake_jwt_with_iss(iss: &str) -> String {
        let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","kid":"k1"}"#);
        let p = URL_SAFE_NO_PAD.encode(serde_json::json!({ "iss": iss, "sub": "u1" }).to_string());
        format!("{h}.{p}.sig")
    }

    #[tokio::test]
    async fn anything_but_a_jwt_on_bearer_is_a_key_as_sent() {
        let a = authenticator();
        for key in [
            "plat5-uk-1-abc",
            "plat5-mk-1-abc",
            "plat5-sa-1-abc",
            "sk_live_x",
            "a.b",
            "a.b.c.d",
        ] {
            assert_eq!(
                a.present(&request(Some(&format!("Bearer {key}"))), &[])
                    .await,
                Ok(Presented::Key(key.to_string())),
                "{key}"
            );
        }
        assert!(is_jwt("header.payload.sig") && is_jwt(".."));
    }

    #[tokio::test]
    async fn unknown_issuer_is_rejected_and_known_issuer_needs_jwks() {
        let a = authenticator();
        assert_eq!(
            a.present(&request(None), &[]).await,
            Err(AuthError::MissingAuthorization)
        );
        for value in ["Basic abc", "Bearer", "Bearer a b", "bearer x"] {
            assert_eq!(
                a.present(&request(Some(value)), &[]).await,
                Err(AuthError::InvalidAuthorizationHeader),
                "{value}"
            );
        }
        // Unparseable JWT payload -> malformed_token.
        assert_eq!(
            a.present(&request(Some("Bearer h.p.s")), &[]).await,
            Err(AuthError::InvalidToken {
                reason: "malformed_token"
            })
        );
        // Untrusted issuer -> invalid_issuer without hitting JWKS.
        let other = fake_jwt_with_iss("https://untrusted.example");
        assert_eq!(
            a.present(&request(Some(&format!("Bearer {other}"))), &[])
                .await,
            Err(AuthError::InvalidToken {
                reason: "invalid_issuer"
            })
        );
        // Configured issuer with unreachable JWKS -> 503 JwtValidationUnavailable.
        let known = fake_jwt_with_iss("https://auth");
        assert_eq!(
            a.present(&request(Some(&format!("Bearer {known}"))), &[])
                .await,
            Err(AuthError::JwtValidationUnavailable)
        );
    }

    #[test]
    fn first_name_truncates_to_128_chars_and_trims() {
        let long_ascii = format!("  {}  ", "a".repeat(200));
        assert_eq!(
            first_name(&json!({ "name": long_ascii }), &["name".into()]),
            Some("a".repeat(128))
        );

        let long_utf8 = "é".repeat(200);
        let got = first_name(&json!({ "name": long_utf8 }), &["name".into()]).unwrap();
        assert_eq!(got.chars().count(), 128);
        assert_eq!(got, "é".repeat(128));
    }

    #[tokio::test]
    async fn expired_cached_jwt_is_rejected_and_evicted_immediately() {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let mut a = authenticator();
        a.jwt_cache = JwtCache::with_fixed_ttl(100, Duration::from_secs(60));
        let test_jwks: jsonwebtoken::jwk::JwkSet = serde_json::from_value(json!({
            "keys": [{
                "kty": "OKP", "crv": "Ed25519", "kid": "k1",
                "use": "sig", "alg": "EdDSA",
                "x": "bXUj6dVFBJp4oH4PZBzpnTQAuK8oEtKDiftREsbKRFI"
            }]
        }))
        .unwrap();
        a.validators
            .get("https://auth")
            .unwrap()
            .state
            .seed_jwks_for_test(test_jwks, std::time::Instant::now());

        for (tok, exp) in [
            ("h.p.leeway_now", json!(now_secs)),
            ("h.p.leeway_30", json!(now_secs.saturating_sub(30))),
        ] {
            a.jwt_cache
                .put(
                    tok,
                    jsonwebtoken::TokenData {
                        header: jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA),
                        claims: json!({
                            "iss": "https://auth",
                            "sub": "user-1",
                            "email": "Dana@Example.com",
                            "email_verified": true,
                            "exp": exp
                        }),
                    },
                )
                .await;
            let got = a
                .present(&request(Some(&format!("Bearer {tok}"))), &[])
                .await
                .unwrap();
            assert!(
                matches!(
                    got,
                    Presented::Jwt {
                        ref email,
                        ..
                    } if email.as_deref() == Some("dana@example.com")
                ),
                "{tok} within leeway must be accepted with verified email: {got:?}"
            );
        }

        let past_leeway = now_secs.saturating_sub(jwt::JWT_LEEWAY_SECS);
        for (tok, exp) in [
            ("h.p.int", json!(past_leeway.saturating_sub(1))),
            ("h.p.boundary", json!(past_leeway)),
            ("h.p.flt", json!((past_leeway.saturating_sub(1)) as f64)),
        ] {
            a.jwt_cache
                .put(
                    tok,
                    jsonwebtoken::TokenData {
                        header: jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA),
                        claims: json!({ "iss": "https://auth", "sub": "user-1", "exp": exp }),
                    },
                )
                .await;
            assert_eq!(
                a.present(&request(Some(&format!("Bearer {tok}"))), &[])
                    .await,
                Err(AuthError::InvalidToken {
                    reason: "token_expired"
                }),
                "{tok}"
            );
            assert!(
                a.jwt_cache.get(tok).await.is_none(),
                "{tok} must be evicted on expired hit"
            );
        }
    }

    #[tokio::test]
    async fn cached_jwt_uses_atomic_fresh_jwks_check_for_revoked_kid_and_stale_jwks() {
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

        let make_jwks = |kid: &str| -> jsonwebtoken::jwk::JwkSet {
            serde_json::from_value(json!({
                "keys": [{
                    "kty": "OKP", "crv": "Ed25519", "kid": kid,
                    "use": "sig", "alg": "EdDSA",
                    "x": "bXUj6dVFBJp4oH4PZBzpnTQAuK8oEtKDiftREsbKRFI"
                }]
            }))
            .unwrap()
        };

        let validators = MultiIssuerValidator::with_max_stale_ttl(
            vec![sample_issuer_config("default", "https://auth")],
            Duration::from_secs(60),
        );
        let state = validators.get("https://auth").unwrap().state.clone();
        let mut a = Authenticator::new(validators);
        a.jwt_cache = JwtCache::with_fixed_ttl(100, Duration::from_secs(60));

        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300;
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.kid = Some("k1".into());
        let tok = "h.p.cached_atomic";
        a.jwt_cache
            .put(
                tok,
                jsonwebtoken::TokenData {
                    header,
                    claims: json!({
                        "iss": "https://auth",
                        "sub": "user-1",
                        "exp": exp
                    }),
                },
            )
            .await;

        // 1. Fresh JWKS containing k1 -> accepted from cache.
        state.seed_jwks_for_test(make_jwks("k1"), Instant::now());
        assert!(a
            .present(&request(Some(&format!("Bearer {tok}"))), &[])
            .await
            .is_ok());

        // 2. Stale JWKS with unreachable IdP -> 503 JwtValidationUnavailable (NOT 401),
        //    and cached JWT stays intact instead of being falsely evicted.
        state.seed_jwks_for_test(make_jwks("k1"), Instant::now() - Duration::from_secs(120));
        assert_eq!(
            a.present(&request(Some(&format!("Bearer {tok}"))), &[])
                .await,
            Err(AuthError::JwtValidationUnavailable)
        );
        assert!(a.jwt_cache.get(tok).await.is_some());

        // 3. Fresh JWKS without k1 (rotated/revoked) -> evicted and 401 invalid_signature.
        state.seed_jwks_for_test(make_jwks("k2"), Instant::now());
        assert_eq!(
            a.present(&request(Some(&format!("Bearer {tok}"))), &[])
                .await,
            Err(AuthError::InvalidToken {
                reason: "invalid_signature"
            })
        );
        assert!(a.jwt_cache.get(tok).await.is_none());
    }

    #[tokio::test]
    async fn present_rejects_signed_id_token_fails_closed_on_missing_scope_and_checks_revoked_kid()
    {
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        use std::time::{SystemTime, UNIX_EPOCH};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        const PRIV_DER: &[u8] = &[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20, 0xbf, 0xb5, 0xcd, 0x6d, 0x82, 0xec, 0x0e, 0x21, 0x15, 0xe7, 0x6b, 0x03,
            0x48, 0x76, 0xd0, 0x90, 0xf4, 0x3e, 0xb5, 0x28, 0x01, 0x8f, 0x36, 0x01, 0xf8, 0xae,
            0xf9, 0x5d, 0xac, 0xc5, 0xa1, 0xef,
        ];
        const PUB_X: &str = "bXUj6dVFBJp4oH4PZBzpnTQAuK8oEtKDiftREsbKRFI";

        let jwks_body = Arc::new(std::sync::Mutex::new(
            json!({
                "keys": [{
                    "kty": "OKP", "crv": "Ed25519", "kid": "k1",
                    "use": "sig", "alg": "EdDSA", "x": PUB_X
                }]
            })
            .to_string(),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serve_body = jwks_body.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let payload = serve_body.lock().unwrap().clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mut cfg = sample_issuer_config("test", "https://auth.example.com");
        cfg.jwks_uri = Some(format!("http://{addr}/jwks"));
        cfg.scope_claim = Some("scope".into());
        let validators = MultiIssuerValidator::new(vec![cfg]);
        let a = Authenticator::new(validators.clone());

        let exp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300;
        let sign = |typ: Option<&str>, claims: Value| {
            let mut h = Header::new(Algorithm::EdDSA);
            h.kid = Some("k1".into());
            h.typ = typ.map(str::to_string);
            encode(&h, &claims, &EncodingKey::from_ed_der(PRIV_DER)).unwrap()
        };

        // 1. Real signed OIDC ID token (`nonce` without `at+jwt`) is rejected.
        let id_tok = sign(
            Some("JWT"),
            json!({ "iss": "https://auth.example.com", "sub": "u1", "aud": "api", "exp": exp, "nonce": "n1" }),
        );
        assert_eq!(
            a.present(&request(Some(&format!("Bearer {id_tok}"))), &[])
                .await,
            Err(AuthError::InvalidToken {
                reason: "invalid_token_type"
            })
        );

        // 2. Real signed `at+jwt` missing `scope` fails CLOSED (`Some(vec![])`), not unnarrowed (`None`),
        //    and trims `sub` + carries `email_synced: true`.
        let at_no_scope = sign(
            Some("at+jwt"),
            json!({ "iss": "https://auth.example.com", "sub": " u1 ", "aud": "api", "exp": exp }),
        );
        let got = a
            .present(&request(Some(&format!("Bearer {at_no_scope}"))), &[])
            .await
            .unwrap();
        assert_eq!(
            got,
            Presented::Jwt {
                issuer: "https://auth.example.com".into(),
                subject: "u1".into(),
                name: None,
                email: None,
                email_synced: true,
                scopes: Some(vec![]),
                policy_claims: BTreeMap::new(),
                kid: Some("k1".into()),
            }
        );

        // 2b. Real signed `at+jwt` with `scope: "*"` strips wildcard and stays narrowed
        //     to empty (`Some(vec![])`), never widening to `None`.
        let at_star_scope = sign(
            Some("at+jwt"),
            json!({ "iss": "https://auth.example.com", "sub": "u1", "aud": "api", "exp": exp, "scope": "*" }),
        );
        let got_star = a
            .present(&request(Some(&format!("Bearer {at_star_scope}"))), &[])
            .await
            .unwrap();
        assert!(matches!(
            got_star,
            Presented::Jwt {
                scopes: Some(ref s),
                ..
            } if s.is_empty()
        ));

        // 3. Overlong subject (>256 bytes) is rejected.
        let long_sub = sign(
            Some("at+jwt"),
            json!({ "iss": "https://auth.example.com", "sub": "x".repeat(257), "aud": "api", "exp": exp }),
        );
        assert_eq!(
            a.present(&request(Some(&format!("Bearer {long_sub}"))), &[])
                .await,
            Err(AuthError::InvalidToken {
                reason: "invalid_subject"
            })
        );

        // 4. Revoking `k1` from JWKS invalidates the cached `at_no_scope` JWT on cache hit.
        *jwks_body.lock().unwrap() = json!({
            "keys": [{
                "kty": "OKP", "crv": "Ed25519", "kid": "k2",
                "use": "sig", "alg": "EdDSA", "x": PUB_X
            }]
        })
        .to_string();
        let state = &validators.get("https://auth.example.com").unwrap().state;
        assert!(state.refresh_for_unknown_kid("k2").await.is_some());
        assert_eq!(
            a.present(&request(Some(&format!("Bearer {at_no_scope}"))), &[])
                .await,
            Err(AuthError::InvalidToken {
                reason: "invalid_signature"
            })
        );
    }
}
