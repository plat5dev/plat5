use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::time::Duration;

use serde::Deserialize;

use crate::auth::jwt::DEFAULT_JWKS_MAX_STALE_TTL;
use crate::auth::{is_valid_claim_key, IssuerConfig};
use crate::authorizer::{AuthorizerSpec, DEFAULT_AUTHORIZER_AUTH_SCHEME};
use crate::client_ip::TrustedProxies;
use crate::duration::parse_duration;
use crate::gateway::signing::UpstreamSigner;
use crate::rate_limit::DEFAULT_KEY_PREFIX;

const DEFAULT_PORT: &str = "5001";
const DEFAULT_INTERNAL_PORT: &str = "8000";
const DEFAULT_SUBJECT_CLAIM: &str = "sub";
const DEFAULT_NAME_CLAIMS: &str = "name,preferred_username";
const DEFAULT_EMAIL_CLAIM: &str = "email";
const DEFAULT_EMAIL_VERIFIED_CLAIM: &str = "email_verified";
const DEFAULT_ADMIT_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
const DEFAULT_ADMIT_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(10);
const DEFAULT_AUTHORIZER_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_AUTHORIZER_CACHE_TTL: Duration = Duration::ZERO;
const DEFAULT_RATE_LIMIT_AUTH_FAILURE_REQUESTS: u64 = 60;
const DEFAULT_RATE_LIMIT_AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);

const SINGLE_ISSUER_ENV_VARS: &[&str] = &[
    "AUTH_ISSUER",
    "AUTH_JWKS_URI",
    "AUTH_ALLOWED_AUDIENCES",
    "AUTH_SUBJECT_CLAIM",
    "AUTH_NAME_CLAIMS",
    "AUTH_EMAIL_CLAIM",
    "AUTH_EMAIL_VERIFIED_CLAIM",
    "AUTH_TRUST_EMAIL_CLAIM",
    "AUTH_SCOPE_CLAIM",
    "AUTH_ALLOWED_TYP",
];
const MAX_IDP_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Process configuration loaded from environment (docs/reference/env.md#gateway).
#[derive(Clone, Debug)]
pub struct GatewayConfig {
    pub port: String,
    pub internal_port: String,
    /// The control plane's internal base URL (`CONTROL_PLANE_URL`): kinds, routes,
    /// and rate limits come from `{url}/internal/gateway`.
    pub control_plane_url: String,
    /// Valkey for rate-limit counters. None = rate limiting off (`RATE_LIMIT_ENABLED=false`).
    pub valkey_url: Option<String>,
    /// Key prefix for Valkey rate-limit counters (`VALKEY_KEY_PREFIX`).
    pub valkey_key_prefix: String,

    /// Trusted OIDC/JWT issuers (from `IDP_CONFIG_FILE` or single-issuer `AUTH_*` shorthand).
    pub issuers: Vec<IssuerConfig>,
    /// Maximum time cached JWKS stay trusted when the IdP JWKS endpoint is unreachable (`JWKS_MAX_STALE_TTL`).
    pub jwks_max_stale_ttl: Duration,

    /// Identity's internal base URL (`IDENTITY_INTERNAL_URL`); admit is at `/internal/admit`.
    pub identity_internal_url: String,

    /// How long an admit answer is kept (`ADMIT_CACHE_TTL`).
    pub admit_cache_ttl: Duration,
    /// How long a refusal is kept (`ADMIT_NEGATIVE_CACHE_TTL`).
    pub admit_negative_cache_ttl: Duration,

    pub rate_limit_auth_failure_requests: u64,
    pub rate_limit_auth_failure_window_seconds: u64,

    /// Audit's internal base URL. None = audit off (`AUDIT_MODE=off`).
    pub audit_url: Option<String>,
    /// Audit delivery mode (`AUDIT_MODE`): `sync` (default), `async`, or `off`.
    pub audit_mode: crate::audit::AuditMode,

    /// Proxies whose `X-Forwarded-For` names the client (`TRUSTED_PROXIES`).
    /// Empty = the TCP peer is the client.
    pub trusted_proxies: TrustedProxies,

    /// Optional Ed25519 signer for outgoing upstream requests (`UPSTREAM_SIGNING_KEY`).
    pub upstream_signer: Option<UpstreamSigner>,

    /// Allowed CORS origins (`CORS_ALLOWED_ORIGINS`). `["*"]` allows any origin; empty allows none.
    pub cors_allowed_origins: Vec<String>,
    /// Extra request headers allowed on CORS preflight (`CORS_ALLOWED_HEADERS`).
    pub cors_allowed_headers: Vec<String>,

    /// Optional external AuthZEN 1.0 PDP wiring (`AUTHORIZER_*`).
    /// Activated whenever the loaded control-plane snapshot enables `authorizer`.
    pub authorizer: Option<AuthorizerSpec>,
}

#[derive(Debug)]
pub enum GatewayConfigError {
    Missing(&'static str),
    Invalid { key: &'static str, message: String },
}

impl std::fmt::Display for GatewayConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GatewayConfigError::Missing(key) => write!(f, "{key} is not set"),
            GatewayConfigError::Invalid { key, message } => write!(f, "invalid {key}: {message}"),
        }
    }
}

impl std::error::Error for GatewayConfigError {}

impl GatewayConfig {
    pub fn from_env() -> Result<Self, GatewayConfigError> {
        let issuers = load_issuers_from_env()?;
        let jwks_max_stale_ttl =
            parse_jwks_max_stale_ttl(env::var("JWKS_MAX_STALE_TTL").ok().as_deref())?;
        let identity_internal_url = base_url(require_env("IDENTITY_INTERNAL_URL")?);
        let control_plane_url = base_url(require_env("CONTROL_PLANE_URL")?);
        let valkey_url = optional_module_url(
            "RATE_LIMIT_ENABLED",
            "VALKEY_URL",
            env::var("RATE_LIMIT_ENABLED").ok().as_deref(),
            env::var("VALKEY_URL").ok().as_deref(),
            false,
        )?;
        let (audit_mode, audit_url) = parse_audit_config(
            env::var("AUDIT_MODE").ok().as_deref(),
            env::var("AUDIT_URL").ok().as_deref(),
        )?;
        let rate_limit_auth_failure_requests = parse_u64_env(
            "RATE_LIMIT_AUTH_FAILURE_REQUESTS",
            DEFAULT_RATE_LIMIT_AUTH_FAILURE_REQUESTS,
        )?;
        let rate_limit_auth_failure_window = positive_duration_env(
            "RATE_LIMIT_AUTH_FAILURE_WINDOW",
            DEFAULT_RATE_LIMIT_AUTH_FAILURE_WINDOW,
        )?;

        let trusted_proxies = TrustedProxies::parse(
            &env::var("TRUSTED_PROXIES").unwrap_or_default(),
        )
        .map_err(|message| GatewayConfigError::Invalid {
            key: "TRUSTED_PROXIES",
            message,
        })?;
        let valkey_key_prefix = parse_key_prefix(env::var("VALKEY_KEY_PREFIX").ok().as_deref())?;
        let upstream_signer = parse_upstream_signer(
            env::var("UPSTREAM_SIGNING_KEY").ok().as_deref(),
            env::var("UPSTREAM_SIGNING_KEY_ID").ok().as_deref(),
        )?;
        let cors_allowed_origins =
            parse_cors_origins(env::var("CORS_ALLOWED_ORIGINS").ok().as_deref())?;
        let cors_allowed_headers =
            parse_cors_headers(env::var("CORS_ALLOWED_HEADERS").ok().as_deref())?;
        let authorizer = parse_authorizer_env(
            env::var("AUTHORIZER_URL").ok().as_deref(),
            env::var("AUTHORIZER_TOKEN").ok().as_deref(),
            env::var("AUTHORIZER_AUTH_SCHEME").ok().as_deref(),
            env::var("AUTHORIZER_TIMEOUT").ok().as_deref(),
            env::var("AUTHORIZER_CACHE_TTL").ok().as_deref(),
            env::var("AUTHORIZER_NEGATIVE_CACHE_TTL").ok().as_deref(),
        )?;

        let port = env::var("PORT").unwrap_or_else(|_| DEFAULT_PORT.to_string());
        let internal_port =
            env::var("INTERNAL_PORT").unwrap_or_else(|_| DEFAULT_INTERNAL_PORT.to_string());
        if port.trim() == internal_port.trim() {
            return Err(GatewayConfigError::Invalid {
                key: "INTERNAL_PORT",
                message: format!("must differ from PORT ({port})"),
            });
        }

        Ok(Self {
            port,
            internal_port,
            control_plane_url,
            valkey_url,
            valkey_key_prefix,

            issuers,
            jwks_max_stale_ttl,

            identity_internal_url,

            admit_cache_ttl: duration_env("ADMIT_CACHE_TTL", DEFAULT_ADMIT_CACHE_TTL)?,
            admit_negative_cache_ttl: duration_env(
                "ADMIT_NEGATIVE_CACHE_TTL",
                DEFAULT_ADMIT_NEGATIVE_CACHE_TTL,
            )?,

            rate_limit_auth_failure_requests,
            rate_limit_auth_failure_window_seconds: rate_limit_auth_failure_window.as_secs(),

            audit_url,
            audit_mode,
            trusted_proxies,
            upstream_signer,
            cors_allowed_origins,
            cors_allowed_headers,
            authorizer,
        })
    }
}

fn load_issuers_from_env() -> Result<Vec<IssuerConfig>, GatewayConfigError> {
    let idp_file = env::var("IDP_CONFIG_FILE")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());

    if let Some(path) = idp_file {
        for var in SINGLE_ISSUER_ENV_VARS {
            if let Ok(val) = env::var(var) {
                if !val.trim().is_empty() {
                    return Err(GatewayConfigError::Invalid {
                        key: "IDP_CONFIG_FILE",
                        message: format!(
                            "cannot be combined with {var}; configure all issuers inside IDP_CONFIG_FILE"
                        ),
                    });
                }
            }
        }
        let meta = fs::metadata(&path).map_err(|e| GatewayConfigError::Invalid {
            key: "IDP_CONFIG_FILE",
            message: format!("stat {path:?}: {e}"),
        })?;
        if meta.len() > MAX_IDP_CONFIG_FILE_BYTES {
            return Err(GatewayConfigError::Invalid {
                key: "IDP_CONFIG_FILE",
                message: format!("file exceeds {MAX_IDP_CONFIG_FILE_BYTES} bytes"),
            });
        }
        let raw = fs::read_to_string(&path).map_err(|e| GatewayConfigError::Invalid {
            key: "IDP_CONFIG_FILE",
            message: format!("read {path:?}: {e}"),
        })?;
        return parse_idp_config(&raw);
    }

    let issuer = require_env("AUTH_ISSUER")?;
    if let Err(message) = validate_strict_http_url(&issuer, false) {
        return Err(GatewayConfigError::Invalid {
            key: "AUTH_ISSUER",
            message,
        });
    }
    let jwks_uri = env::var("AUTH_JWKS_URI")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    if let Some(ref uri) = jwks_uri {
        if let Err(message) = validate_strict_http_url(uri, true) {
            return Err(GatewayConfigError::Invalid {
                key: "AUTH_JWKS_URI",
                message,
            });
        }
    }
    let audiences = parse_audiences(&require_env("AUTH_ALLOWED_AUDIENCES")?)?;
    let subject_claim = match env::var("AUTH_SUBJECT_CLAIM") {
        Ok(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim().to_string();
            if !is_valid_claim_key(&trimmed) {
                return Err(GatewayConfigError::Invalid {
                    key: "AUTH_SUBJECT_CLAIM",
                    message: "must be 1..256 visible ASCII bytes".to_string(),
                });
            }
            trimmed
        }
        _ => DEFAULT_SUBJECT_CLAIM.to_string(),
    };
    let name_claims = match env::var("AUTH_NAME_CLAIMS") {
        Ok(raw) if raw.trim().eq_ignore_ascii_case("none") => Vec::new(),
        Ok(raw) if !raw.trim().is_empty() => parse_name_claims(&raw)?,
        _ => parse_name_claims(DEFAULT_NAME_CLAIMS)?,
    };
    // Unset or empty -> default "email" (safe under Compose `${AUTH_EMAIL_CLAIM:-}`);
    // "off" / "false" / "none" disables email syncing.
    let email_claim = match env::var("AUTH_EMAIL_CLAIM") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Some(DEFAULT_EMAIL_CLAIM.to_string())
            } else if matches!(
                trimmed.to_ascii_lowercase().as_str(),
                "off" | "false" | "none"
            ) {
                None
            } else if !is_valid_claim_key(trimmed) {
                return Err(GatewayConfigError::Invalid {
                    key: "AUTH_EMAIL_CLAIM",
                    message: "must be off, empty, or 1..256 visible ASCII bytes".to_string(),
                });
            } else {
                Some(trimmed.to_string())
            }
        }
        Err(_) => Some(DEFAULT_EMAIL_CLAIM.to_string()),
    };
    let email_verified_claim = match env::var("AUTH_EMAIL_VERIFIED_CLAIM") {
        Ok(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim().to_string();
            if !is_valid_claim_key(&trimmed) {
                return Err(GatewayConfigError::Invalid {
                    key: "AUTH_EMAIL_VERIFIED_CLAIM",
                    message: "must be 1..256 visible ASCII bytes".to_string(),
                });
            }
            trimmed
        }
        _ => DEFAULT_EMAIL_VERIFIED_CLAIM.to_string(),
    };
    let trust_email_claim = match env::var("AUTH_TRUST_EMAIL_CLAIM")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        None | Some("") | Some("false") => false,
        Some("true") => true,
        Some(other) => {
            return Err(GatewayConfigError::Invalid {
                key: "AUTH_TRUST_EMAIL_CLAIM",
                message: format!("must be true or false, got {other:?}"),
            })
        }
    };
    let scope_claim = parse_scope_claim(env::var("AUTH_SCOPE_CLAIM").ok().as_deref())?;
    let allowed_typ = parse_allowed_typ_env(env::var("AUTH_ALLOWED_TYP").ok().as_deref())?;

    Ok(vec![IssuerConfig {
        name: "default".to_string(),
        issuer,
        jwks_uri,
        audiences,
        subject_claim,
        name_claims,
        email_claim,
        email_verified_claim,
        trust_email_claim,
        scope_claim,
        allowed_typ,
        policy_claims: BTreeMap::new(),
    }])
}

/// Rejects any `null` value in a parsed YAML/JSON `IDP_CONFIG_FILE` tree so
/// `email_claim: null` and other explicit `null` fields fail deterministically
/// (matching `schema/idp_auth.json`, where no property is nullable).
fn reject_yaml_nulls(val: &serde_yaml::Value, path: &str) -> Result<(), String> {
    match val {
        serde_yaml::Value::Null => {
            if path.is_empty() {
                Err("idp config must be a YAML/JSON object".to_string())
            } else {
                Err(format!("{path} must not be null"))
            }
        }
        serde_yaml::Value::Sequence(items) => {
            for (i, item) in items.iter().enumerate() {
                reject_yaml_nulls(item, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        serde_yaml::Value::Mapping(map) => {
            for (k, v) in map {
                let key = k.as_str().unwrap_or("<key>");
                let child = if path.is_empty() {
                    key.to_string()
                } else {
                    format!("{path}.{key}")
                };
                reject_yaml_nulls(v, &child)?;
            }
            Ok(())
        }
        serde_yaml::Value::Tagged(tagged) => reject_yaml_nulls(&tagged.value, path),
        _ => Ok(()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdpConfigDoc {
    issuers: Vec<IssuerDoc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerDoc {
    name: String,
    issuer: String,
    #[serde(default)]
    jwks_uri: Option<String>,
    audiences: Vec<String>,
    #[serde(default)]
    subject_claim: Option<String>,
    #[serde(default)]
    name_claims: Option<Vec<String>>,
    #[serde(default)]
    email_claim: Option<String>,
    #[serde(default)]
    email_verified_claim: Option<String>,
    #[serde(default)]
    trust_email_claim: bool,
    #[serde(default)]
    scope_claim: Option<String>,
    #[serde(default)]
    allowed_typ: Option<Vec<String>>,
    #[serde(default)]
    policy_claims: BTreeMap<String, String>,
}

/// Parses and validates an `IDP_CONFIG_FILE` (YAML or JSON) matching `schema/idp_auth.json`.
pub fn parse_idp_config(raw: &str) -> Result<Vec<IssuerConfig>, GatewayConfigError> {
    let err = |msg: String| GatewayConfigError::Invalid {
        key: "IDP_CONFIG_FILE",
        message: msg,
    };
    let val: serde_yaml::Value = serde_yaml::from_str(raw).map_err(|e| err(e.to_string()))?;
    reject_yaml_nulls(&val, "").map_err(err)?;
    let doc: IdpConfigDoc = serde_yaml::from_value(val).map_err(|e| err(e.to_string()))?;
    if doc.issuers.is_empty() || doc.issuers.len() > 32 {
        return Err(err("issuers must contain between 1 and 32 entries".into()));
    }
    let mut seen_names = HashSet::with_capacity(doc.issuers.len());
    let mut seen_issuers = HashSet::with_capacity(doc.issuers.len());
    let mut out = Vec::with_capacity(doc.issuers.len());

    for (idx, item) in doc.issuers.into_iter().enumerate() {
        let prefix = format!("issuers[{idx}]");
        if !is_valid_issuer_name(&item.name) {
            return Err(err(format!(
                "{prefix}.name {:?} must match ^[a-z][a-z0-9_-]{{0,63}}$",
                item.name
            )));
        }
        if !seen_names.insert(item.name.clone()) {
            return Err(err(format!("{prefix}.name {:?} is duplicated", item.name)));
        }
        if let Err(msg) = validate_strict_http_url(&item.issuer, false) {
            return Err(err(format!("{prefix}.issuer {:?}: {msg}", item.issuer)));
        }
        if !seen_issuers.insert(item.issuer.clone()) {
            return Err(err(format!(
                "{prefix}.issuer {:?} is duplicated",
                item.issuer
            )));
        }
        if let Some(ref uri) = item.jwks_uri {
            if let Err(msg) = validate_strict_http_url(uri, true) {
                return Err(err(format!("{prefix}.jwks_uri {uri:?}: {msg}")));
            }
        }
        if item.audiences.is_empty() || item.audiences.len() > 16 {
            return Err(err(format!(
                "{prefix}.audiences must contain between 1 and 16 entries"
            )));
        }
        let mut seen_auds = HashSet::with_capacity(item.audiences.len());
        let mut audiences = Vec::with_capacity(item.audiences.len());
        for aud in item.audiences {
            let trimmed = aud.trim().to_string();
            if aud.len() > 256 || trimmed.is_empty() {
                return Err(err(format!(
                    "{prefix}.audiences entries must be 1..256 non-whitespace characters"
                )));
            }
            if trimmed == "*" {
                return Err(err(format!(
                    "{prefix}.audiences must not contain wildcard \"*\""
                )));
            }
            if !seen_auds.insert(trimmed.clone()) {
                return Err(err(format!(
                    "{prefix}.audiences contains duplicate {trimmed:?}"
                )));
            }
            audiences.push(trimmed);
        }

        let subject_claim = match item.subject_claim {
            None => DEFAULT_SUBJECT_CLAIM.to_string(),
            Some(s) => {
                if !is_valid_claim_key(&s) {
                    return Err(err(format!("{prefix}.subject_claim {s:?} is invalid")));
                }
                s
            }
        };

        let name_claims = match item.name_claims {
            None => vec!["name".to_string(), "preferred_username".to_string()],
            Some(list) => {
                if list.len() > 16 {
                    return Err(err(format!(
                        "{prefix}.name_claims allows at most 16 entries"
                    )));
                }
                let mut seen = HashSet::with_capacity(list.len());
                for k in &list {
                    if !is_valid_claim_key(k) {
                        return Err(err(format!("{prefix}.name_claims entry {k:?} is invalid")));
                    }
                    if !seen.insert(k.as_str()) {
                        return Err(err(format!("{prefix}.name_claims duplicate {k:?}")));
                    }
                }
                list
            }
        };

        let email_claim = match item.email_claim {
            None => Some(DEFAULT_EMAIL_CLAIM.to_string()),
            Some(s) if s.is_empty() => None,
            Some(s) => {
                if !is_valid_claim_key(&s) {
                    return Err(err(format!("{prefix}.email_claim {s:?} is invalid")));
                }
                Some(s)
            }
        };

        let email_verified_claim = match item.email_verified_claim {
            None => DEFAULT_EMAIL_VERIFIED_CLAIM.to_string(),
            Some(s) => {
                if !is_valid_claim_key(&s) {
                    return Err(err(format!(
                        "{prefix}.email_verified_claim {s:?} is invalid"
                    )));
                }
                s
            }
        };

        let scope_claim = match item.scope_claim {
            None => None,
            Some(s) if s.is_empty() => None,
            Some(s) => {
                if !is_valid_claim_key(&s) {
                    return Err(err(format!("{prefix}.scope_claim {s:?} is invalid")));
                }
                Some(s)
            }
        };

        let allowed_typ = match item.allowed_typ {
            None => None,
            Some(list) => {
                Some(validate_allowed_typ(list, &format!("{prefix}.allowed_typ")).map_err(err)?)
            }
        };

        if item.policy_claims.len() > 32 {
            return Err(err(format!(
                "{prefix}.policy_claims allows at most 32 mappings"
            )));
        }
        for (logical, idp_key) in &item.policy_claims {
            if !is_valid_claim_key(logical) || !is_valid_claim_key(idp_key) {
                return Err(err(format!(
                    "{prefix}.policy_claims entry {logical:?} -> {idp_key:?} is invalid"
                )));
            }
        }

        out.push(IssuerConfig {
            name: item.name,
            issuer: item.issuer,
            jwks_uri: item.jwks_uri,
            audiences,
            subject_claim,
            name_claims,
            email_claim,
            email_verified_claim,
            trust_email_claim: item.trust_email_claim,
            scope_claim,
            allowed_typ,
            policy_claims: item.policy_claims,
        });
    }
    Ok(out)
}

fn is_valid_issuer_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

fn validate_strict_http_url(raw: &str, allow_query: bool) -> Result<(), String> {
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .ok_or_else(|| "must be an http:// or https:// URL".to_string())?;
    if raw
        .chars()
        .any(|c| c <= '\x20' || c == '\x7f' || c.is_whitespace() || c.is_control())
    {
        return Err("must not contain whitespace or control characters".to_string());
    }
    if rest.is_empty() || rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('#') {
        return Err("must include a non-empty host".to_string());
    }
    if raw.contains('\\') {
        return Err("must not contain backslashes".to_string());
    }
    if raw.contains('#') {
        return Err("must not contain a fragment".to_string());
    }
    if !allow_query && raw.contains('?') {
        return Err("must not contain a query string".to_string());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.contains('@') {
        return Err("must not contain userinfo".to_string());
    }
    if authority.ends_with(':') {
        return Err("must not contain an empty port".to_string());
    }
    let parsed = reqwest::Url::parse(raw).map_err(|e| format!("invalid URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none_or(str::is_empty) {
        return Err("must be an http:// or https:// URL with a non-empty host".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("must not contain userinfo".to_string());
    }
    if parsed.fragment().is_some() {
        return Err("must not contain a fragment".to_string());
    }
    if !allow_query && parsed.query().is_some() {
        return Err("must not contain a query string".to_string());
    }
    if parsed.port() == Some(0) {
        return Err("invalid port \"0\"".to_string());
    }
    Ok(())
}

/// Comma-separated non-empty audiences; wildcard `*` is forbidden (Level 3.3).
fn parse_audiences(raw: &str) -> Result<Vec<String>, GatewayConfigError> {
    let mut list = Vec::new();
    let mut seen = HashSet::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if item == "*" {
            return Err(GatewayConfigError::Invalid {
                key: "AUTH_ALLOWED_AUDIENCES",
                message: "wildcard \"*\" is forbidden; list explicit audiences".to_string(),
            });
        }
        if item.len() > 256 {
            return Err(GatewayConfigError::Invalid {
                key: "AUTH_ALLOWED_AUDIENCES",
                message: "each audience must be at most 256 characters".to_string(),
            });
        }
        if seen.insert(item.to_string()) {
            list.push(item.to_string());
        }
    }
    if list.is_empty() {
        return Err(GatewayConfigError::Invalid {
            key: "AUTH_ALLOWED_AUDIENCES",
            message: "list at least one explicit audience".to_string(),
        });
    }
    if list.len() > 16 {
        return Err(GatewayConfigError::Invalid {
            key: "AUTH_ALLOWED_AUDIENCES",
            message: "at most 16 audiences allowed".to_string(),
        });
    }
    Ok(list)
}

fn parse_name_claims(raw: &str) -> Result<Vec<String>, GatewayConfigError> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !is_valid_claim_key(item) {
            return Err(GatewayConfigError::Invalid {
                key: "AUTH_NAME_CLAIMS",
                message: format!("invalid claim key {item:?}"),
            });
        }
        if seen.insert(item.to_string()) {
            out.push(item.to_string());
        }
    }
    Ok(out)
}

fn parse_scope_claim(raw: Option<&str>) -> Result<Option<String>, GatewayConfigError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !is_valid_claim_key(val) {
        return Err(GatewayConfigError::Invalid {
            key: "AUTH_SCOPE_CLAIM",
            message: format!("invalid claim key {val:?}"),
        });
    }
    Ok(Some(val.to_string()))
}

fn parse_allowed_typ_env(raw: Option<&str>) -> Result<Option<Vec<String>>, GatewayConfigError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let items: Vec<String> = val
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    validate_allowed_typ(items, "AUTH_ALLOWED_TYP")
        .map(Some)
        .map_err(|message| GatewayConfigError::Invalid {
            key: "AUTH_ALLOWED_TYP",
            message,
        })
}

fn validate_allowed_typ(items: Vec<String>, label: &str) -> Result<Vec<String>, String> {
    if items.is_empty() || items.len() > 16 {
        return Err(format!("{label} must contain between 1 and 16 entries"));
    }
    let mut seen = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let trimmed = raw.trim();
        if raw.len() > 64
            || trimmed.is_empty()
            || !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(format!(
                "{label} entries must be 1..64 visible ASCII characters"
            ));
        }
        let norm = crate::auth::jwt::normalize_typ(trimmed);
        if norm.is_empty() {
            return Err(format!(
                "{label} entries must not be empty after stripping application/ prefix"
            ));
        }
        if !seen.insert(norm.clone()) {
            return Err(format!("{label} contains duplicate {trimmed:?}"));
        }
        out.push(norm);
    }
    Ok(out)
}

fn base_url(raw: String) -> String {
    raw.trim().trim_end_matches('/').to_string()
}

fn require_env(key: &'static str) -> Result<String, GatewayConfigError> {
    require_non_empty(key, env::var(key))
}

fn require_non_empty(
    key: &'static str,
    raw: Result<String, env::VarError>,
) -> Result<String, GatewayConfigError> {
    let val = raw.map_err(|_| GatewayConfigError::Missing(key))?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(GatewayConfigError::Invalid {
            key,
            message: "must not be empty".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

fn parse_u64_env(key: &'static str, default: u64) -> Result<u64, GatewayConfigError> {
    match env::var(key) {
        Ok(raw) => raw.trim().parse().map_err(|e| GatewayConfigError::Invalid {
            key,
            message: format!("{e}"),
        }),
        Err(_) => Ok(default),
    }
}

fn duration_env(key: &'static str, default: Duration) -> Result<Duration, GatewayConfigError> {
    match env::var(key) {
        Ok(raw) => parse_duration(&raw).ok_or_else(|| GatewayConfigError::Invalid {
            key,
            message: format!("{raw:?} is not a duration such as 10s or 5m"),
        }),
        Err(_) => Ok(default),
    }
}

fn positive_duration_env(
    key: &'static str,
    default: Duration,
) -> Result<Duration, GatewayConfigError> {
    match env::var(key) {
        Ok(raw) => parse_positive_duration(key, &raw),
        Err(_) => Ok(default),
    }
}

const MAX_TIMEOUT_DURATION_MS: u64 = 36_500 * 86_400 * 1_000;

/// Parses a positive timeout duration supporting `ms`, `s`, `m`, `h`, and `d`
/// (matching identity and operator `AUTHORIZER_TIMEOUT` parsing), rejecting zero,
/// negative, leading zeros, invalid units, and values exceeding `36500d`.
fn parse_positive_timeout_duration(
    key: &'static str,
    raw: &str,
) -> Result<Duration, GatewayConfigError> {
    let s = raw.trim();
    let (num_part, mult_ms): (&str, u64) = if let Some(n) = s.strip_suffix("ms") {
        (n, 1)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1_000)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60_000)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3_600_000)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86_400_000)
    } else {
        return Err(GatewayConfigError::Invalid {
            key,
            message: format!("{raw:?} is not a positive duration such as 500ms, 2s, 1m, 1h, or 1d"),
        });
    };
    let bytes = num_part.as_bytes();
    if bytes.is_empty()
        || !(b'1'..=b'9').contains(&bytes[0])
        || !bytes[1..].iter().all(u8::is_ascii_digit)
    {
        return Err(GatewayConfigError::Invalid {
            key,
            message: format!("{raw:?} is not a positive duration such as 500ms, 2s, 1m, 1h, or 1d"),
        });
    }
    let n = num_part
        .parse::<u64>()
        .ok()
        .filter(|&v| v > 0 && v <= MAX_TIMEOUT_DURATION_MS / mult_ms)
        .ok_or_else(|| GatewayConfigError::Invalid {
            key,
            message: format!("{raw:?} exceeds maximum duration (36500d)"),
        })?;
    Ok(Duration::from_millis(n * mult_ms))
}

fn parse_positive_duration(key: &'static str, raw: &str) -> Result<Duration, GatewayConfigError> {
    let duration = parse_duration(raw).ok_or_else(|| GatewayConfigError::Invalid {
        key,
        message: format!("{raw:?} is not a duration such as 10s or 5m"),
    })?;
    if duration < Duration::from_secs(1) {
        return Err(GatewayConfigError::Invalid {
            key,
            message: "must be at least 1s".to_string(),
        });
    }
    Ok(duration)
}

fn parse_jwks_max_stale_ttl(raw: Option<&str>) -> Result<Duration, GatewayConfigError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(DEFAULT_JWKS_MAX_STALE_TTL),
        Some(v) => parse_positive_duration("JWKS_MAX_STALE_TTL", v),
    }
}

/// Fail-closed module switch (`RATE_LIMIT_ENABLED`): on unless
/// explicitly `"false"`. When on, its backing URL is required so a forgotten
/// URL fails boot instead of silently disabling the module.
fn optional_module_url(
    enabled_key: &'static str,
    url_key: &'static str,
    enabled: Option<&str>,
    url: Option<&str>,
    strip_trailing_slash: bool,
) -> Result<Option<String>, GatewayConfigError> {
    match enabled.map(str::trim) {
        None | Some("") | Some("true") => {}
        Some("false") => return Ok(None),
        Some(other) => {
            return Err(GatewayConfigError::Invalid {
                key: enabled_key,
                message: format!("must be true or false, got {other:?}"),
            })
        }
    }
    match url.map(str::trim) {
        Some(u) if !u.is_empty() => Ok(Some(if strip_trailing_slash {
            u.trim_end_matches('/').to_string()
        } else {
            u.to_string()
        })),
        _ => Err(GatewayConfigError::Missing(url_key)),
    }
}

fn parse_key_prefix(raw: Option<&str>) -> Result<String, GatewayConfigError> {
    let Some(raw) = raw.filter(|s| !s.trim().is_empty()) else {
        return Ok(DEFAULT_KEY_PREFIX.to_string());
    };
    if !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(GatewayConfigError::Invalid {
            key: "VALKEY_KEY_PREFIX",
            message: "must be visible ASCII without whitespace".to_string(),
        });
    }
    Ok(raw.to_string())
}

/// Parse `AUDIT_MODE` (`sync` | `async` | `off`, default `sync`) and require
/// `AUDIT_URL` unless `AUDIT_MODE=off` so a forgotten URL fails boot closed.
fn parse_audit_config(
    mode_raw: Option<&str>,
    url_raw: Option<&str>,
) -> Result<(crate::audit::AuditMode, Option<String>), GatewayConfigError> {
    let mode = match mode_raw.map(str::trim) {
        None | Some("") | Some("sync") => crate::audit::AuditMode::Sync,
        Some("async") => crate::audit::AuditMode::Async,
        Some("off") => return Ok((crate::audit::AuditMode::Off, None)),
        Some(other) => {
            return Err(GatewayConfigError::Invalid {
                key: "AUDIT_MODE",
                message: format!("must be sync, async, or off, got {other:?}"),
            })
        }
    };
    match url_raw.map(str::trim) {
        Some(u) if !u.is_empty() => Ok((mode, Some(u.trim_end_matches('/').to_string()))),
        _ => Err(GatewayConfigError::Missing("AUDIT_URL")),
    }
}

const MAX_CORS_ORIGINS: usize = 100;
const MAX_CORS_HEADERS: usize = 32;

/// Parse `CORS_ALLOWED_ORIGINS`: comma-separated origins, or `*` alone.
/// Empty or unset allows no cross-origin requests.
fn parse_cors_origins(raw: Option<&str>) -> Result<Vec<String>, GatewayConfigError> {
    let items: Vec<String> = raw
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if items.is_empty() {
        return Ok(Vec::new());
    }
    if items.len() > MAX_CORS_ORIGINS {
        return Err(GatewayConfigError::Invalid {
            key: "CORS_ALLOWED_ORIGINS",
            message: format!("at most {MAX_CORS_ORIGINS} origins allowed"),
        });
    }
    if items.iter().any(|o| o == "*") {
        if items.len() > 1 {
            return Err(GatewayConfigError::Invalid {
                key: "CORS_ALLOWED_ORIGINS",
                message: "\"*\" must appear alone".to_string(),
            });
        }
        return Ok(items);
    }
    let mut seen = std::collections::HashSet::with_capacity(items.len());
    for origin in &items {
        if !is_valid_origin(origin) {
            return Err(GatewayConfigError::Invalid {
                key: "CORS_ALLOWED_ORIGINS",
                message: format!(
                    "origin {origin:?} must be lowercase http://host[:port] or https://host[:port] with no path"
                ),
            });
        }
        if !seen.insert(origin.as_str()) {
            return Err(GatewayConfigError::Invalid {
                key: "CORS_ALLOWED_ORIGINS",
                message: format!("duplicate origin {origin:?}"),
            });
        }
    }
    Ok(items)
}

fn is_valid_origin(origin: &str) -> bool {
    let rest = if let Some(r) = origin.strip_prefix("https://") {
        r
    } else if let Some(r) = origin.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    if rest.is_empty() || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return false;
    }
    let (host, port) = if let Some(after_open) = rest.strip_prefix('[') {
        let Some((h, tail)) = after_open.split_once(']') else {
            return false;
        };
        if h.is_empty() || h.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if tail.is_empty() {
            (h, None)
        } else if let Some(p) = tail.strip_prefix(':') {
            (h, Some(p))
        } else {
            return false;
        }
    } else {
        let (h, p) = match rest.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        };
        if h.is_empty()
            || !h
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
        {
            return false;
        }
        (h, p)
    };
    if host.is_empty() {
        return false;
    }
    if let Some(p) = port {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if p.parse::<u16>().ok().filter(|&n| n > 0).is_none() {
            return false;
        }
    }
    true
}

/// Parse `CORS_ALLOWED_HEADERS`: comma-separated lowercase HTTP header names.
fn parse_cors_headers(raw: Option<&str>) -> Result<Vec<String>, GatewayConfigError> {
    let items: Vec<String> = raw
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if items.len() > MAX_CORS_HEADERS {
        return Err(GatewayConfigError::Invalid {
            key: "CORS_ALLOWED_HEADERS",
            message: format!("at most {MAX_CORS_HEADERS} headers allowed"),
        });
    }
    let mut seen = std::collections::HashSet::with_capacity(items.len());
    for header in &items {
        if header.len() > 128
            || !header
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return Err(GatewayConfigError::Invalid {
                key: "CORS_ALLOWED_HEADERS",
                message: format!("header {header:?} must be lowercase [a-z0-9-]"),
            });
        }
        if !seen.insert(header.as_str()) {
            return Err(GatewayConfigError::Invalid {
                key: "CORS_ALLOWED_HEADERS",
                message: format!("duplicate header {header:?}"),
            });
        }
    }
    Ok(items)
}

fn parse_upstream_signer(
    key_raw: Option<&str>,
    kid_raw: Option<&str>,
) -> Result<Option<UpstreamSigner>, GatewayConfigError> {
    let key = key_raw.map(str::trim).filter(|s| !s.is_empty());
    let kid = kid_raw.map(str::trim).filter(|s| !s.is_empty());
    let Some(seed) = key else {
        if kid.is_some() {
            return Err(GatewayConfigError::Invalid {
                key: "UPSTREAM_SIGNING_KEY_ID",
                message: "cannot be set without UPSTREAM_SIGNING_KEY".to_string(),
            });
        }
        return Ok(None);
    };
    if let Some(kid_val) = kid {
        if let Err(message) = crate::gateway::signing::validate_kid(kid_val) {
            return Err(GatewayConfigError::Invalid {
                key: "UPSTREAM_SIGNING_KEY_ID",
                message,
            });
        }
    }
    UpstreamSigner::from_seed_b64url(seed, kid)
        .map(Some)
        .map_err(|message| GatewayConfigError::Invalid {
            key: "UPSTREAM_SIGNING_KEY",
            message,
        })
}

/// RFC 7235 / RFC 9110 `auth-scheme = token` (`1*tchar`), bounded to 64 bytes.
fn is_valid_auth_scheme(scheme: &str) -> bool {
    !scheme.is_empty() && scheme.len() <= 64 && scheme.bytes().all(is_http_tchar)
}

fn is_http_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

fn parse_authorizer_auth_scheme(raw: Option<&str>) -> Result<String, GatewayConfigError> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_AUTHORIZER_AUTH_SCHEME.to_string());
    };
    if raw.is_empty() {
        return Ok(DEFAULT_AUTHORIZER_AUTH_SCHEME.to_string());
    }
    if !is_valid_auth_scheme(raw) {
        return Err(GatewayConfigError::Invalid {
            key: "AUTHORIZER_AUTH_SCHEME",
            message: format!(
                "{raw:?} must be a valid RFC 7235 auth-scheme token (1..64 HTTP token characters, no whitespace or control characters)"
            ),
        });
    }
    Ok(raw.to_string())
}

fn parse_authorizer_env(
    url_raw: Option<&str>,
    token_raw: Option<&str>,
    auth_scheme_raw: Option<&str>,
    timeout_raw: Option<&str>,
    cache_ttl_raw: Option<&str>,
    neg_cache_ttl_raw: Option<&str>,
) -> Result<Option<AuthorizerSpec>, GatewayConfigError> {
    let auth_scheme = parse_authorizer_auth_scheme(auth_scheme_raw)?;
    let timeout = match timeout_raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_AUTHORIZER_TIMEOUT,
        Some(raw) => parse_positive_timeout_duration("AUTHORIZER_TIMEOUT", raw)?,
    };
    let cache_ttl = match cache_ttl_raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_AUTHORIZER_CACHE_TTL,
        Some(raw) => parse_duration(raw).ok_or_else(|| GatewayConfigError::Invalid {
            key: "AUTHORIZER_CACHE_TTL",
            message: format!("{raw:?} is not a duration such as 0s or 5s"),
        })?,
    };
    let negative_cache_ttl = match neg_cache_ttl_raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_AUTHORIZER_CACHE_TTL,
        Some(raw) => parse_duration(raw).ok_or_else(|| GatewayConfigError::Invalid {
            key: "AUTHORIZER_NEGATIVE_CACHE_TTL",
            message: format!("{raw:?} is not a duration such as 0s or 5s"),
        })?,
    };

    if let Some(raw_tok) = token_raw {
        if raw_tok.chars().any(char::is_control) {
            return Err(GatewayConfigError::Invalid {
                key: "AUTHORIZER_TOKEN",
                message: "must not contain control characters".to_string(),
            });
        }
    }
    let trimmed_token = token_raw.map(str::trim).filter(|s| !s.is_empty());

    if let Some(raw) = url_raw {
        if raw.chars().any(char::is_control) {
            return Err(GatewayConfigError::Invalid {
                key: "AUTHORIZER_URL",
                message: format!("{raw:?} must not contain control characters"),
            });
        }
    }
    let trimmed_url = url_raw.map(str::trim).filter(|s| !s.is_empty());

    let Some(raw_url) = trimmed_url else {
        if trimmed_token.is_some() {
            return Err(GatewayConfigError::Invalid {
                key: "AUTHORIZER_TOKEN",
                message: "cannot be set without AUTHORIZER_URL".to_string(),
            });
        }
        return Ok(None);
    };

    let after_scheme = raw_url
        .strip_prefix("http://")
        .or_else(|| raw_url.strip_prefix("https://"));
    let Some(rest) = after_scheme else {
        return Err(GatewayConfigError::Invalid {
            key: "AUTHORIZER_URL",
            message: format!(
                "{raw_url:?} must be an http:// or https:// base URL with a host and without credentials, query, or fragment"
            ),
        });
    };
    if rest.is_empty()
        || rest.starts_with('/')
        || raw_url.bytes().any(|b| b.is_ascii_whitespace())
        || raw_url.contains('?')
        || raw_url.contains('#')
    {
        return Err(GatewayConfigError::Invalid {
            key: "AUTHORIZER_URL",
            message: format!(
                "{raw_url:?} must be an http:// or https:// base URL without whitespace, query, or fragment"
            ),
        });
    }
    let parsed = reqwest::Url::parse(raw_url).map_err(|e| GatewayConfigError::Invalid {
        key: "AUTHORIZER_URL",
        message: format!("{raw_url:?} is not a valid URL: {e}"),
    })?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none_or(str::is_empty)
        || parsed.port() == Some(0)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || authority.contains('@')
        || authority.ends_with(':')
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(GatewayConfigError::Invalid {
            key: "AUTHORIZER_URL",
            message: format!(
                "{raw_url:?} must be an http:// or https:// base URL with a host and without credentials, query, or fragment"
            ),
        });
    }

    let token = match trimmed_token {
        None => None,
        Some(tok) => {
            if tok.bytes().any(|b| !(0x20..0x7f).contains(&b))
                || reqwest::header::HeaderValue::from_str(&format!("{auth_scheme} {tok}")).is_err()
            {
                return Err(GatewayConfigError::Invalid {
                    key: "AUTHORIZER_TOKEN",
                    message: "must contain only printable ASCII HTTP header characters".to_string(),
                });
            }
            Some(tok.to_string())
        }
    };

    let url = raw_url.trim_end_matches('/').to_string();
    Ok(Some(AuthorizerSpec {
        url,
        timeout,
        cache_ttl,
        negative_cache_ttl,
        token,
        auth_scheme,
        roles_property: None,
        require_roles: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_modules_fail_closed_when_enabled() {
        assert_eq!(
            optional_module_url(
                "RATE_LIMIT_ENABLED",
                "VALKEY_URL",
                None,
                Some("redis://valkey:6379/"),
                true
            )
            .unwrap()
            .as_deref(),
            Some("redis://valkey:6379")
        );
        assert!(matches!(
            optional_module_url("RATE_LIMIT_ENABLED", "VALKEY_URL", None, None, false),
            Err(GatewayConfigError::Missing("VALKEY_URL"))
        ));
        assert_eq!(
            optional_module_url(
                "RATE_LIMIT_ENABLED",
                "VALKEY_URL",
                Some("false"),
                None,
                false
            )
            .unwrap(),
            None
        );
        assert!(optional_module_url(
            "RATE_LIMIT_ENABLED",
            "VALKEY_URL",
            Some("no"),
            Some("redis://valkey:6379"),
            false
        )
        .is_err());
    }

    #[test]
    fn audiences_and_name_claims_parse() {
        assert!(parse_audiences("*").is_err(), "wildcard * is forbidden");
        assert!(
            parse_audiences("api, *").is_err(),
            "wildcard * is forbidden"
        );
        assert_eq!(
            parse_audiences("api, console").unwrap(),
            vec!["api".to_string(), "console".to_string()]
        );
        assert!(parse_audiences(" , ").is_err());
        assert_eq!(
            parse_name_claims("profile.display_name, name").unwrap(),
            vec!["profile.display_name".to_string(), "name".to_string()]
        );
        assert_eq!(parse_scope_claim(None).unwrap(), None);
        assert_eq!(parse_scope_claim(Some("")).unwrap(), None);
        assert_eq!(
            parse_scope_claim(Some("scope")).unwrap(),
            Some("scope".into())
        );
        assert_eq!(
            parse_scope_claim(Some("https://app.example/scp")).unwrap(),
            Some("https://app.example/scp".into())
        );
    }

    #[test]
    fn idp_config_file_parses_multi_issuer_and_forbids_wildcards() {
        let yaml = r#"
issuers:
  - name: plat5-auth
    issuer: https://auth.example.com
    audiences: [plat5-api]
  - name: auth0
    issuer: https://tenant.us.auth0.com/
    audiences: [https://api.example.com]
    email_claim: ""
    trust_email_claim: true
    scope_claim: permissions
    policy_claims:
      roles: https://api.example.com/roles
      groups: cognito:groups
"#;
        let issuers = parse_idp_config(yaml).unwrap();
        assert_eq!(issuers.len(), 2);
        assert_eq!(issuers[0].email_claim.as_deref(), Some("email"));
        assert_eq!(issuers[0].email_verified_claim, "email_verified");
        assert!(!issuers[0].trust_email_claim);
        assert_eq!(issuers[1].email_claim, None);
        assert!(issuers[1].trust_email_claim);
        assert_eq!(
            issuers[1].policy_claims.get("roles").map(String::as_str),
            Some("https://api.example.com/roles")
        );

        let wildcard = r#"
issuers:
  - name: bad
    issuer: https://auth.example.com
    audiences: ["*"]
"#;
        assert!(parse_idp_config(wildcard).is_err());

        let dup_issuer = r#"
issuers:
  - name: a
    issuer: https://auth.example.com
    audiences: [api]
  - name: b
    issuer: https://auth.example.com
    audiences: [api]
"#;
        assert!(parse_idp_config(dup_issuer).is_err());

        let with_typ = r#"
issuers:
  - name: okta
    issuer: https://okta.example.com
    audiences: [api]
    allowed_typ: [application/at+jwt, JWT]
"#;
        let parsed = parse_idp_config(with_typ).unwrap();
        assert_eq!(
            parsed[0].allowed_typ.as_deref(),
            Some(&["at+jwt".to_string(), "jwt".to_string()][..])
        );

        let dup_typ = r#"
issuers:
  - name: okta
    issuer: https://okta.example.com
    audiences: [api]
    allowed_typ: [at+jwt, application/AT+JWT]
"#;
        assert!(parse_idp_config(dup_typ).is_err());

        let empty_typ = r#"
issuers:
  - name: okta
    issuer: https://okta.example.com
    audiences: [api]
    allowed_typ: []
"#;
        assert!(parse_idp_config(empty_typ).is_err());

        assert_eq!(parse_allowed_typ_env(None).unwrap(), None);
        assert_eq!(parse_allowed_typ_env(Some("  ")).unwrap(), None);
        assert_eq!(
            parse_allowed_typ_env(Some("application/at+jwt, JWT")).unwrap(),
            Some(vec!["at+jwt".to_string(), "jwt".to_string()])
        );
        assert!(parse_allowed_typ_env(Some("at+jwt, at+jwt")).is_err());
        assert!(parse_allowed_typ_env(Some("bad typ")).is_err());
    }

    #[test]
    fn idp_config_validation_parity_edge_cases() {
        let valid = r#"
issuers:
  - name: okta
    issuer: https://okta.example.com/oauth2/default
    jwks_uri: https://okta.example.com/oauth2/default/v1/keys?v=1
    audiences: ["  api  ", "console"]
    allowed_typ: ["  application/AT+JWT  ", "JWT"]
  - name: local
    issuer: http://[::1]:5556/dex
    audiences: [plat5]
    email_claim: ""
"#;
        let issuers = parse_idp_config(valid).unwrap();
        assert_eq!(issuers[0].email_claim.as_deref(), Some("email"));
        assert_eq!(issuers[1].email_claim, None);
        assert_eq!(issuers[0].audiences, vec!["api", "console"]);
        assert_eq!(
            issuers[0].allowed_typ.as_deref(),
            Some(&["at+jwt".to_string(), "jwt".to_string()][..])
        );

        let reject_cases: &[(&str, &str)] = &[
            (
                "email_claim_null_yaml",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [api]\n    email_claim: null\n",
            ),
            (
                "email_claim_null_json",
                r#"{"issuers":[{"name":"a","issuer":"https://idp.example.com","audiences":["api"],"email_claim":null}]}"#,
            ),
            (
                "jwks_uri_null",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    jwks_uri: null\n    audiences: [api]\n",
            ),
            (
                "allowed_typ_null",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [api]\n    allowed_typ: null\n",
            ),
            (
                "policy_claims_null",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [api]\n    policy_claims: null\n",
            ),
            (
                "allowed_typ_application_dup",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [api]\n    allowed_typ: [at+jwt, application/AT+JWT]\n",
            ),
            (
                "allowed_typ_empty_after_prefix",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [api]\n    allowed_typ: [\"application/\"]\n",
            ),
            (
                "allowed_typ_space",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [api]\n    allowed_typ: [\"bad typ\"]\n",
            ),
            (
                "allowed_typ_non_ascii",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [api]\n    allowed_typ: [\"at+j\u{1e85}t\"]\n",
            ),
            (
                "allowed_typ_empty_list",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [api]\n    allowed_typ: []\n",
            ),
            (
                "issuer_empty_host_https",
                "issuers:\n  - name: a\n    issuer: \"https://\"\n    audiences: [api]\n",
            ),
            (
                "issuer_empty_host_with_jwks",
                "issuers:\n  - name: a\n    issuer: \"https://\"\n    jwks_uri: https://idp.example.com/jwks\n    audiences: [api]\n",
            ),
            (
                "issuer_triple_slash",
                "issuers:\n  - name: a\n    issuer: \"http:///\"\n    audiences: [api]\n",
            ),
            (
                "issuer_missing_host_port_only",
                "issuers:\n  - name: a\n    issuer: \"http://:8080\"\n    audiences: [api]\n",
            ),
            (
                "issuer_empty_port",
                "issuers:\n  - name: a\n    issuer: \"https://idp.example.com:\"\n    audiences: [api]\n",
            ),
            (
                "issuer_port_zero",
                "issuers:\n  - name: a\n    issuer: \"https://idp.example.com:0\"\n    audiences: [api]\n",
            ),
            (
                "issuer_userinfo",
                "issuers:\n  - name: a\n    issuer: \"https://user:pass@idp.example.com\"\n    audiences: [api]\n",
            ),
            (
                "issuer_empty_userinfo",
                "issuers:\n  - name: a\n    issuer: \"https://@idp.example.com\"\n    audiences: [api]\n",
            ),
            (
                "issuer_fragment",
                "issuers:\n  - name: a\n    issuer: \"https://idp.example.com#frag\"\n    audiences: [api]\n",
            ),
            (
                "issuer_trailing_fragment",
                "issuers:\n  - name: a\n    issuer: \"https://idp.example.com#\"\n    audiences: [api]\n",
            ),
            (
                "issuer_query",
                "issuers:\n  - name: a\n    issuer: \"https://idp.example.com?a=1\"\n    audiences: [api]\n",
            ),
            (
                "issuer_trailing_query",
                "issuers:\n  - name: a\n    issuer: \"https://idp.example.com?\"\n    audiences: [api]\n",
            ),
            (
                "jwks_empty_host",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    jwks_uri: \"https://\"\n    audiences: [api]\n",
            ),
            (
                "jwks_triple_slash",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    jwks_uri: \"http:///\"\n    audiences: [api]\n",
            ),
            (
                "jwks_userinfo",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    jwks_uri: \"https://user:pass@idp.example.com/jwks\"\n    audiences: [api]\n",
            ),
            (
                "jwks_fragment",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    jwks_uri: \"https://idp.example.com/jwks#frag\"\n    audiences: [api]\n",
            ),
            (
                "audience_whitespace_only",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [\"   \"]\n",
            ),
            (
                "audience_trimmed_wildcard",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [\" * \"]\n",
            ),
            (
                "audience_duplicate_after_trim",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [\"api\", \" api \"]\n",
            ),
            (
                "subject_claim_space",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [api]\n    subject_claim: \"bad claim\"\n",
            ),
            (
                "email_verified_claim_space",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [api]\n    email_verified_claim: \"bad claim\"\n",
            ),
            (
                "policy_claims_invalid_value",
                "issuers:\n  - name: a\n    issuer: https://idp.example.com\n    audiences: [api]\n    policy_claims:\n      roles: \"bad claim\"\n",
            ),
        ];

        for (name, raw) in reject_cases {
            assert!(
                parse_idp_config(raw).is_err(),
                "{name}: expected rejection for {raw:?}"
            );
        }
    }

    #[test]
    fn require_non_empty_rejects_missing_empty_and_whitespace() {
        assert!(matches!(
            require_non_empty("AUTH_ISSUER", Err(env::VarError::NotPresent)),
            Err(GatewayConfigError::Missing("AUTH_ISSUER"))
        ));
        for raw in ["", "   ", "\t\n"] {
            assert!(
                matches!(
                    require_non_empty("AUTH_ISSUER", Ok(raw.to_string())),
                    Err(GatewayConfigError::Invalid {
                        key: "AUTH_ISSUER",
                        ..
                    })
                ),
                "accepted {raw:?}"
            );
        }
        assert_eq!(
            require_non_empty("AUTH_ISSUER", Ok("  https://auth.example.com  ".into())).unwrap(),
            "https://auth.example.com"
        );
    }

    #[test]
    fn rate_limit_window_rejects_zero_duration() {
        for raw in ["0s", "0m", "0h", "0d"] {
            assert!(
                matches!(
                    parse_positive_duration("RATE_LIMIT_AUTH_FAILURE_WINDOW", raw),
                    Err(GatewayConfigError::Invalid {
                        key: "RATE_LIMIT_AUTH_FAILURE_WINDOW",
                        ..
                    })
                ),
                "accepted {raw:?}"
            );
        }
        assert_eq!(
            parse_positive_duration("RATE_LIMIT_AUTH_FAILURE_WINDOW", "1s").unwrap(),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn valkey_key_prefix_defaults_and_validates() {
        assert_eq!(parse_key_prefix(None).unwrap(), DEFAULT_KEY_PREFIX);
        assert_eq!(parse_key_prefix(Some("")).unwrap(), DEFAULT_KEY_PREFIX);
        assert_eq!(parse_key_prefix(Some("   ")).unwrap(), DEFAULT_KEY_PREFIX);
        assert_eq!(parse_key_prefix(Some("\t\n")).unwrap(), DEFAULT_KEY_PREFIX);
        assert_eq!(parse_key_prefix(Some("dep-1:rl:")).unwrap(), "dep-1:rl:");
        assert!(parse_key_prefix(Some("bad prefix")).is_err());
        assert!(parse_key_prefix(Some("bad\t")).is_err());
        assert!(parse_key_prefix(Some(" dep-1:rl:")).is_err());
    }

    #[test]
    fn cors_env_parses_and_validates() {
        assert!(parse_cors_origins(None).unwrap().is_empty());
        assert!(parse_cors_origins(Some("")).unwrap().is_empty());
        assert_eq!(parse_cors_origins(Some("*")).unwrap(), vec!["*"]);
        assert_eq!(
            parse_cors_origins(Some("https://app.example.com, http://localhost:3001")).unwrap(),
            vec!["https://app.example.com", "http://localhost:3001"]
        );
        assert!(parse_cors_origins(Some("*, https://a.com")).is_err());
        assert!(parse_cors_origins(Some("https://a.com/")).is_err());
        assert!(parse_cors_origins(Some("https://A.com")).is_err());
        assert!(parse_cors_origins(Some("https://a.com, https://a.com")).is_err());

        assert!(parse_cors_headers(None).unwrap().is_empty());
        assert_eq!(
            parse_cors_headers(Some("idempotency-key, x-custom")).unwrap(),
            vec!["idempotency-key", "x-custom"]
        );
        assert!(parse_cors_headers(Some("X-Custom")).is_err());
        assert!(parse_cors_headers(Some("x-a, x-a")).is_err());
    }

    #[test]
    fn audit_mode_parses_strictly_and_fails_closed() {
        use crate::audit::AuditMode;
        assert_eq!(
            parse_audit_config(None, Some("http://audit:3003/")).unwrap(),
            (AuditMode::Sync, Some("http://audit:3003".into()))
        );
        assert_eq!(
            parse_audit_config(Some(""), Some("http://audit:3003")).unwrap(),
            (AuditMode::Sync, Some("http://audit:3003".into()))
        );
        assert_eq!(
            parse_audit_config(Some("sync"), Some("http://audit:3003")).unwrap(),
            (AuditMode::Sync, Some("http://audit:3003".into()))
        );
        assert_eq!(
            parse_audit_config(Some("async"), Some("http://audit:3003")).unwrap(),
            (AuditMode::Async, Some("http://audit:3003".into()))
        );
        assert_eq!(
            parse_audit_config(Some("off"), None).unwrap(),
            (AuditMode::Off, None)
        );
        assert!(matches!(
            parse_audit_config(None, None),
            Err(GatewayConfigError::Missing("AUDIT_URL"))
        ));
        assert!(matches!(
            parse_audit_config(Some("async"), Some("   ")),
            Err(GatewayConfigError::Missing("AUDIT_URL"))
        ));
        assert!(parse_audit_config(Some("best_effort"), Some("http://audit:3003")).is_err());
    }

    #[test]
    fn upstream_signer_config_fails_closed() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;

        let valid_seed = URL_SAFE_NO_PAD.encode([9u8; 32]);
        assert!(parse_upstream_signer(None, None).unwrap().is_none());
        assert!(parse_upstream_signer(Some(""), Some("")).unwrap().is_none());
        assert!(parse_upstream_signer(Some("   "), None).unwrap().is_none());
        assert!(parse_upstream_signer(None, Some("k-1")).is_err());
        assert!(parse_upstream_signer(Some(""), Some("k-1")).is_err());
        assert!(parse_upstream_signer(Some("not-valid"), None).is_err());
        assert!(parse_upstream_signer(Some(&valid_seed), Some("bad kid")).is_err());

        let signer = parse_upstream_signer(Some(&valid_seed), Some("k-2026"))
            .unwrap()
            .unwrap();
        assert_eq!(signer.kid(), "k-2026");

        let default_signer = parse_upstream_signer(Some(&valid_seed), Some(""))
            .unwrap()
            .unwrap();
        assert_eq!(default_signer.kid().len(), 16);
    }

    #[test]
    fn authorizer_env_parses_and_validates() {
        // Unset / blank returns None.
        assert!(parse_authorizer_env(None, None, None, None, None, None)
            .unwrap()
            .is_none());
        assert!(parse_authorizer_env(
            Some("   "),
            Some("  "),
            Some(""),
            Some(""),
            Some(""),
            Some("")
        )
        .unwrap()
        .is_none());

        // Valid URL, token, auth_scheme, and durations.
        let spec = parse_authorizer_env(
            Some("  https://pdp.example.com:8443/authzen/  "),
            Some("  tok-abc_123  "),
            Some("basic"),
            Some("5s"),
            Some("30s"),
            Some("0s"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(spec.url, "https://pdp.example.com:8443/authzen");
        assert_eq!(spec.token.as_deref(), Some("tok-abc_123"));
        assert_eq!(spec.auth_scheme, "basic");
        assert_eq!(spec.timeout, Duration::from_secs(5));
        assert_eq!(spec.cache_ttl, Duration::from_secs(30));
        assert_eq!(spec.negative_cache_ttl, Duration::ZERO);

        // Defaults when optional fields are omitted (including default "Bearer" scheme).
        let defaults =
            parse_authorizer_env(Some("http://topaz:8383/"), None, None, None, None, None)
                .unwrap()
                .unwrap();
        assert_eq!(defaults.url, "http://topaz:8383");
        assert_eq!(defaults.token, None);
        assert_eq!(defaults.auth_scheme, DEFAULT_AUTHORIZER_AUTH_SCHEME);
        assert_eq!(defaults.timeout, DEFAULT_AUTHORIZER_TIMEOUT);
        assert_eq!(defaults.cache_ttl, DEFAULT_AUTHORIZER_CACHE_TTL);
        assert_eq!(defaults.negative_cache_ttl, DEFAULT_AUTHORIZER_CACHE_TTL);

        // Empty AUTHORIZER_AUTH_SCHEME (e.g. Compose `${AUTHORIZER_AUTH_SCHEME:-}`) defaults to Bearer.
        let empty_scheme = parse_authorizer_env(
            Some("http://cerbos:3592"),
            Some("tok"),
            Some(""),
            None,
            None,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(empty_scheme.auth_scheme, "Bearer");

        // Case-insensitive Bearer/Basic and clean RFC 7235 auth-scheme tokens are accepted.
        for valid_scheme in [
            "Bearer", "bearer", "BEARER", "basic", "Basic", "ApiKey", "Token-v2",
        ] {
            let parsed = parse_authorizer_env(
                Some("http://topaz:8383"),
                Some("tok"),
                Some(valid_scheme),
                None,
                None,
                None,
            )
            .unwrap()
            .unwrap();
            assert_eq!(parsed.auth_scheme, valid_scheme);
        }

        // Invalid AUTHORIZER_AUTH_SCHEME (whitespace, control chars, non-tchar, overly long) fails
        // even when AUTHORIZER_URL is unset.
        let too_long = "a".repeat(65);
        for bad_scheme in [
            " ",
            "   ",
            " Bearer",
            "Bearer ",
            "Bearer extra",
            "basic\t",
            "basic\r\nX-Injected: 1",
            "basic\n",
            "basic\x00",
            "basic\x7f",
            "Basic:",
            "Basic/1",
            "bäsic",
            too_long.as_str(),
        ] {
            assert!(
                matches!(
                    parse_authorizer_env(None, None, Some(bad_scheme), None, None, None),
                    Err(GatewayConfigError::Invalid {
                        key: "AUTHORIZER_AUTH_SCHEME",
                        ..
                    })
                ),
                "expected AUTHORIZER_AUTH_SCHEME error for {bad_scheme:?}"
            );
        }

        // Token without URL is rejected.
        assert!(matches!(
            parse_authorizer_env(None, Some("tok"), None, None, None, None),
            Err(GatewayConfigError::Invalid {
                key: "AUTHORIZER_TOKEN",
                ..
            })
        ));

        // Invalid durations fail even when AUTHORIZER_URL is unset.
        for (raw, want) in [
            ("500ms", Duration::from_millis(500)),
            ("1ms", Duration::from_millis(1)),
            ("2s", Duration::from_secs(2)),
            ("1m", Duration::from_secs(60)),
            ("1h", Duration::from_secs(3600)),
            ("1d", Duration::from_secs(86_400)),
            ("36500d", Duration::from_secs(36_500 * 86_400)),
        ] {
            let spec =
                parse_authorizer_env(Some("http://topaz:8383"), None, None, Some(raw), None, None)
                    .unwrap()
                    .unwrap();
            assert_eq!(spec.timeout, want, "AUTHORIZER_TIMEOUT={raw:?}");
        }
        for bad_timeout in [
            "0ms",
            "0s",
            "0m",
            "0h",
            "0d",
            "05s",
            "-500ms",
            "-1s",
            "+2s",
            "1.5s",
            "500 ms",
            "1m30s",
            "100us",
            "100ns",
            "1w",
            "10",
            "ms",
            "nope",
            "36501d",
            "3153600000001ms",
            "99999999999999999999s",
        ] {
            assert!(
                matches!(
                    parse_authorizer_env(None, None, None, Some(bad_timeout), None, None),
                    Err(GatewayConfigError::Invalid {
                        key: "AUTHORIZER_TIMEOUT",
                        ..
                    })
                ),
                "expected AUTHORIZER_TIMEOUT error for {bad_timeout:?}"
            );
        }
        assert!(matches!(
            parse_authorizer_env(None, None, None, None, Some("bad"), None),
            Err(GatewayConfigError::Invalid {
                key: "AUTHORIZER_CACHE_TTL",
                ..
            })
        ));
        assert!(matches!(
            parse_authorizer_env(None, None, None, None, None, Some("bad")),
            Err(GatewayConfigError::Invalid {
                key: "AUTHORIZER_NEGATIVE_CACHE_TTL",
                ..
            })
        ));

        // Malformed URLs are rejected.
        for bad_url in [
            "ftp://topaz:8383",
            "topaz:8383",
            "http://",
            "http:///path",
            "http://topaz:0",
            "http://topaz:99999",
            "http://topaz:notaport",
            "http://user:pass@topaz:8383",
            "http://user@topaz:8383",
            "http://@topaz:8383",
            "http://topaz:8383?a=1",
            "http://topaz:8383?",
            "http://topaz:8383#frag",
            "http://topaz:8383#",
            "http://topaz:8383/with space",
            "http://topaz:8383/\r\nfoo",
            "http://topaz:8383\n",
            "http://topaz:8383/\x00",
        ] {
            assert!(
                matches!(
                    parse_authorizer_env(Some(bad_url), None, None, None, None, None),
                    Err(GatewayConfigError::Invalid {
                        key: "AUTHORIZER_URL",
                        ..
                    })
                ),
                "expected AUTHORIZER_URL error for {bad_url:?}"
            );
        }

        // Control chars / invalid header bytes in AUTHORIZER_TOKEN are rejected.
        for bad_tok in [
            "tok\r\nX-Injected: 1",
            "tok\n",
            "tok\r",
            "tok\x00",
            "tok\x7f",
            "tok\tvalue",
            "tok-non-ascii-\u{00e9}",
        ] {
            assert!(
                matches!(
                    parse_authorizer_env(
                        Some("http://topaz:8383"),
                        Some(bad_tok),
                        None,
                        None,
                        None,
                        None
                    ),
                    Err(GatewayConfigError::Invalid {
                        key: "AUTHORIZER_TOKEN",
                        ..
                    })
                ),
                "expected AUTHORIZER_TOKEN error for {bad_tok:?}"
            );
        }
    }

    #[test]
    fn jwks_max_stale_ttl_defaults_and_validates() {
        assert_eq!(
            parse_jwks_max_stale_ttl(None).unwrap(),
            Duration::from_secs(24 * 60 * 60)
        );
        assert_eq!(
            parse_jwks_max_stale_ttl(Some("")).unwrap(),
            Duration::from_secs(24 * 60 * 60)
        );
        assert_eq!(
            parse_jwks_max_stale_ttl(Some("   ")).unwrap(),
            Duration::from_secs(24 * 60 * 60)
        );
        assert_eq!(
            parse_jwks_max_stale_ttl(Some("12h")).unwrap(),
            Duration::from_secs(12 * 60 * 60)
        );
        assert_eq!(
            parse_jwks_max_stale_ttl(Some("2d")).unwrap(),
            Duration::from_secs(2 * 86_400)
        );
        for bad in ["0s", "0h", "nope", "-1h", "500ms"] {
            assert!(
                matches!(
                    parse_jwks_max_stale_ttl(Some(bad)),
                    Err(GatewayConfigError::Invalid {
                        key: "JWKS_MAX_STALE_TTL",
                        ..
                    })
                ),
                "expected JWKS_MAX_STALE_TTL error for {bad:?}"
            );
        }
    }
}
