use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::errors::{Error as JwtError, ErrorKind};
use jsonwebtoken::jwk::{AlgorithmParameters, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, TokenData, Validation};
use serde_json::Value;
use tracing::debug;

use super::{is_unexpired, parse_exp, JWT_LEEWAY_SECS};
use crate::metrics;

const MAX_KID_LEN: usize = 256;

/// Errors returned by JWT signature & claim verification.
#[derive(Debug)]
pub enum JwtValidationError {
    /// Header `typ` is disallowed or token is an OIDC ID token (`nonce` without `at+jwt`).
    InvalidTokenType,
    /// Underlying `jsonwebtoken` error.
    Jwt(JwtError),
}

impl From<JwtError> for JwtValidationError {
    fn from(err: JwtError) -> Self {
        Self::Jwt(err)
    }
}

impl JwtValidationError {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::InvalidTokenType => "invalid_token_type",
            Self::Jwt(err) => crate::auth::jwt_error_reason(err),
        }
    }
}

/// Normalizes a JWT `typ` header value per RFC 9068 §2.1 (trim, lowercase, strip
/// optional `application/` media-type prefix).
pub fn normalize_typ(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower
        .strip_prefix("application/")
        .unwrap_or(&lower)
        .to_string()
}

/// Checks whether a JWT header's `typ` is permitted under `allowed_typ`.
///
/// - When `allowed_typ` is `Some(list)`: `header_typ` must be present and match
///   an entry in `list` after `normalize_typ`.
/// - When `allowed_typ` is `None` (default): accepts absent `typ`, `jwt`, and
///   `at+jwt` (case-insensitive, with optional `application/` prefix); rejects
///   non-access-token types such as `id_token`, `secevent+jwt`, and `logout+jwt`.
pub fn is_allowed_typ(header_typ: Option<&str>, allowed_typ: Option<&[String]>) -> bool {
    match allowed_typ {
        Some(list) => {
            let Some(raw) = header_typ else {
                return false;
            };
            let norm = normalize_typ(raw);
            list.iter().any(|allowed| normalize_typ(allowed) == norm)
        }
        None => match header_typ {
            None => true,
            Some(raw) => matches!(normalize_typ(raw).as_str(), "jwt" | "at+jwt"),
        },
    }
}

/// Returns `true` when the JWT looks like an OIDC ID token (carries `nonce`
/// without explicit RFC 9068 `typ: at+jwt`), which must never be accepted as an
/// API access token (`S-1`).
pub fn is_rejected_id_token(header_typ: Option<&str>, claims: &Value) -> bool {
    if claims.get("nonce").is_none() {
        return false;
    }
    header_typ.map(normalize_typ).as_deref() != Some("at+jwt")
}

pub fn extract_kid(token: &str) -> Option<String> {
    decode_header(token)
        .ok()
        .and_then(|h| h.kid)
        .filter(|k| !k.is_empty() && k.len() <= MAX_KID_LEN)
}

/// Decodes only the unverified JWT payload's `iss` string to select which
/// configured issuer's JWKS to verify the token against. Signature, `iss`,
/// `aud`, `exp`, `nbf`, and `typ` are strictly verified afterwards by `validate_token`.
pub fn extract_unverified_issuer(token: &str) -> Result<Option<String>, &'static str> {
    let val = decode_unverified_payload(token)?;
    let Some(obj) = val.as_object() else {
        return Err("malformed_token");
    };
    Ok(obj
        .get("iss")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string))
}

fn decode_unverified_payload(token: &str) -> Result<Value, &'static str> {
    let mut parts = token.split('.');
    let (_header, Some(payload), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed_token");
    };
    let raw = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| "malformed_token")?;
    serde_json::from_slice(&raw).map_err(|_| "malformed_token")
}

/// Fast unverified pre-check before triggering an unknown-`kid` JWKS refresh
/// cooldown: prevents attackers from exhausting the 30s refresh cooldown with
/// expired, wrong-audience, symmetric-alg, or ID-token junk.
pub fn precheck_unverified_for_refresh(
    token: &str,
    expected_issuer: &str,
    allowed_audiences: &[String],
    allowed_typ: Option<&[String]>,
) -> bool {
    if allowed_audiences.is_empty() {
        return false;
    }
    let Ok(header) = decode_header(token) else {
        return false;
    };
    if !is_allowed_asymmetric_alg(header.alg) {
        return false;
    }
    if !is_allowed_typ(header.typ.as_deref(), allowed_typ) {
        return false;
    }
    if !header
        .kid
        .as_deref()
        .is_some_and(|k| !k.is_empty() && k.len() <= MAX_KID_LEN)
    {
        return false;
    }
    let Ok(claims) = decode_unverified_payload(token) else {
        return false;
    };
    if claims.get("iss").and_then(Value::as_str) != Some(expected_issuer) {
        return false;
    }
    if is_rejected_id_token(header.typ.as_deref(), &claims) {
        return false;
    }
    if !aud_matches(&claims, allowed_audiences) {
        return false;
    }
    if !is_unexpired(&claims) {
        return false;
    }
    if let Some(nbf_val) = claims.get("nbf") {
        let Some(nbf) = parse_numeric_date(nbf_val) else {
            return false;
        };
        let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return false;
        };
        if nbf > now.as_secs().saturating_add(JWT_LEEWAY_SECS) {
            return false;
        }
    }
    parse_exp(&claims).is_some()
}

fn aud_matches(claims: &Value, allowed: &[String]) -> bool {
    match claims.get("aud") {
        Some(Value::String(s)) => allowed.iter().any(|a| a == s),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .any(|s| allowed.iter().any(|a| a == s)),
        _ => false,
    }
}

fn parse_numeric_date(raw: &Value) -> Option<u64> {
    if let Some(secs) = raw.as_u64() {
        return Some(secs);
    }
    let f = raw.as_f64()?;
    if !f.is_finite() || f < 0.0 || f >= u64::MAX as f64 {
        return None;
    }
    Some(f.trunc() as u64)
}

pub async fn validate_token(
    token: &str,
    issuer: String,
    jwks: Arc<JwkSet>,
    allowed_audiences: Vec<String>,
    allowed_typ: Option<Vec<String>>,
) -> Result<(TokenData<Value>, String), JwtValidationError> {
    let token = token.to_string();
    let span = tracing::Span::current();

    tokio::task::spawn_blocking(move || {
        let _guard = span.enter();
        validate_token_sync(
            &token,
            &issuer,
            &jwks,
            &allowed_audiences,
            allowed_typ.as_deref(),
        )
    })
    .await
    .map_err(|join_err| {
        tracing::warn!(error = ?join_err, "jwt validation task panicked");
        JwtValidationError::Jwt(JwtError::from(ErrorKind::InvalidToken))
    })?
}

fn validate_token_sync(
    token: &str,
    issuer: &str,
    jwks: &JwkSet,
    allowed_audiences: &[String],
    allowed_typ: Option<&[String]>,
) -> Result<(TokenData<Value>, String), JwtValidationError> {
    if allowed_audiences.is_empty() {
        return Err(JwtError::from(ErrorKind::InvalidAudience).into());
    }
    let header = decode_header(token)?;

    if !is_allowed_typ(header.typ.as_deref(), allowed_typ) {
        return Err(JwtValidationError::InvalidTokenType);
    }

    let kid = header
        .kid
        .clone()
        .filter(|k| !k.is_empty() && k.len() <= MAX_KID_LEN)
        .ok_or_else(|| JwtError::from(ErrorKind::InvalidToken))?;

    let jwk = jwks
        .find(&kid)
        .ok_or_else(|| JwtError::from(ErrorKind::InvalidToken))?;
    let alg = header.alg;

    if matches!(jwk.common.public_key_use, Some(PublicKeyUse::Encryption)) {
        return Err(JwtError::from(ErrorKind::InvalidAlgorithm).into());
    }
    if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) || !is_allowed_asymmetric_alg(alg)
    {
        return Err(JwtError::from(ErrorKind::InvalidAlgorithm).into());
    }
    if let Some(kalg) = jwk.common.key_algorithm {
        if !key_algorithm_matches(kalg, alg) {
            return Err(JwtError::from(ErrorKind::InvalidAlgorithm).into());
        }
    }

    let mut validation = Validation::new(alg);
    validation.leeway = JWT_LEEWAY_SECS;
    validation.validate_nbf = true;
    validation.set_issuer(&[issuer]);
    validation.set_audience(allowed_audiences);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);

    let decoding_key = DecodingKey::from_jwk(jwk)?;

    let start = Instant::now();
    let result = decode::<Value>(token, &decoding_key, &validation);
    let duration = start.elapsed().as_secs_f64();

    match result {
        Ok(token_data) => {
            if is_rejected_id_token(token_data.header.typ.as_deref(), &token_data.claims) {
                metrics::record_auth_validation("jwt", "error", duration);
                debug!(kid = %kid, "jwt rejected: OIDC id_token not accepted");
                return Err(JwtValidationError::InvalidTokenType);
            }
            metrics::record_auth_validation("jwt", "ok", duration);
            debug!(kid = %kid, "jwt validated successfully");
            Ok((token_data, kid))
        }
        Err(err) => {
            metrics::record_auth_validation("jwt", "error", duration);
            debug!(kid = %kid, error = ?err, "jwt validation failed");
            Err(err.into())
        }
    }
}

fn is_allowed_asymmetric_alg(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

fn key_algorithm_matches(kalg: KeyAlgorithm, alg: Algorithm) -> bool {
    matches!(
        (kalg, alg),
        (KeyAlgorithm::ES256, Algorithm::ES256)
            | (KeyAlgorithm::ES384, Algorithm::ES384)
            | (KeyAlgorithm::RS256, Algorithm::RS256)
            | (KeyAlgorithm::RS384, Algorithm::RS384)
            | (KeyAlgorithm::RS512, Algorithm::RS512)
            | (KeyAlgorithm::PS256, Algorithm::PS256)
            | (KeyAlgorithm::PS384, Algorithm::PS384)
            | (KeyAlgorithm::PS512, Algorithm::PS512)
            | (KeyAlgorithm::EdDSA, Algorithm::EdDSA)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;

    const ED25519_PRIVATE_DER: &[u8] = &[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20, 0xbf, 0xb5, 0xcd, 0x6d, 0x82, 0xec, 0x0e, 0x21, 0x15, 0xe7, 0x6b, 0x03, 0x48, 0x76,
        0xd0, 0x90, 0xf4, 0x3e, 0xb5, 0x28, 0x01, 0x8f, 0x36, 0x01, 0xf8, 0xae, 0xf9, 0x5d, 0xac,
        0xc5, 0xa1, 0xef,
    ];
    const ED25519_PUBLIC_X: &str = "bXUj6dVFBJp4oH4PZBzpnTQAuK8oEtKDiftREsbKRFI";
    const ISSUER: &str = "https://auth.example.com";

    fn audiences() -> Vec<String> {
        vec!["api".into()]
    }

    fn future_exp() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300
    }

    fn claims() -> Value {
        json!({
            "iss": ISSUER,
            "sub": "user-1",
            "aud": "api",
            "exp": future_exp(),
        })
    }

    fn sign_eddsa_with(kid: &str, typ: Option<&str>, payload: &Value) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(kid.to_string());
        header.typ = typ.map(str::to_string);
        let key = EncodingKey::from_ed_der(ED25519_PRIVATE_DER);
        encode(&header, payload, &key).unwrap()
    }

    fn sign_eddsa(kid: &str) -> String {
        sign_eddsa_with(kid, Some("at+jwt"), &claims())
    }

    fn sign_hs256(kid: &str, secret: &[u8]) -> String {
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(kid.to_string());
        let key = EncodingKey::from_secret(secret).unwrap();
        encode(&header, &claims(), &key).unwrap()
    }

    fn jwks(value: Value) -> JwkSet {
        serde_json::from_value(value).unwrap()
    }

    fn ed25519_jwks() -> JwkSet {
        jwks(json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "k1",
                "use": "sig",
                "alg": "EdDSA",
                "x": ED25519_PUBLIC_X
            }]
        }))
    }

    #[test]
    fn valid_asymmetric_token_is_accepted_with_matching_or_omitted_use_and_alg() {
        let token = sign_eddsa("k1");
        assert_eq!(
            extract_unverified_issuer(&token).unwrap().as_deref(),
            Some(ISSUER)
        );
        let with_use_and_alg = ed25519_jwks();
        let (data, kid) =
            validate_token_sync(&token, ISSUER, &with_use_and_alg, &audiences(), None).unwrap();
        assert_eq!(kid, "k1");
        assert_eq!(data.claims["sub"], "user-1");

        let without_optional_fields = jwks(json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "k1",
                "x": ED25519_PUBLIC_X
            }]
        }));
        assert!(
            validate_token_sync(&token, ISSUER, &without_optional_fields, &audiences(), None)
                .is_ok()
        );
    }

    #[test]
    fn rejects_oidc_id_tokens_and_enforces_allowed_typ() {
        let set = ed25519_jwks();
        let aud = audiences();

        // OIDC ID token with `nonce` and `typ: JWT` (or omitted) must be rejected.
        let mut id_claims = claims();
        id_claims["nonce"] = json!("n-123");
        let id_tok_jwt = sign_eddsa_with("k1", Some("JWT"), &id_claims);
        let err = validate_token_sync(&id_tok_jwt, ISSUER, &set, &aud, None).unwrap_err();
        assert_eq!(err.reason(), "invalid_token_type");

        let id_tok_none = sign_eddsa_with("k1", None, &id_claims);
        let err = validate_token_sync(&id_tok_none, ISSUER, &set, &aud, None).unwrap_err();
        assert_eq!(err.reason(), "invalid_token_type");

        // Explicit `typ: at+jwt` or `application/at+jwt` is accepted even if nonce is present.
        let at_tok = sign_eddsa_with("k1", Some("application/at+jwt"), &id_claims);
        assert!(validate_token_sync(&at_tok, ISSUER, &set, &aud, None).is_ok());

        // Non-access-token typ values are rejected by default.
        for bad_typ in ["id_token", "secevent+jwt", "logout+jwt"] {
            let tok = sign_eddsa_with("k1", Some(bad_typ), &claims());
            let err = validate_token_sync(&tok, ISSUER, &set, &aud, None).unwrap_err();
            assert_eq!(err.reason(), "invalid_token_type", "{bad_typ}");
        }

        // Explicit allowed_typ rejects omitted or non-matching typ.
        let strict = vec!["at+jwt".to_string()];
        let plain_jwt = sign_eddsa_with("k1", Some("JWT"), &claims());
        let no_typ = sign_eddsa_with("k1", None, &claims());
        assert_eq!(
            validate_token_sync(&plain_jwt, ISSUER, &set, &aud, Some(&strict))
                .unwrap_err()
                .reason(),
            "invalid_token_type"
        );
        assert_eq!(
            validate_token_sync(&no_typ, ISSUER, &set, &aud, Some(&strict))
                .unwrap_err()
                .reason(),
            "invalid_token_type"
        );
        assert!(validate_token_sync(&at_tok, ISSUER, &set, &aud, Some(&strict)).is_ok());
    }

    #[test]
    fn precheck_blocks_invalid_tokens_before_unknown_kid_refresh() {
        let aud = audiences();
        assert!(precheck_unverified_for_refresh(
            &sign_eddsa("k-new"),
            ISSUER,
            &aud,
            None
        ));
        // Wrong alg (HS256) must not trigger JWKS refresh.
        assert!(!precheck_unverified_for_refresh(
            &sign_hs256("k-new", b"sec"),
            ISSUER,
            &aud,
            None
        ));
        // Wrong audience must not trigger JWKS refresh.
        let mut wrong_aud = claims();
        wrong_aud["aud"] = json!("other-api");
        assert!(!precheck_unverified_for_refresh(
            &sign_eddsa_with("k-new", Some("at+jwt"), &wrong_aud),
            ISSUER,
            &aud,
            None
        ));
        // Expired token must not trigger JWKS refresh.
        let mut expired = claims();
        expired["exp"] = json!(1000);
        assert!(!precheck_unverified_for_refresh(
            &sign_eddsa_with("k-new", Some("at+jwt"), &expired),
            ISSUER,
            &aud,
            None
        ));
        // OIDC ID token must not trigger JWKS refresh.
        let mut id_tok = claims();
        id_tok["nonce"] = json!("abc");
        assert!(!precheck_unverified_for_refresh(
            &sign_eddsa_with("k-new", Some("JWT"), &id_tok),
            ISSUER,
            &aud,
            None
        ));
    }

    #[test]
    fn rejects_encryption_jwk_use() {
        let token = sign_eddsa("k1");
        let set = jwks(json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "k1",
                "use": "enc",
                "alg": "EdDSA",
                "x": ED25519_PUBLIC_X
            }]
        }));
        let err = validate_token_sync(&token, ISSUER, &set, &audiences(), None).unwrap_err();
        assert!(
            matches!(err, JwtValidationError::Jwt(e) if *e.kind() == ErrorKind::InvalidAlgorithm)
        );
    }

    #[test]
    fn rejects_symmetric_hmac_keys_and_algorithms() {
        let token = sign_hs256("k-oct", b"super-secret");
        let oct_set = jwks(json!({
            "keys": [{
                "kty": "oct",
                "kid": "k-oct",
                "alg": "HS256",
                "k": "c3VwZXItc2VjcmV0"
            }]
        }));
        let err = validate_token_sync(&token, ISSUER, &oct_set, &audiences(), None).unwrap_err();
        assert!(
            matches!(err, JwtValidationError::Jwt(e) if *e.kind() == ErrorKind::InvalidAlgorithm)
        );

        let confused_token = sign_hs256("k1", b"anything");
        let asym_set = jwks(json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "k1",
                "x": ED25519_PUBLIC_X
            }]
        }));
        let err = validate_token_sync(&confused_token, ISSUER, &asym_set, &audiences(), None)
            .unwrap_err();
        assert!(
            matches!(err, JwtValidationError::Jwt(e) if *e.kind() == ErrorKind::InvalidAlgorithm)
        );
    }

    #[test]
    fn rejects_mismatched_jwk_alg() {
        let token = sign_eddsa("k1");
        let set = jwks(json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "k1",
                "use": "sig",
                "alg": "ES256",
                "x": ED25519_PUBLIC_X
            }]
        }));
        let err = validate_token_sync(&token, ISSUER, &set, &audiences(), None).unwrap_err();
        assert!(
            matches!(err, JwtValidationError::Jwt(e) if *e.kind() == ErrorKind::InvalidAlgorithm)
        );
    }

    #[test]
    fn requires_iss_nbf_and_aud() {
        let set = ed25519_jwks();
        let one_of = audiences();

        let no_iss = sign_eddsa_with(
            "k1",
            Some("at+jwt"),
            &json!({ "sub": "u1", "aud": "api", "exp": future_exp() }),
        );
        assert!(validate_token_sync(&no_iss, ISSUER, &set, &one_of, None).is_err());

        let no_aud = sign_eddsa_with(
            "k1",
            Some("at+jwt"),
            &json!({ "iss": ISSUER, "sub": "u1", "exp": future_exp() }),
        );
        assert!(validate_token_sync(&no_aud, ISSUER, &set, &one_of, None).is_err());

        let future_nbf = sign_eddsa_with(
            "k1",
            Some("at+jwt"),
            &json!({
                "iss": ISSUER,
                "sub": "u1",
                "aud": "api",
                "nbf": future_exp() + 60,
                "exp": future_exp() + 120
            }),
        );
        assert!(validate_token_sync(&future_nbf, ISSUER, &set, &one_of, None).is_err());

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let within_leeway = sign_eddsa_with(
            "k1",
            Some("at+jwt"),
            &json!({
                "iss": ISSUER,
                "sub": "u1",
                "aud": "api",
                "exp": now - 30
            }),
        );
        assert!(validate_token_sync(&within_leeway, ISSUER, &set, &one_of, None).is_ok());
        let expired = sign_eddsa_with(
            "k1",
            Some("at+jwt"),
            &json!({
                "iss": ISSUER,
                "sub": "u1",
                "aud": "api",
                "exp": now - 65
            }),
        );
        assert!(validate_token_sync(&expired, ISSUER, &set, &one_of, None).is_err());
    }
}
