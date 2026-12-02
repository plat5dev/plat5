use std::sync::Arc;
use std::time::Instant;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::errors::{Error as JwtError, ErrorKind};
use jsonwebtoken::jwk::{AlgorithmParameters, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, TokenData, Validation};
use serde_json::Value;
use tracing::debug;

use super::JWT_LEEWAY_SECS;
use crate::metrics;

pub fn extract_kid(token: &str) -> Option<String> {
    decode_header(token).ok().and_then(|h| h.kid)
}

/// Decodes only the unverified JWT payload's `iss` string to select which
/// configured issuer's JWKS to verify the token against. Signature, `iss`,
/// `aud`, `exp`, and `nbf` are strictly verified afterwards by `validate_token`.
pub fn extract_unverified_issuer(token: &str) -> Result<Option<String>, &'static str> {
    let mut parts = token.split('.');
    let (_header, Some(payload), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed_token");
    };
    let raw = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| "malformed_token")?;
    let val: Value = serde_json::from_slice(&raw).map_err(|_| "malformed_token")?;
    let Some(obj) = val.as_object() else {
        return Err("malformed_token");
    };
    Ok(obj
        .get("iss")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string))
}

pub async fn validate_token(
    token: &str,
    issuer: String,
    jwks: Arc<JwkSet>,
    allowed_audiences: Vec<String>,
) -> Result<(TokenData<Value>, String), JwtError> {
    let token = token.to_string();
    let span = tracing::Span::current();

    tokio::task::spawn_blocking(move || {
        let _guard = span.enter();
        validate_token_sync(&token, &issuer, &jwks, &allowed_audiences)
    })
    .await
    .map_err(|join_err| {
        tracing::warn!(error = ?join_err, "jwt validation task panicked");
        JwtError::from(ErrorKind::InvalidToken)
    })?
}

fn validate_token_sync(
    token: &str,
    issuer: &str,
    jwks: &JwkSet,
    allowed_audiences: &[String],
) -> Result<(TokenData<Value>, String), JwtError> {
    if allowed_audiences.is_empty() {
        return Err(JwtError::from(ErrorKind::InvalidAudience));
    }
    let header = decode_header(token)?;

    let kid = header
        .kid
        .clone()
        .ok_or_else(|| JwtError::from(ErrorKind::InvalidToken))?;

    let jwk = jwks
        .find(&kid)
        .ok_or_else(|| JwtError::from(ErrorKind::InvalidToken))?;
    let alg = header.alg;

    if matches!(jwk.common.public_key_use, Some(PublicKeyUse::Encryption)) {
        return Err(JwtError::from(ErrorKind::InvalidAlgorithm));
    }
    if matches!(jwk.algorithm, AlgorithmParameters::OctetKey(_)) || !is_allowed_asymmetric_alg(alg)
    {
        return Err(JwtError::from(ErrorKind::InvalidAlgorithm));
    }
    if let Some(kalg) = jwk.common.key_algorithm {
        if !key_algorithm_matches(kalg, alg) {
            return Err(JwtError::from(ErrorKind::InvalidAlgorithm));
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

    match &result {
        Ok(_) => {
            metrics::record_auth_validation("jwt", "ok", duration);
            debug!(kid = %kid, "jwt validated successfully");
        }
        Err(err) => {
            metrics::record_auth_validation("jwt", "error", duration);
            debug!(kid = %kid, error = ?err, "jwt validation failed");
        }
    }

    result.map(|token_data| (token_data, kid))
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
    use std::time::{SystemTime, UNIX_EPOCH};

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

    fn sign_eddsa(kid: &str) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(kid.to_string());
        let key = EncodingKey::from_ed_der(ED25519_PRIVATE_DER);
        encode(&header, &claims(), &key).unwrap()
    }

    fn sign_hs256(kid: &str, secret: &[u8]) -> String {
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(kid.to_string());
        let key = EncodingKey::from_secret(secret);
        encode(&header, &claims(), &key).unwrap()
    }

    fn jwks(value: Value) -> JwkSet {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn valid_asymmetric_token_is_accepted_with_matching_or_omitted_use_and_alg() {
        let token = sign_eddsa("k1");
        assert_eq!(
            extract_unverified_issuer(&token).unwrap().as_deref(),
            Some(ISSUER)
        );
        let with_use_and_alg = jwks(json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "k1",
                "use": "sig",
                "alg": "EdDSA",
                "x": ED25519_PUBLIC_X
            }]
        }));
        let (data, kid) =
            validate_token_sync(&token, ISSUER, &with_use_and_alg, &audiences()).unwrap();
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
            validate_token_sync(&token, ISSUER, &without_optional_fields, &audiences()).is_ok()
        );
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
        let err = validate_token_sync(&token, ISSUER, &set, &audiences()).unwrap_err();
        assert_eq!(*err.kind(), ErrorKind::InvalidAlgorithm);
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
        let err = validate_token_sync(&token, ISSUER, &oct_set, &audiences()).unwrap_err();
        assert_eq!(*err.kind(), ErrorKind::InvalidAlgorithm);

        let confused_token = sign_hs256("k1", b"anything");
        let asym_set = jwks(json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "k1",
                "x": ED25519_PUBLIC_X
            }]
        }));
        let err =
            validate_token_sync(&confused_token, ISSUER, &asym_set, &audiences()).unwrap_err();
        assert_eq!(*err.kind(), ErrorKind::InvalidAlgorithm);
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
        let err = validate_token_sync(&token, ISSUER, &set, &audiences()).unwrap_err();
        assert_eq!(*err.kind(), ErrorKind::InvalidAlgorithm);
    }

    #[test]
    fn requires_iss_nbf_and_aud() {
        let set = jwks(json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "k1",
                "use": "sig",
                "alg": "EdDSA",
                "x": ED25519_PUBLIC_X
            }]
        }));
        let sign = |payload: Value| {
            let mut header = Header::new(Algorithm::EdDSA);
            header.kid = Some("k1".into());
            encode(
                &header,
                &payload,
                &EncodingKey::from_ed_der(ED25519_PRIVATE_DER),
            )
            .unwrap()
        };
        let one_of = audiences();

        // Missing iss must fail.
        let no_iss = sign(json!({ "sub": "u1", "aud": "api", "exp": future_exp() }));
        assert!(validate_token_sync(&no_iss, ISSUER, &set, &one_of).is_err());

        // Missing aud must always fail (wildcard audiences are forbidden).
        let no_aud = sign(json!({ "iss": ISSUER, "sub": "u1", "exp": future_exp() }));
        assert!(validate_token_sync(&no_aud, ISSUER, &set, &one_of).is_err());

        // Future nbf must fail.
        let future_nbf = sign(json!({
            "iss": ISSUER,
            "sub": "u1",
            "aud": "api",
            "nbf": future_exp() + 60,
            "exp": future_exp() + 120
        }));
        assert!(validate_token_sync(&future_nbf, ISSUER, &set, &one_of).is_err());

        // Expired within 60s leeway succeeds; expired beyond 60s fails.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let within_leeway = sign(json!({
            "iss": ISSUER,
            "sub": "u1",
            "aud": "api",
            "exp": now - 30
        }));
        assert!(validate_token_sync(&within_leeway, ISSUER, &set, &one_of).is_ok());
        let expired = sign(json!({
            "iss": ISSUER,
            "sub": "u1",
            "aud": "api",
            "exp": now - 65
        }));
        assert!(validate_token_sync(&expired, ISSUER, &set, &one_of).is_err());
    }
}
