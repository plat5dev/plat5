use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

pub const SIGNATURE_HEADER: &str = "X-Plat5-Signature";
pub const CONTENT_DIGEST_HEADER: &str = "Content-Digest";
pub const SIGNATURE_VERSION: &str = "v2";
pub const PLANE_CUSTOMER: &str = "customer";

/// Computes the RFC 9530 SHA-256 `Content-Digest` header value for `body`,
/// matching `plat5/internal/svc/signing.ContentDigest` byte-for-byte.
pub fn content_digest(body: &[u8]) -> String {
    let sum: [u8; 32] = Sha256::digest(body).into();
    content_digest_from_hash(sum)
}

/// Formats a pre-computed SHA-256 digest as RFC 9530 `Content-Digest`.
pub fn content_digest_from_hash(digest: [u8; 32]) -> String {
    format!("sha-256=:{}:", STANDARD.encode(digest))
}

/// Ed25519 signer for outgoing upstream requests (`X-Plat5-Signature` v2,
/// plane `customer`, authority + SHA-256 `Content-Digest` binding).
#[derive(Clone)]
pub struct UpstreamSigner {
    key: SigningKey,
    kid: String,
}

impl fmt::Debug for UpstreamSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamSigner")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl UpstreamSigner {
    /// Construct from a base64url-no-pad 32-byte Ed25519 seed and optional `kid`.
    /// When `kid` is `None`, derives the first 16 lowercase hex chars of
    /// `SHA-256(public_key)`.
    pub fn from_seed_b64url(seed_b64url: &str, kid: Option<&str>) -> Result<Self, String> {
        let bytes = URL_SAFE_NO_PAD
            .decode(seed_b64url.trim())
            .map_err(|e| format!("must be base64url without padding: {e}"))?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|v: Vec<u8>| format!("must decode to 32 bytes, got {}", v.len()))?;
        let key = SigningKey::from_bytes(&seed);
        let kid = match kid {
            Some(raw) => {
                let k = raw.trim();
                validate_kid(k)?;
                k.to_string()
            }
            None => default_kid(&key),
        };
        Ok(Self { key, kid })
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Build the `X-Plat5-Signature` v2 header value using the current wall clock.
    pub fn sign_now<'a>(
        &self,
        authority: &str,
        method: &str,
        path_and_query: &str,
        request_id: &str,
        content_digest: &str,
        plat5_headers: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.sign(
            authority,
            method,
            path_and_query,
            request_id,
            content_digest,
            plat5_headers,
            now,
        )
    }

    /// Build the `X-Plat5-Signature` v2 header value for an explicit UTC timestamp.
    #[allow(clippy::too_many_arguments)]
    pub fn sign<'a>(
        &self,
        authority: &str,
        method: &str,
        path_and_query: &str,
        request_id: &str,
        content_digest: &str,
        plat5_headers: impl IntoIterator<Item = (&'a str, &'a str)>,
        timestamp: u64,
    ) -> String {
        let payload = canonical_payload(
            PLANE_CUSTOMER,
            &self.kid,
            timestamp,
            authority,
            method,
            path_and_query,
            request_id,
            content_digest,
            plat5_headers,
        );
        let sig = self.key.sign(payload.as_bytes());
        let encoded = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!(
            "{SIGNATURE_VERSION},plane={PLANE_CUSTOMER},kid={},t={timestamp},sig={encoded}",
            self.kid
        )
    }
}

/// Canonical payload (UTF-8, `\n`-delimited), byte-exact with
/// `plat5/internal/svc/signing.CanonicalPayload`:
/// ```text
/// v2\n
/// <plane>\n
/// <kid>\n
/// <t>\n
/// <lowercase_authority>\n
/// <UPPERCASE_METHOD>\n
/// <path_and_query>\n
/// <X-Request-ID>\n
/// <Content-Digest>\n
/// <sorted x-plat5-* headers as lowercase-name:value\n>
/// ```
#[allow(clippy::too_many_arguments)]
pub fn canonical_payload<'a>(
    plane: &str,
    kid: &str,
    timestamp: u64,
    authority: &str,
    method: &str,
    path_and_query: &str,
    request_id: &str,
    content_digest: &str,
    plat5_headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> String {
    let mut headers: Vec<(String, &str)> = plat5_headers
        .into_iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value))
        .filter(|(name, _)| name.starts_with("x-plat5-") && name != "x-plat5-signature")
        .collect();
    headers.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));

    let mut out = String::with_capacity(160 + headers.len() * 48);
    out.push_str(SIGNATURE_VERSION);
    out.push('\n');
    out.push_str(plane);
    out.push('\n');
    out.push_str(kid);
    out.push('\n');
    out.push_str(&timestamp.to_string());
    out.push('\n');
    out.push_str(&authority.trim().to_ascii_lowercase());
    out.push('\n');
    out.push_str(&method.to_ascii_uppercase());
    out.push('\n');
    out.push_str(path_and_query);
    out.push('\n');
    out.push_str(request_id);
    out.push('\n');
    out.push_str(content_digest);
    out.push('\n');
    for (name, value) in headers {
        out.push_str(&name);
        out.push(':');
        out.push_str(value);
        out.push('\n');
    }
    out
}

pub fn validate_kid(kid: &str) -> Result<(), String> {
    if kid.is_empty() || kid.len() > 64 {
        return Err("must be 1 to 64 characters".to_string());
    }
    if !kid
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("may contain only ASCII letters, digits, '.', '_' and '-'".to_string());
    }
    Ok(())
}

fn default_kid(key: &SigningKey) -> String {
    let hash = Sha256::digest(key.verifying_key().as_bytes());
    let mut hex = String::with_capacity(16);
    for byte in &hash[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    fn test_seed_b64() -> String {
        URL_SAFE_NO_PAD.encode([7u8; 32])
    }

    #[test]
    fn canonical_payload_v2_matches_go_spec_byte_for_byte() {
        let digest = content_digest(br#"{"name":"Acme"}"#);
        let payload = canonical_payload(
            PLANE_CUSTOMER,
            "k-2026-11",
            1700000000,
            "Identity.Internal:3000",
            "post",
            "/projects/01jbx/plans?limit=10",
            "550e8400-e29b-41d4-a716-446655440000",
            &digest,
            [
                ("X-Plat5-Project-Id", "01jbx"),
                ("X-Plat5-Signature", "should-be-ignored"),
                ("X-Plat5-Organization-Id", "01jbw"),
                ("X-Plat5-Member-Id", "01jby"),
                ("X-Other", "ignored"),
            ],
        );
        assert_eq!(
            payload,
            format!(
                "v2\n\
                 customer\n\
                 k-2026-11\n\
                 1700000000\n\
                 identity.internal:3000\n\
                 POST\n\
                 /projects/01jbx/plans?limit=10\n\
                 550e8400-e29b-41d4-a716-446655440000\n\
                 {digest}\n\
                 x-plat5-member-id:01jby\n\
                 x-plat5-organization-id:01jbw\n\
                 x-plat5-project-id:01jbx\n"
            )
        );
    }

    #[test]
    fn canonical_payload_supports_public_empty_body_and_streamed_omitted_digest() {
        let empty_digest = content_digest(b"");
        let empty_payload = canonical_payload(
            PLANE_CUSTOMER,
            "k1",
            1700000000,
            "api:3000",
            "GET",
            "/health",
            "req-1",
            &empty_digest,
            std::iter::empty(),
        );
        assert_eq!(
            empty_payload,
            "v2\ncustomer\nk1\n1700000000\napi:3000\nGET\n/health\nreq-1\nsha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:\n"
        );

        let streamed_payload = canonical_payload(
            PLANE_CUSTOMER,
            "k1",
            1700000000,
            "upload:3000",
            "PUT",
            "/blobs/large",
            "req-2",
            "",
            std::iter::empty(),
        );
        assert_eq!(
            streamed_payload,
            "v2\ncustomer\nk1\n1700000000\nupload:3000\nPUT\n/blobs/large\nreq-2\n\n"
        );
    }

    #[test]
    fn content_digest_matches_rfc9530_sha256_empty_and_non_empty() {
        assert_eq!(
            content_digest(b""),
            "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
        );
        assert_eq!(
            content_digest(b"hello"),
            "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:"
        );
    }

    #[test]
    fn signs_and_verifies_ed25519_v2_round_trip() {
        let signer = UpstreamSigner::from_seed_b64url(&test_seed_b64(), Some("k-1")).unwrap();
        let digest = content_digest(b"payload");
        let header = signer.sign(
            "identity:3000",
            "POST",
            "/projects/01jbx/items?active=true",
            "req-123",
            &digest,
            [
                ("X-Plat5-Project-Id", "01jbx"),
                ("X-Plat5-Member-Id", "01jby"),
            ],
            1700000042,
        );
        let parts: Vec<&str> = header.split(',').collect();
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[0], "v2");
        assert_eq!(parts[1], "plane=customer");
        assert_eq!(parts[2], "kid=k-1");
        assert_eq!(parts[3], "t=1700000042");
        let sig_b64 = parts[4].strip_prefix("sig=").unwrap();
        assert_eq!(sig_b64.len(), 86);
        let sig_bytes: [u8; 64] = URL_SAFE_NO_PAD.decode(sig_b64).unwrap().try_into().unwrap();
        let sig = Signature::from_bytes(&sig_bytes);

        let verifying_key: VerifyingKey = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        let expected_payload = canonical_payload(
            PLANE_CUSTOMER,
            "k-1",
            1700000042,
            "identity:3000",
            "POST",
            "/projects/01jbx/items?active=true",
            "req-123",
            &digest,
            [
                ("X-Plat5-Member-Id", "01jby"),
                ("X-Plat5-Project-Id", "01jbx"),
            ],
        );
        verifying_key
            .verify(expected_payload.as_bytes(), &sig)
            .expect("signature must verify");
    }

    #[test]
    fn default_kid_is_16_hex_chars_from_public_key_sha256() {
        let signer = UpstreamSigner::from_seed_b64url(&test_seed_b64(), None).unwrap();
        assert_eq!(signer.kid().len(), 16);
        assert!(signer
            .kid()
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        let signer2 = UpstreamSigner::from_seed_b64url(&test_seed_b64(), None).unwrap();
        assert_eq!(signer.kid(), signer2.kid());
    }

    #[test]
    fn rejects_invalid_seed_and_kid() {
        assert!(UpstreamSigner::from_seed_b64url("not-base64!!!", None).is_err());
        assert!(
            UpstreamSigner::from_seed_b64url(&URL_SAFE_NO_PAD.encode([1u8; 16]), None).is_err()
        );
        assert!(UpstreamSigner::from_seed_b64url(&test_seed_b64(), Some("")).is_err());
        assert!(UpstreamSigner::from_seed_b64url(&test_seed_b64(), Some("bad kid")).is_err());
        assert!(UpstreamSigner::from_seed_b64url(&test_seed_b64(), Some("a,b")).is_err());
        assert!(UpstreamSigner::from_seed_b64url(&test_seed_b64(), Some(&"a".repeat(65))).is_err());
    }
}
