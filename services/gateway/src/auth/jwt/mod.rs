mod cache;
mod state;
mod validate;

pub use cache::{is_unexpired, parse_exp, JwtCache};
pub use state::{JwksUnavailable, JwtValidatorState, DEFAULT_JWKS_MAX_STALE_TTL};
pub use validate::{
    extract_kid, extract_unverified_issuer, is_allowed_typ, is_rejected_id_token, normalize_typ,
    precheck_unverified_for_refresh, validate_token, JwtValidationError,
};

/// Clock-skew leeway applied consistently during JWT validation and cached-claim expiry checks.
pub(crate) const JWT_LEEWAY_SECS: u64 = 60;
