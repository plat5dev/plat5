mod cache;
mod state;
mod validate;

pub use cache::{is_unexpired, JwtCache};
pub use state::{JwksUnavailable, JwtValidatorState};
pub use validate::{extract_kid, extract_unverified_issuer, validate_token};

/// Clock-skew leeway applied consistently during JWT validation and cached-claim expiry checks.
pub(crate) const JWT_LEEWAY_SECS: u64 = 60;
