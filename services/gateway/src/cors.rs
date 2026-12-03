use pingora::http::ResponseHeader;
use pingora::Result;

const ALLOW_METHODS: &str = "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS";
const BASE_ALLOW_HEADERS: &str = "Authorization, Content-Type";
const EXPOSE_HEADERS: &str =
    "X-Request-ID, Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset";

/// CORS from gateway environment (`CORS_ALLOWED_ORIGINS` / `CORS_ALLOWED_HEADERS`,
/// docs/reference/gateway.md#cors). `["*"]` allows any origin; an empty list allows none.
#[derive(Clone, Debug)]
pub struct CorsPolicy {
    allowed_origins: Vec<String>,
    allow_headers: String,
}

impl CorsPolicy {
    pub fn new(allowed_origins: Vec<String>, allowed_headers: &[String]) -> Self {
        let allow_headers = std::iter::once(BASE_ALLOW_HEADERS)
            .chain(allowed_headers.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(", ");
        Self {
            allowed_origins,
            allow_headers,
        }
    }

    /// `Access-Control-Allow-Origin` for this request's `Origin`, and whether it
    /// varies by origin. None = no cross-origin request is allowed.
    fn allow_origin<'a>(&'a self, request_origin: Option<&'a str>) -> Option<(&'a str, bool)> {
        if self.allowed_origins.iter().any(|o| o == "*") {
            return Some(("*", false));
        }
        let origin = request_origin?;
        self.allowed_origins
            .iter()
            .any(|allowed| allowed == origin)
            .then_some((origin, true))
    }

    fn apply_origin(
        &self,
        header: &mut ResponseHeader,
        request_origin: Option<&str>,
    ) -> Result<bool> {
        let Some((origin, varies)) = self.allow_origin(request_origin) else {
            return Ok(false);
        };
        header.insert_header("Access-Control-Allow-Origin", origin)?;
        if varies {
            append_vary_origin(header)?;
        }
        Ok(true)
    }

    /// Strips any `Access-Control-*` response headers set by an upstream service
    /// so the gateway's own CORS policy is authoritative (Level 3.6).
    pub fn strip_upstream_headers(header: &mut ResponseHeader) {
        let names: Vec<_> = header
            .headers
            .keys()
            .filter(|name| name.as_str().starts_with("access-control-"))
            .cloned()
            .collect();
        for name in names {
            header.remove_header(&name);
        }
    }

    /// On every response but a preflight: the origin, and the headers a browser may read.
    pub fn apply(&self, header: &mut ResponseHeader, request_origin: Option<&str>) -> Result<()> {
        if self.apply_origin(header, request_origin)? {
            header.insert_header("Access-Control-Expose-Headers", EXPOSE_HEADERS)?;
        }
        Ok(())
    }

    /// On a preflight: the origin, and what a request may send.
    pub fn apply_preflight(
        &self,
        header: &mut ResponseHeader,
        request_origin: Option<&str>,
    ) -> Result<()> {
        self.apply_origin(header, request_origin)?;
        header.insert_header("Access-Control-Allow-Methods", ALLOW_METHODS)?;
        header.insert_header("Access-Control-Allow-Headers", self.allow_headers.as_str())?;
        header.insert_header("Access-Control-Max-Age", "86400")?;
        Ok(())
    }
}

/// Appends `Origin` to any existing `Vary` header without clobbering upstream
/// values such as `Accept-Encoding`.
fn append_vary_origin(header: &mut ResponseHeader) -> Result<()> {
    let existing: Vec<String> = header
        .headers
        .get_all("vary")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if existing
        .iter()
        .any(|v| v == "*" || v.eq_ignore_ascii_case("origin"))
    {
        return Ok(());
    }
    let merged = if existing.is_empty() {
        "Origin".to_string()
    } else {
        format!("{}, Origin", existing.join(", "))
    };
    header.insert_header("Vary", merged)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_of(h: &ResponseHeader, name: &str) -> Option<String> {
        h.headers.get(name).map(|v| v.to_str().unwrap().to_string())
    }

    fn response(policy: &CorsPolicy, origin: Option<&str>) -> ResponseHeader {
        let mut h = ResponseHeader::build(200, None).unwrap();
        policy.apply(&mut h, origin).unwrap();
        h
    }

    #[test]
    fn any_origin_is_written_as_a_star() {
        let p = CorsPolicy::new(vec!["*".into()], &[]);
        let h = response(&p, Some("https://x.example"));
        assert_eq!(
            header_of(&h, "Access-Control-Allow-Origin").as_deref(),
            Some("*")
        );
        assert_eq!(header_of(&h, "Vary"), None);
        assert_eq!(
            header_of(&h, "Access-Control-Expose-Headers").as_deref(),
            Some(EXPOSE_HEADERS)
        );
    }

    #[test]
    fn a_listed_origin_is_echoed_and_others_get_nothing() {
        let p = CorsPolicy::new(vec!["https://app.example.com".into()], &[]);
        let h = response(&p, Some("https://app.example.com"));
        assert_eq!(
            header_of(&h, "Access-Control-Allow-Origin").as_deref(),
            Some("https://app.example.com")
        );
        assert_eq!(header_of(&h, "Vary").as_deref(), Some("Origin"));
        for origin in [Some("https://evil.example"), None] {
            let h = response(&p, origin);
            assert_eq!(header_of(&h, "Access-Control-Allow-Origin"), None);
            assert_eq!(header_of(&h, "Access-Control-Expose-Headers"), None);
        }
        // An empty list allows no cross-origin requests.
        let none = CorsPolicy::new(vec![], &[]);
        assert_eq!(
            header_of(
                &response(&none, Some("https://app.example.com")),
                "Access-Control-Allow-Origin"
            ),
            None
        );
    }

    #[test]
    fn a_preflight_lists_methods_and_headers_with_the_configured_ones() {
        let p = CorsPolicy::new(vec!["*".into()], &["idempotency-key".into()]);
        let mut h = ResponseHeader::build(204, None).unwrap();
        p.apply_preflight(&mut h, Some("https://x.example"))
            .unwrap();
        assert_eq!(
            header_of(&h, "Access-Control-Allow-Methods").as_deref(),
            Some(ALLOW_METHODS)
        );
        assert_eq!(
            header_of(&h, "Access-Control-Allow-Headers").as_deref(),
            Some("Authorization, Content-Type, idempotency-key")
        );
        assert_eq!(
            header_of(&h, "Access-Control-Max-Age").as_deref(),
            Some("86400")
        );
        assert_eq!(
            header_of(&h, "Access-Control-Allow-Origin").as_deref(),
            Some("*")
        );
    }

    #[test]
    fn upstream_cors_headers_are_stripped_before_applying_gateway_policy() {
        let p = CorsPolicy::new(vec!["https://app.example.com".into()], &[]);
        let mut h = ResponseHeader::build(200, None).unwrap();
        h.insert_header("Access-Control-Allow-Origin", "*").unwrap();
        h.insert_header("Access-Control-Allow-Credentials", "true")
            .unwrap();
        h.insert_header("Access-Control-Expose-Headers", "X-Secret")
            .unwrap();
        h.insert_header("X-App-Header", "keep").unwrap();

        CorsPolicy::strip_upstream_headers(&mut h);
        p.apply(&mut h, Some("https://evil.example")).unwrap();
        assert_eq!(header_of(&h, "Access-Control-Allow-Origin"), None);
        assert_eq!(header_of(&h, "Access-Control-Allow-Credentials"), None);
        assert_eq!(header_of(&h, "Access-Control-Expose-Headers"), None);
        assert_eq!(header_of(&h, "X-App-Header").as_deref(), Some("keep"));
    }

    #[test]
    fn vary_origin_appends_without_overwriting_existing_vary() {
        let p = CorsPolicy::new(vec!["https://app.example.com".into()], &[]);
        let mut h = ResponseHeader::build(200, None).unwrap();
        h.insert_header("Vary", "Accept-Encoding").unwrap();
        p.apply(&mut h, Some("https://app.example.com")).unwrap();
        assert_eq!(
            header_of(&h, "Vary").as_deref(),
            Some("Accept-Encoding, Origin")
        );

        // Idempotent when Origin is already present.
        let mut h2 = ResponseHeader::build(200, None).unwrap();
        h2.insert_header("Vary", "Accept-Encoding, Origin").unwrap();
        p.apply(&mut h2, Some("https://app.example.com")).unwrap();
        assert_eq!(
            header_of(&h2, "Vary").as_deref(),
            Some("Accept-Encoding, Origin")
        );

        // Wildcard Vary stays `*`.
        let mut h3 = ResponseHeader::build(200, None).unwrap();
        h3.insert_header("Vary", "*").unwrap();
        p.apply(&mut h3, Some("https://app.example.com")).unwrap();
        assert_eq!(header_of(&h3, "Vary").as_deref(), Some("*"));
    }
}
