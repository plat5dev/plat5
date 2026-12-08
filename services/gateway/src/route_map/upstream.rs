//! A route's upstream template: compiled when the route is built, filled per
//! request (docs/reference/config/services.md#upstream).
//!
//! Also provides unified path-segment percent-decoding, validation, and
//! re-encoding so literal smuggling (`%73ettings`), traversal (`..`, `%2e%2e`),
//! encoded delimiters (`%2f`, `%5c`, `%3f`, `%23`), double encoding (`%25`),
//! backslashes, and control bytes are rejected identically before route match
//! and during upstream fill.

use std::collections::BTreeMap;

use super::Scope;

#[derive(Debug, PartialEq, Eq)]
enum Part {
    Text(String),
    /// `{<kind>.id}`: the chain node at this position.
    Node(usize),
    /// `{member.id}`
    Member,
    /// `{user.id}`
    User,
    /// `{<param>}`: one of the route's own params, as matched.
    Param(String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Upstream {
    parts: Vec<Part>,
}

/// What the gateway fills an upstream with. Never a slug, never a principal id.
#[derive(Clone, Copy)]
pub struct Values<'a> {
    /// The chain's node ids, root first.
    pub nodes: &'a [&'a str],
    pub member_id: Option<&'a str>,
    pub user_id: Option<&'a str>,
    pub params: &'a BTreeMap<String, String>,
}

/// A path or route param that would alter routing or upstream paths: **400**.
#[derive(Debug, PartialEq, Eq)]
pub struct BadParam;

impl Upstream {
    /// Err names a placeholder the scope doesn't provide.
    pub fn compile(
        template: &str,
        scope: &Scope,
        chain: &[String],
        own_params: &[&str],
    ) -> Result<Self, String> {
        let mut parts = Vec::new();
        let mut rest = template;
        while let Some(start) = rest.find('{') {
            if start > 0 {
                parts.push(Part::Text(rest[..start].to_string()));
            }
            let after = &rest[start + 1..];
            let end = after
                .find('}')
                .ok_or_else(|| "unclosed { in upstream".to_string())?;
            let name = &after[..end];
            let part = match name.split_once('.') {
                Some(("member", "id")) if matches!(scope, Scope::Kind(_)) => Some(Part::Member),
                Some(("user", "id")) if *scope == Scope::User => Some(Part::User),
                Some((kind, "id")) => chain.iter().position(|k| k == kind).map(Part::Node),
                Some(_) => None,
                None => own_params
                    .contains(&name)
                    .then(|| Part::Param(name.to_string())),
            };
            parts.push(part.ok_or_else(|| format!("upstream placeholder {{{name}}}"))?);
            rest = &after[end + 1..];
        }
        if !rest.is_empty() {
            parts.push(Part::Text(rest.to_string()));
        }
        Ok(Self { parts })
    }

    /// Fills the upstream HTTP path, validating and percent-encoding route params.
    /// Inserted values are not scanned again.
    pub fn fill(&self, values: Values<'_>) -> Result<String, BadParam> {
        self.fill_inner(values, true)
    }

    /// Fills an AuthZEN resource id template, validating segments without
    /// URI percent-encoding.
    pub fn fill_resource_id(&self, values: Values<'_>) -> Result<String, BadParam> {
        self.fill_inner(values, false)
    }

    fn fill_inner(&self, values: Values<'_>, encode_uri: bool) -> Result<String, BadParam> {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Text(text) => out.push_str(text),
                Part::Node(i) => out.push_str(values.nodes[*i]),
                Part::Member => out.push_str(values.member_id.unwrap_or_default()),
                Part::User => out.push_str(values.user_id.unwrap_or_default()),
                Part::Param(name) => {
                    let value = values.params.get(name).ok_or(BadParam)?;
                    let decoded = validate_param_value(value)?;
                    if encode_uri {
                        out.push_str(&percent_encode_segment(&decoded));
                    } else {
                        out.push_str(&decoded);
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Percent-decodes and validates every segment of a request path starting with `/`.
///
/// Rejects:
/// - Paths not starting with `/`
/// - Raw `\`, `?`, `#`, control bytes (`< 0x20` or `0x7f`)
/// - Malformed `%` escapes or double-encoded `%25`
/// - Encoded `/`, `\`, `?`, `#`, or control bytes (`%00`..=`%1f`, `%7f`)
/// - Non-UTF-8 decoded bytes
/// - Dot segments `.` and `..` (raw or percent-encoded, e.g. `%2e%2e`)
pub fn canonicalize_path(raw_path: &str) -> Result<Vec<String>, BadParam> {
    if !raw_path.starts_with('/') {
        return Err(BadParam);
    }
    let mut segments = Vec::new();
    for (idx, seg) in raw_path.split('/').enumerate() {
        if idx == 0 {
            segments.push(String::new());
            continue;
        }
        if seg.is_empty() {
            // Preserve empty segments so `/api/` and `//` stay non-matching on
            // non-root routes while `/` keeps `["", ""]`.
            segments.push(String::new());
            continue;
        }
        segments.push(decode_and_validate_segment(seg)?);
    }
    Ok(segments)
}

/// Validates and percent-decodes one non-empty raw URL path segment.
pub fn decode_and_validate_segment(raw: &str) -> Result<String, BadParam> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b'\\' | b'/' | b'?' | b'#') || b < 0x20 || b == 0x7f {
            return Err(BadParam);
        }
        if b == b'%' {
            let Some(&[b'%', h, l]) = bytes.get(i..i + 3) else {
                return Err(BadParam);
            };
            let (Some(h), Some(l)) = (hex_val(h), hex_val(l)) else {
                return Err(BadParam);
            };
            let decoded = (h << 4) | l;
            if matches!(decoded, b'%' | b'/' | b'\\' | b'?' | b'#')
                || decoded < 0x20
                || decoded == 0x7f
            {
                return Err(BadParam);
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    let s = String::from_utf8(out).map_err(|_| BadParam)?;
    if s.is_empty() || s == "." || s == ".." {
        return Err(BadParam);
    }
    Ok(s)
}

/// Validates a param value during `Upstream::fill` (defense in depth when called
/// directly or after `canonicalize_path`).
fn validate_param_value(value: &str) -> Result<String, BadParam> {
    if value.is_empty() {
        return Err(BadParam);
    }
    if value.contains('%') {
        return decode_and_validate_segment(value);
    }
    if value == "."
        || value == ".."
        || value
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b'?' | b'#') || b < 0x20 || b == 0x7f)
    {
        return Err(BadParam);
    }
    Ok(value.to_string())
}

/// Percent-encodes a decoded path segment for RFC 3986 path safety when
/// forwarding to an upstream service.
pub fn percent_encode_segment(decoded: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(decoded.len());
    for &b in decoded.as_bytes() {
        if is_unreserved_or_subdelim(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn is_unreserved_or_subdelim(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b':'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b'='
        )
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain() -> Vec<String> {
        vec!["organization".into(), "project".into()]
    }

    fn project() -> Scope {
        Scope::Kind("project".into())
    }

    fn params(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn fills_node_ids_the_member_and_params() {
        let up = Upstream::compile(
            "/projects/{project.id}/plans/{plan_id}/by/{member.id}/in/{organization.id}",
            &project(),
            &chain(),
            &["plan_id"],
        )
        .unwrap();
        let p = params(&[("plan_id", "pro")]);
        let got = up
            .fill(Values {
                nodes: &["01o", "01p"],
                member_id: Some("01m"),
                user_id: None,
                params: &p,
            })
            .unwrap();
        assert_eq!(got, "/projects/01p/plans/pro/by/01m/in/01o");
    }

    #[test]
    fn a_user_route_fills_the_user() {
        let up = Upstream::compile("/users/{user.id}/keys", &Scope::User, &[], &[]).unwrap();
        let p = params(&[]);
        let got = up
            .fill(Values {
                nodes: &[],
                member_id: None,
                user_id: Some("01u"),
                params: &p,
            })
            .unwrap();
        assert_eq!(got, "/users/01u/keys");
    }

    #[test]
    fn a_placeholder_the_scope_lacks_cannot_compile() {
        for (template, scope) in [
            ("/x/{folder.id}", project()),
            ("/x/{project.slug}", project()),
            ("/x/{user.id}", project()),
            ("/x/{member.id}", Scope::User),
            ("/x/{member.id}", Scope::Public),
            ("/x/{project}", project()),
            ("/x/{other}", project()),
            ("/x/{plan_id", project()),
        ] {
            let err = Upstream::compile(template, &scope, &chain(), &["plan_id"]).unwrap_err();
            assert!(err.contains("upstream"), "{template}: {err}");
        }
    }

    #[test]
    fn unified_segment_rejection_and_reencoding() {
        let up = Upstream::compile("/w/{id}", &Scope::Public, &[], &["id"]).unwrap();
        let fill = |v: &str| {
            let p = params(&[("id", v)]);
            up.fill(Values {
                nodes: &[],
                member_id: None,
                user_id: None,
                params: &p,
            })
        };
        for bad in [
            "", ".", "..", "%2e", "%2E", "%2e%2E", ".%2e", "a%2Fb", "a%2fb", "a%5cb", "a%5Cb",
            "a\\b", "a%3fb", "a%23b", "a%252e", "a%00b", "a%1fb", "a%7fb", "a\x00b", "a\nb", "a%2",
            "%zz",
        ] {
            assert_eq!(fill(bad), Err(BadParam), "expected Err for {bad:?}");
        }
        // Decoded spaces and UTF-8 are safely re-encoded upstream; plain unreserved chars stay literal.
        assert_eq!(fill("a.b"), Ok("/w/a.b".into()));
        assert_eq!(fill("..."), Ok("/w/...".into()));
        assert_eq!(fill("a b"), Ok("/w/a%20b".into()));
        assert_eq!(fill("a%20b"), Ok("/w/a%20b".into()));
        assert_eq!(fill("%41"), Ok("/w/A".into()));
        // Semicolons (raw or percent-encoded) are always encoded as %3B to
        // block servlet/Spring matrix path-param traversal (`..;foo`).
        assert_eq!(fill("..;foo"), Ok("/w/..%3Bfoo".into()));
        assert_eq!(fill("..%3bfoo"), Ok("/w/..%3Bfoo".into()));
        assert_eq!(fill("..%3Bfoo"), Ok("/w/..%3Bfoo".into()));
        assert_eq!(fill("a;b=1"), Ok("/w/a%3Bb=1".into()));

        // Resource IDs stay decoded rather than URI-encoded.
        let p = params(&[("id", "doc 1")]);
        assert_eq!(
            up.fill_resource_id(Values {
                nodes: &[],
                member_id: None,
                user_id: None,
                params: &p,
            }),
            Ok("/w/doc 1".into())
        );
    }

    #[test]
    fn canonicalize_path_decodes_literals_and_rejects_smuggling() {
        assert_eq!(
            canonicalize_path("/orgs/acme/%73ettings").unwrap(),
            vec!["", "orgs", "acme", "settings"]
        );
        assert_eq!(
            canonicalize_path("/orgs/acme/docs/my%20doc").unwrap(),
            vec!["", "orgs", "acme", "docs", "my doc"]
        );
        for bad in [
            "no-leading-slash",
            "/orgs/..",
            "/orgs/%2e%2e/secret",
            "/orgs/a%2fb",
            "/orgs/a%5cb",
            "/orgs/a\\b",
            "/orgs/a%3fb",
            "/orgs/a%23b",
            "/orgs/%252e%252e",
            "/orgs/a%00b",
            "/orgs/%2",
        ] {
            assert_eq!(canonicalize_path(bad), Err(BadParam), "{bad}");
        }
    }
}
