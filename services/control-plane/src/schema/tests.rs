use std::path::{Path, PathBuf};

use super::*;

fn base() -> Value {
    json!({
        "kinds": {
            "organization": { "path": "/orgs/{organization}", "list_permission": "organization:read" },
            "project": {
                "parent": "organization",
                "path": "/projects/{project}",
                "list_permission": "project:read"
            }
        },
        "roles": { "admin": { "permissions": ["*"], "bindable_at": ["organization", "project"] } },
        "creator_role": "admin"
    })
}

fn errors(config: Value) -> Vec<FieldError> {
    check_config(&config).err().unwrap_or_default()
}

fn has_error_at(config: Value, path: &str) -> bool {
    errors(config).iter().any(|e| e.path == path)
}

#[test]
fn every_file_is_draft_2020_12() {
    for (name, _) in FILES {
        let schema = parsed(name);
        assert_eq!(
            schema["$schema"], "https://json-schema.org/draft/2020-12/schema",
            "{name}"
        );
        assert_eq!(schema["$id"], format!("{BASE}{name}"), "{name}");
        jsonschema::meta::validate(&schema).unwrap_or_else(|e| panic!("{name}: {e}"));
        compile(&json!({ "$ref": format!("{BASE}{name}") }));
    }
}

#[test]
fn a_minimal_config_passes() {
    check_config(&base()).unwrap();
}

#[test]
fn a_full_config_passes() {
    let mut c = base();
    c["deletion_grace"] = json!("30d");
    c["reserved_slugs"] = json!(["new", "settings", "api", "admin"]);
    c["defaults"] = json!({
        "rate_limit": ["standard"],
        "timeouts": { "connect": "10s", "read": "30s" },
        "max_body_bytes": 10485760
    });
    c["roles"]["member"] =
        json!({ "permissions": ["organization:read"], "bindable_at": ["organization"] });
    c["roles"]["developer"] = json!({
        "includes": ["member"],
        "permissions": ["project:create", "project:read", "project:write", "project:bindings:read"],
        "bindable_at": ["organization", "project"]
    });
    c["rate_limits"] = json!({
        "standard": { "requests": 60, "window": "60s" },
        "evals-org": { "requests": 300, "window": "1s", "count_at": "organization" }
    });
    c["services"] = json!({
        "identity": { "url": "http://identity:3000", "scopes": { "user": { "routes": [
            { "path": "/user", "upstream": "/users/{user.id}", "methods": ["GET", "PATCH", "DELETE"] }
        ] } } },
        "e10s": {
            "url": "http://e10s:3000",
            "timeouts": { "connect": "2s", "read": "30s" },
            "max_body_bytes": 1048576,
            "scopes": {
                "project": {
                    "upstream_prefix": "/projects/{project.id}",
                    "routes": [{
                        "path": "/plans/{plan_id}/versions",
                        "permissions": ["project:read"],
                        "methods": { "GET": null, "POST": { "permissions": "catalog:write" } }
                    }]
                },
                "user": { "routes": [{
                    "path": "/user/notification-settings",
                    "upstream": "/users/{user.id}/notification-settings",
                    "methods": ["GET", "PUT"]
                }] },
                "public": { "routes": [{ "path": "/health", "methods": ["GET"] }] }
            }
        }
    });
    check_config(&c).unwrap();
}

#[test]
fn shape_errors() {
    type Mutate = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, Mutate)> = vec![
        (
            "deletion_grace",
            Box::new(|c| c["deletion_grace"] = json!("30 days")),
        ),
        (
            "deletion_grace",
            Box::new(|c| c["deletion_grace"] = json!("0d")),
        ),
        (
            "reserved_slugs[0]",
            Box::new(|c| c["reserved_slugs"] = json!(["a_b"])),
        ),
        (
            "defaults.timeouts.connect",
            Box::new(|c| c["defaults"] = json!({ "timeouts": { "connect": 10000 } })),
        ),
        (
            "defaults.max_body_bytes",
            Box::new(|c| c["defaults"] = json!({ "max_body_bytes": 0 })),
        ),
        (
            "defaults.rate_limit",
            Box::new(|c| c["defaults"] = json!({ "rate_limit": [] })),
        ),
        (
            "defaults.rate_limit",
            Box::new(|c| c["defaults"] = json!({ "rate_limit": ["standard", "standard"] })),
        ),
        (
            "kinds",
            Box::new(|c| c["kinds"]["public"] = c["kinds"]["organization"].clone()),
        ),
        (
            "kinds",
            Box::new(|c| c["kinds"]["member"] = c["kinds"]["organization"].clone()),
        ),
        (
            "kinds",
            Box::new(|c| c["kinds"]["user"] = c["kinds"]["organization"].clone()),
        ),
        (
            "kinds",
            Box::new(|c| c["kinds"]["Org"] = c["kinds"]["organization"].clone()),
        ),
        (
            "kinds.project.path",
            Box::new(|c| c["kinds"]["project"]["path"] = json!("/projects/{project}/x")),
        ),
        (
            "kinds.project.list_permission",
            Box::new(|c| c["kinds"]["project"]["list_permission"] = json!("*")),
        ),
        (
            "roles",
            Box::new(|c| {
                c["roles"]["01jbx9q3t5vk8m2n4p6r7s8t9w"] = json!({ "permissions": ["organization:read"], "bindable_at": ["organization"] });
            }),
        ),
        (
            "roles.admin.permissions",
            Box::new(|c| c["roles"]["admin"]["permissions"] = json!(["*", "x"])),
        ),
        (
            "roles.admin",
            Box::new(|c| c["roles"]["admin"] = json!({ "permissions": [] })),
        ),
        (
            "custom_roles.permissions.x.bindable_at",
            Box::new(|c| {
                c["custom_roles"] = json!({ "permissions": { "x": { "bindable_at": [] } } })
            }),
        ),
        (
            "policy_claims[0]",
            Box::new(|c| c["policy_claims"] = json!(["bad..claim"])),
        ),
        (
            "rate_limits.p",
            Box::new(|c| c["rate_limits"] = json!({ "p": { "requests": 1 } })),
        ),
        (
            "rate_limits.p.window",
            Box::new(|c| c["rate_limits"] = json!({ "p": { "requests": 1, "window": 60 } })),
        ),
        (
            "rate_limits.p.requests",
            Box::new(|c| c["rate_limits"] = json!({ "p": { "requests": 0, "window": "1s" } })),
        ),
        ("", Box::new(|c| c["unknown"] = json!(1))),
    ];
    for (path, mutate) in cases {
        let mut c = base();
        mutate(&mut c);
        let errs = errors(c);
        assert!(errs.iter().any(|e| e.path == path), "{path}: {errs:?}");
    }
}

#[test]
fn durations() {
    for ok in ["1s", "90m", "12h", "30d"] {
        let mut c = base();
        c["deletion_grace"] = json!(ok);
        check_config(&c).unwrap();
    }
}

fn with_route(scope: &str, route: Value) -> Value {
    let mut c = base();
    c["services"] =
        json!({ "s": { "url": "http://s:3000", "scopes": { scope: { "routes": [route] } } } });
    c
}

#[test]
fn route_shapes() {
    let at = |scope: &str| format!("services.s.scopes.{scope}.routes[0]");
    let ok = |scope: &str, route: Value| {
        check_config(&with_route(scope, route.clone())).unwrap_or_else(|e| panic!("{route}: {e:?}"))
    };
    ok(
        "project",
        json!({ "path": "/", "methods": ["GET"], "permissions": "any_member" }),
    );
    ok(
        "project",
        json!({ "path": "/s", "methods": ["GET"], "permissions": "project:read" }),
    );
    ok(
        "project",
        json!({ "path": "/a", "methods": { "GET": null, "HEAD": { "audit": true } }, "permissions": ["a"] }),
    );
    for rl in [json!(false), json!(["p"]), json!(["p", "q"])] {
        ok(
            "public",
            json!({ "path": "/a", "methods": ["GET"], "rate_limit": rl }),
        );
    }
    // A route can't require "*", and [] is spelled any_member.
    let bad = with_route(
        "project",
        json!({ "path": "/a", "methods": ["GET"], "permissions": ["*"] }),
    );
    assert!(has_error_at(bad, &format!("{}.permissions", at("project"))));
    let bad = with_route(
        "project",
        json!({ "path": "/a", "methods": ["GET"], "permissions": [] }),
    );
    assert!(has_error_at(bad, &format!("{}.permissions", at("project"))));
    let bad = with_route(
        "project",
        json!({ "path": "/a", "methods": ["GET"], "permissions": ["any_member"] }),
    );
    assert!(has_error_at(bad, &format!("{}.permissions", at("project"))));
    for rl in [
        json!(true),
        json!(""),
        json!([]),
        json!({ "requests": 1, "window": "1s" }),
    ] {
        let bad = with_route(
            "public",
            json!({ "path": "/a", "methods": ["GET"], "rate_limit": rl }),
        );
        assert!(
            has_error_at(bad, &format!("{}.rate_limit", at("public"))),
            "{rl}"
        );
    }
    for methods in [
        json!(["OPTIONS"]),
        json!({ "OPTIONS": null }),
        json!([]),
        json!(["get"]),
    ] {
        let bad = with_route("public", json!({ "path": "/a", "methods": methods }));
        assert!(
            has_error_at(bad, &format!("{}.methods", at("public"))),
            "{methods}"
        );
    }
    for old in [
        json!({ "scope": "public" }),
        json!({ "resolve_deleted": true }),
        json!({ "required_labels": ["a"] }),
    ] {
        let mut route = json!({ "path": "/a", "methods": ["GET"] });
        route
            .as_object_mut()
            .unwrap()
            .extend(old.as_object().unwrap().clone());
        assert!(
            has_error_at(with_route("public", route), &at("public")),
            "{old}"
        );
    }
    let bad = with_route("public", json!({ "path": "a", "methods": ["GET"] }));
    assert!(has_error_at(bad, &format!("{}.path", at("public"))));
    let bad = with_route(
        "public",
        json!({ "path": "/a", "upstream": "/b?x=1", "methods": ["GET"] }),
    );
    assert!(has_error_at(bad, &format!("{}.upstream", at("public"))));
    // A scope needs routes; a service needs scopes.
    let mut c = base();
    c["services"] =
        json!({ "s": { "url": "http://s:3000", "scopes": { "public": { "routes": [] } } } });
    assert!(has_error_at(c, "services.s.scopes.public.routes"));
    let mut c = base();
    c["services"] = json!({ "s": { "url": "http://s:3000", "routes": [] } });
    assert!(has_error_at(c, "services.s"));
    for url in [
        "http://s",
        "http://s:3000",
        "https://s",
        "https://s:443",
        "https://api.example.com:8443",
    ] {
        let mut c = with_route("public", json!({ "path": "/a", "methods": ["GET"] }));
        c["services"]["s"]["url"] = json!(url);
        assert!(errors(c).is_empty(), "{url}");
    }
    for url in [
        "ftp://s:80",
        "http://s:0",
        "http://s:70000",
        "http://s:",
        "http://u@s:1",
        "http://s:1/x",
        "https://s/x",
        "https://s?a=1",
    ] {
        let mut c = with_route("public", json!({ "path": "/a", "methods": ["GET"] }));
        c["services"]["s"]["url"] = json!(url);
        assert!(has_error_at(c, "services.s.url"), "{url}");
    }
}

fn with_service(name: &str, service: Value) -> Value {
    let mut c = base();
    c["services"] = json!({ name: service });
    c
}

// Identity and audit are services like any other: scopes and routes,
// and nothing else.
#[test]
fn identity_and_audit_are_ordinary_services() {
    let identity = json!({ "url": "http://identity:3000", "scopes": { "organization": {
        "upstream_prefix": "/nodes/{organization.id}",
        "routes": [{ "path": "/", "methods": { "GET": { "permissions": ["organization:read"] } } }]
    } } });
    check_config(&with_service("identity", identity.clone())).unwrap();
    for (field, value) in [
        ("resources", json!({ "invites": false })),
        ("kinds", json!({ "project": { "resources": {} } })),
    ] {
        let mut s = identity.clone();
        s[field] = value;
        assert!(
            has_error_at(with_service("identity", s), "services.identity"),
            "{field}"
        );
    }
    // A url alone is no service.
    assert!(has_error_at(
        with_service("audit", json!({ "url": "http://audit:3002" })),
        "services.audit"
    ));
    // `{kind}` is no placeholder in a permission.
    let route = with_route(
        "project",
        json!({ "path": "/a", "methods": ["GET"], "permissions": ["{kind}:read"] }),
    );
    assert!(has_error_at(
        route,
        "services.s.scopes.project.routes[0].permissions"
    ));
}

fn compile_file(name: &str) -> Validator {
    compile(&json!({ "$ref": format!("{BASE}{name}") }))
}

#[test]
fn a_service_file_holds_one_service() {
    let file = compile_file("services.json");
    assert!(
        file.is_valid(&json!({ "e10s": { "url": "http://e10s:3000", "scopes": {
        "public": { "routes": [{ "path": "/health", "methods": ["GET"] }] }
    } } }))
    );
    let one = json!({ "url": "http://identity:3000", "scopes": { "public": {
        "routes": [{ "path": "/health", "methods": ["GET"] }]
    } } });
    assert!(file.is_valid(&json!({ "identity": one })));
    assert!(!file.is_valid(&json!({})));
    assert!(!file.is_valid(&json!({ "identity": one, "audit": one })));
}

#[test]
fn rate_limit_accepts_single_string_shorthand() {
    let mut c = base();
    c["rate_limits"] = json!({ "standard": { "requests": 60, "window": "60s" } });
    c["defaults"] = json!({ "rate_limit": "standard" });
    c["services"] = json!({
        "api": {
            "url": "http://api:3000",
            "scopes": {
                "public": {
                    "routes": [{ "path": "/health", "methods": ["GET"], "rate_limit": "standard" }]
                }
            }
        }
    });
    check_config(&c).unwrap();
    let cfg: crate::config::Config = serde_json::from_value(c).unwrap();
    assert_eq!(cfg.defaults.rate_limit, vec!["standard"]);
}

#[test]
fn schema_bundle_strips_relative_markdown_links() {
    let bundle = bundle();
    assert!(bundle.get("plat5.json").is_none());
    let serialized = bundle.to_string();
    assert!(
        !serialized.contains("](../../")
            && !serialized.contains("](../")
            && !serialized.contains(".md#"),
        "bundle still contains repo-relative markdown links"
    );
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn yaml(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text).unwrap();
    serde_json::to_value(yaml).unwrap()
}

#[test]
fn fixture_configs_pass() {
    check_config(&crate::fixtures::flat(
        &fixtures().join("catalog/plat5.yml"),
    ))
    .unwrap_or_else(|e| panic!("catalog: {e:?}"));
    let mut files = Vec::new();
    for case in std::fs::read_dir(fixtures().join("plans")).unwrap() {
        let case = case.unwrap().path();
        for name in ["before.yml", "after.yml"] {
            if case.join(name).exists() {
                files.push(case.join(name));
            }
        }
    }
    assert!(files.len() > 10, "{files:?}");
    for path in files {
        check_config(&yaml(&path)).unwrap_or_else(|e| panic!("{}: {e:?}", path.display()));
    }
}

#[test]
fn field_paths() {
    let v = json!({ "a": [ { "b": 1 } ] });
    assert_eq!(field_path(&v, "/a/0/b"), "a[0].b");
    assert_eq!(field_path(&v, ""), "");
}
