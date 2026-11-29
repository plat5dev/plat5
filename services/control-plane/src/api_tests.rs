//! The admin API and feeds against a real Postgres, end to end through the
//! routers. Set `TEST_DATABASE_URL` to run it; it drops and recreates the
//! `control_plane` schema there. Without it the test is skipped.

use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::counts::{CountsResponse, FixedCounts, KindCounts};
use crate::feed::Feed;
use crate::fixtures;
use crate::store::Store;
use crate::AppState;

const TOKEN: &str = "test-admin-token";

fn fixture(case: &str, file: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/plans")
        .join(case)
        .join(file);
    let yaml: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    serde_json::to_value(yaml).unwrap()
}

struct Api {
    public: Router,
    internal: Router,
}

impl Api {
    async fn call(
        &self,
        router: &Router,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {TOKEN}"));
        let body = match body {
            Some(b) => {
                req = req.header("content-type", "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        let resp = router
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    async fn admin(&self, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        self.call(&self.public, method, uri, body).await
    }

    async fn feed(&self, uri: &str) -> (StatusCode, Value) {
        self.call(&self.internal, "GET", uri, None).await
    }
}

fn with(mut config: Value, extra: Value) -> Value {
    for (k, v) in extra.as_object().unwrap() {
        config[k] = v.clone();
    }
    config
}

fn folder_counts(nodes: u64) -> CountsResponse {
    CountsResponse {
        kinds: [(
            "folder".to_string(),
            KindCounts {
                nodes,
                sample: (0..nodes)
                    .map(|i| format!("01jb8z3m5q000000000000000{i}"))
                    .collect(),
            },
        )]
        .into(),
    }
}

#[tokio::test]
async fn plan_and_apply_against_postgres() {
    let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("skipped: set TEST_DATABASE_URL to run against Postgres");
        return;
    };
    {
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        sqlx::query("DROP SCHEMA IF EXISTS control_plane CASCADE")
            .execute(&pool)
            .await
            .unwrap();
    }
    let store = Store::connect(&url).await.unwrap();
    let counts = Arc::new(FixedCounts::new(folder_counts(2)));
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let state = AppState {
        feed: Feed::spawn(store.clone(), 0, shutdown_rx),
        store,
        counts: counts.clone(),
        auth: crate::auth::Authenticator::static_token(TOKEN),
    };
    let api = Api {
        public: crate::api::public_router(state.clone()),
        internal: crate::api::internal_router(state),
    };

    // Before the first apply, nothing to read.
    assert_eq!(
        api.admin("GET", "/config", None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(api.feed("/internal/gateway").await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        api.feed("/internal/identity").await.0,
        StatusCode::NOT_FOUND
    );

    // Auth: the admin token, compared whole; the schema is open.
    for auth in [None, Some("Bearer wrong"), Some("Bearer test-admin-tok")] {
        let mut req = Request::get("/config");
        if let Some(a) = auth {
            req = req.header("authorization", a);
        }
        let resp = api
            .public
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{auth:?}");
    }
    let resp = api
        .public
        .clone()
        .oneshot(Request::get("/schema").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22)
        .await
        .unwrap();
    let schema: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        schema["config.json"]["$id"],
        json!("https://plat5.com/schema/config.json")
    );
    assert_eq!(
        api.admin("POST", "/catalog", Some(json!({}))).await.0,
        StatusCode::NOT_FOUND
    );

    // The first apply: organizations, projects and folders.
    let first = fixture("remove-kind", "before.yml");
    let (status, plan) = api
        .admin("POST", "/apply?dry_run=true", Some(first.clone()))
        .await;
    assert_eq!(status, StatusCode::OK, "{plan}");
    assert_eq!(plan["revision"], json!(0));
    assert_eq!(counts.calls(), 0);

    let (status, err) = api.admin("POST", "/apply", Some(first.clone())).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        err["error"]["details"]["fields"][0]["path"],
        json!("expect")
    );

    let (status, applied) = api
        .admin(
            "POST",
            "/apply",
            Some(with(first.clone(), json!({ "expect": { "revision": 0 } }))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["revision"], json!(1));
    assert_eq!(applied["summary"], plan["summary"]);
    assert!(applied.get("services").is_none());

    // Stored as sent; served shaped for each reader.
    let (_, config) = api.admin("GET", "/config", None).await;
    assert_eq!(config["revision"], json!(1));
    assert_eq!(config["config"], first);
    let (status, gateway) = api.feed("/internal/gateway?after=0").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(gateway["revision"], json!(1));
    // The dry run's services are what the feed serves once it's applied.
    assert_eq!(plan["services"], gateway["services"]);
    assert!(gateway.get("cors").is_none());
    let routes = gateway["services"]["e10s"]["routes"].as_array().unwrap();
    assert!(routes.iter().any(|r| r["path"]
        == json!("/orgs/{organization}/folders/{folder}/plans")
        && r["upstream"] == json!("/folders/{folder.id}/plans")));
    let (_, identity) = api.feed("/internal/identity").await;
    assert_eq!(identity["deletion_grace"], json!("30d"));
    assert_eq!(identity["creator_role"], json!("admin"));

    // The same config again: nothing to write.
    let (status, again) = api
        .admin(
            "POST",
            "/apply",
            Some(with(first.clone(), json!({ "expect": { "revision": 1 } }))),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["revision"], json!(1));

    // Removing folder while it has nodes is blocked.
    let next = fixture("remove-kind", "after.yml");
    let (_, plan) = api
        .admin("POST", "/apply?dry_run=true", Some(next.clone()))
        .await;
    assert_eq!(plan["revision"], json!(1));
    assert_eq!(plan["summary"]["blocked"], json!(1));
    let folder = plan["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["what"] == json!("kind"))
        .unwrap();
    assert_eq!(
        folder["blocked"],
        json!({ "reason": "kind_not_empty", "in_the_way": { "nodes": 2, "sample": [
            "01jb8z3m5q0000000000000000", "01jb8z3m5q0000000000000001"
        ] } })
    );
    let (status, err) = api
        .admin(
            "POST",
            "/apply",
            Some(with(next.clone(), json!({ "expect": { "revision": 1 } }))),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        err["error"]["details"]["fields"][0]["path"],
        json!("kinds.folder")
    );

    // A stale expect.
    let (status, err) = api
        .admin(
            "POST",
            "/apply",
            Some(with(next.clone(), json!({ "expect": { "revision": 0 } }))),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"]["code"], json!("PLAN_STALE"));
    assert_eq!(
        err["error"]["details"],
        json!({ "precondition": "revision", "expected": 0, "actual": 1 })
    );

    // Its nodes deleted but not purged still block it.
    counts.set(folder_counts(1));
    let (status, err) = api
        .admin(
            "POST",
            "/apply",
            Some(with(next.clone(), json!({ "expect": { "revision": 1 } }))),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        err["error"]["details"]["fields"][0],
        json!({
            "path": "kinds.folder",
            "message": "blocked (kind_not_empty): folder has 1 nodes, live or deleted; delete them first and wait for the purge, such as 01jb8z3m5q0000000000000000"
        })
    );

    // Once its nodes are purged, folder goes.
    counts.set(folder_counts(0));
    let (status, applied) = api
        .admin(
            "POST",
            "/apply",
            Some(with(next.clone(), json!({ "expect": { "revision": 1 } }))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["revision"], json!(2));
    assert_eq!(
        applied["summary"],
        json!({ "add": 0, "change": 2, "remove": 1, "blocked": 0 })
    );
    let (_, gateway) = api.feed("/internal/gateway?after=1").await;
    assert_eq!(gateway["revision"], json!(2));
    assert_eq!(plan["services"], gateway["services"]);

    let (_, revisions) = api.admin("GET", "/revisions", None).await;
    assert_eq!(revisions["has_more"], json!(false));
    let revs: Vec<&Value> = revisions["revisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| &r["revision"])
        .collect();
    assert_eq!(revs, [&json!(2), &json!(1)]);
    let (_, page1) = api.admin("GET", "/revisions?limit=1", None).await;
    assert_eq!(page1["has_more"], json!(true));
    assert_eq!(page1["revisions"][0]["revision"], json!(2));
    let (_, page2) = api
        .admin("GET", "/revisions?limit=1&starting_after=2", None)
        .await;
    assert_eq!(page2["has_more"], json!(false));
    assert_eq!(page2["revisions"][0]["revision"], json!(1));
    let (_, one) = api.admin("GET", "/revisions/1", None).await;
    assert_eq!(one["config"], first);
    assert_eq!(
        api.admin("GET", "/revisions/9", None).await.0,
        StatusCode::NOT_FOUND
    );

    // Validation names field paths, two routes of one shape included.
    let mut bad = next.clone();
    bad["services"]["e10s"]["scopes"]["team"] = bad["services"]["e10s"]["scopes"]["public"].clone();
    bad["expect"] = json!({ "revision": 2 });
    let (status, err) = api.admin("POST", "/apply", Some(bad)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        err["error"]["details"]["fields"][0]["path"],
        json!("services.e10s.scopes.team")
    );
    let mut clash = next.clone();
    clash["services"]["other"] = json!({ "url": "http://o:1", "scopes": { "public": { "routes": [{ "path": "/health", "methods": ["GET"] }] } } });
    let (status, err) = api.admin("POST", "/apply?dry_run=true", Some(clash)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        err["error"]["details"]["fields"][0]["path"],
        json!("services.other.scopes.public.routes[0].path")
    );

    // YAML bodies.
    let yaml = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/plans/remove-kind/after.yml"),
    )
    .unwrap();
    let resp = api
        .public
        .clone()
        .oneshot(
            Request::post("/apply?dry_run=true")
                .header("authorization", format!("Bearer {TOKEN}"))
                .header("content-type", "application/yaml")
                .body(Body::from(yaml))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Gateway and identity replicas report on their long poll; /status lists both.
    let (_, status) = api.admin("GET", "/status", None).await;
    assert_eq!(
        status,
        json!({ "revision": 2, "gateway": [], "identity": [] })
    );
    let (code, _) = api
        .feed("/internal/gateway?replica=gw-2&loaded=1&refused=2&reason=route%20%2Fx%3A%20bad")
        .await;
    assert_eq!(code, StatusCode::OK);
    api.feed("/internal/gateway?replica=gw-1&loaded=1").await;
    api.feed("/internal/gateway?replica=gw-1&loaded=2").await;
    api.feed("/internal/identity?replica=id-1&loaded=2").await;
    let (_, status) = api.admin("GET", "/status", None).await;
    assert_eq!(status["revision"], json!(2));
    let gateway = status["gateway"].as_array().unwrap();
    assert_eq!(gateway.len(), 2);
    assert_eq!(gateway[0]["replica"], json!("gw-1"));
    assert_eq!(gateway[0]["loaded"], json!(2));
    assert_eq!(gateway[0]["refused"], Value::Null);
    assert_eq!(
        gateway[1]["refused"],
        json!({ "revision": 2, "reason": "route /x: bad" })
    );
    assert!(gateway[1]["seen_at"].is_string());
    let identity_replicas = status["identity"].as_array().unwrap();
    assert_eq!(identity_replicas.len(), 1);
    assert_eq!(identity_replicas[0]["replica"], json!("id-1"));
    assert_eq!(identity_replicas[0]["loaded"], json!(2));

    // Identity's and audit's routes too: their files, served as written.
    let catalog = fixtures::flat(&fixtures::dir().join("catalog/plat5.yml"));
    let (status, plan) = api
        .admin("POST", "/apply?dry_run=true", Some(catalog.clone()))
        .await;
    assert_eq!(status, StatusCode::OK, "{plan}");
    let routes = |s: &str| plan["services"][s]["routes"].as_array().unwrap().len();
    assert!(routes("identity") > 0 && routes("audit") > 0);
    let (status, applied) = api
        .admin(
            "POST",
            "/apply",
            Some(with(
                catalog.clone(),
                json!({ "expect": { "revision": 2 } }),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    let (_, gateway) = api.feed("/internal/gateway?after=2").await;
    assert_eq!(gateway["revision"], json!(3));
    assert_eq!(plan["services"], gateway["services"]);
    assert_eq!(gateway["defaults"]["rate_limit"], json!(["standard"]));

    // An upgrade: revision 3's bodies as an older version expanded them. The
    // feeds serve what's stored, and a plan of the same files shows what the
    // running version serves differently.
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let real = gateway["services"]["identity"]["routes"][0].clone();
    sqlx::query(
        "UPDATE control_plane.config_revisions
         SET gateway = jsonb_set(gateway, '{services,identity,routes,0,upstream}', '\"/older/expansion\"')
         WHERE revision = 3",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (_, gateway) = api.feed("/internal/gateway").await;
    assert_eq!(gateway["revision"], json!(3));
    assert_eq!(
        gateway["services"]["identity"]["routes"][0]["upstream"],
        json!("/older/expansion")
    );
    let (status, plan) = api
        .admin("POST", "/apply?dry_run=true", Some(catalog.clone()))
        .await;
    assert_eq!(status, StatusCode::OK, "{plan}");
    assert_eq!(
        plan["summary"],
        json!({ "add": 0, "change": 1, "remove": 0, "blocked": 0 })
    );
    assert_eq!(
        plan["changes"][0]["routes"],
        json!([{
            "op": "change", "method": real["method"], "path": real["path"],
            "before": { "upstream": "/older/expansion" },
            "after": { "upstream": real["upstream"] }
        }])
    );
    let (status, applied) = api
        .admin(
            "POST",
            "/apply",
            Some(with(
                catalog.clone(),
                json!({ "expect": { "revision": 3 } }),
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{applied}");
    assert_eq!(applied["revision"], json!(4));
    let (_, gateway) = api.feed("/internal/gateway?after=3").await;
    assert_eq!(gateway["services"]["identity"]["routes"][0], real);
    // Applied, the same files plan empty and write nothing.
    let (_, plan) = api
        .admin("POST", "/apply?dry_run=true", Some(catalog.clone()))
        .await;
    assert_eq!(plan["changes"], json!([]));
    let (_, again) = api
        .admin(
            "POST",
            "/apply",
            Some(with(
                catalog.clone(),
                json!({ "expect": { "revision": 4 } }),
            )),
        )
        .await;
    assert_eq!(again["revision"], json!(4));

    // Unknown fields fail on apply and plan, while historical revisions stay
    // readable as stored even across schema evolutions.
    let unknown = with(
        catalog.clone(),
        json!({ "bogus": 1, "expect": { "revision": 4 } }),
    );
    let (status, err) = api.admin("POST", "/apply", Some(unknown.clone())).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{err}");
    let (status, _) = api
        .admin("POST", "/apply?dry_run=true", Some(unknown))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    sqlx::query(
        "UPDATE control_plane.config_revisions
         SET config = jsonb_set(config, '{kinds,organization,permission_name}', '\"org\"')
         WHERE revision = 1",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (status, rev1) = api.admin("GET", "/revisions/1", None).await;
    assert_eq!(status, StatusCode::OK, "{rev1}");
    assert_eq!(
        rev1["config"]["kinds"]["organization"]["permission_name"],
        json!("org")
    );
    assert_eq!(api.admin("GET", "/config", None).await.0, StatusCode::OK);
}

mod unit_tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use opentelemetry::global;
    use opentelemetry::trace::TracerProvider;
    use opentelemetry_sdk::propagation::TraceContextPropagator;
    use opentelemetry_sdk::trace as sdktrace;
    use serde_json::{json, Value};
    use tokio::sync::watch;
    use tower::ServiceExt;
    use tracing_opentelemetry::OpenTelemetryLayer;
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::layer::SubscriberExt;

    use crate::api::{internal_router, public_router};
    use crate::counts::NoCounts;
    use crate::feed::Feed;
    use crate::store::Store;
    use crate::AppState;

    const TOKEN: &str = "test-admin-token";

    #[derive(Clone, Default)]
    struct LogBuf(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for LogBuf {
        type Writer = LogBuf;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn test_state(head: i64) -> (AppState, watch::Sender<bool>) {
        // Keep a silent global Registry installed so tests without `set_default`
        // never race with `set_default` tests and poison shared callsites with
        // `Interest::never()` (tracing-core callsite interest cache race).
        let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
        let (tx, rx) = watch::channel(false);
        let state = AppState {
            store: Store::lazy_for_test(),
            feed: Feed::new_for_test(head, rx),
            counts: Arc::new(NoCounts),
            auth: crate::auth::Authenticator::static_token(TOKEN),
        };
        (state, tx)
    }

    #[tokio::test]
    async fn single_request_id_matches_header_body_and_log() {
        let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
        let buf = LogBuf::default();
        let subscriber =
            tracing_subscriber::registry().with(crate::telemetry::json_layer(buf.clone()));
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        let (state, _tx) = test_state(0);
        let router = public_router(state);

        let resp = router
            .clone()
            .oneshot(Request::get("/config").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let header_id = resp
            .headers()
            .get("x-request-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["request_id"], json!(header_id));

        let log_text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let line: Value = serde_json::from_str(log_text.lines().last().unwrap()).unwrap();
        assert_eq!(line["request_id"], json!(header_id));

        let resp = router
            .oneshot(Request::get("/schema").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let schema_header_id = resp
            .headers()
            .get("x-request-id")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let log_text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let line: Value = serde_json::from_str(log_text.lines().last().unwrap()).unwrap();
        assert_eq!(line["request_id"], json!(schema_header_id));
    }

    #[tokio::test]
    async fn malformed_path_and_query_return_plat5_error_envelope() {
        let (state, _tx) = test_state(0);
        let router = public_router(state);

        let resp = router
            .clone()
            .oneshot(
                Request::get("/revisions/not-a-number")
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .header("x-request-id", "req-path-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers()
                .get("x-request-id")
                .unwrap()
                .to_str()
                .unwrap(),
            "req-path-1"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], json!("INVALID_REQUEST"));
        assert_eq!(body["error"]["request_id"], json!("req-path-1"));

        let resp = router
            .clone()
            .oneshot(
                Request::post("/apply?dry_run=notabool")
                    .header("authorization", format!("Bearer {TOKEN}"))
                    .header("x-request-id", "req-query-1")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers()
                .get("x-request-id")
                .unwrap()
                .to_str()
                .unwrap(),
            "req-query-1"
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], json!("INVALID_REQUEST"));
        assert_eq!(body["error"]["request_id"], json!("req-query-1"));
    }

    #[tokio::test]
    async fn incoming_traceparent_sets_server_span_trace_id() {
        let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
        global::set_text_map_propagator(TraceContextPropagator::new());
        let provider = sdktrace::SdkTracerProvider::builder().build();
        let buf = LogBuf::default();
        let subscriber = tracing_subscriber::registry()
            .with(crate::telemetry::json_layer(buf.clone()))
            .with(OpenTelemetryLayer::new(provider.tracer("test")));
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        let (state, _tx) = test_state(0);
        let router = public_router(state);

        let trace_id = "0af7651916cd43dd8448eb211c80319c";
        let resp = router
            .oneshot(
                Request::get("/schema")
                    .header("traceparent", format!("00-{trace_id}-b7ad6b7169203331-01"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let log_text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let line: Value = serde_json::from_str(log_text.lines().last().unwrap()).unwrap();
        assert_eq!(line["trace_id"], json!(trace_id));
    }

    #[tokio::test]
    async fn long_poll_returns_204_immediately_on_shutdown() {
        let (state, shutdown_tx) = test_state(5);
        let router = internal_router(state);

        let poll = tokio::spawn(async move {
            router
                .oneshot(
                    Request::get("/internal/identity?after=5")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        shutdown_tx.send(true).unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(1), poll)
            .await
            .expect("long-poll should finish promptly on shutdown")
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn oidc_router_enforces_read_vs_apply_and_exposes_info_and_whoami() {
        use jsonwebtoken::jwk::JwkSet;
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        use std::collections::HashMap;
        use std::time::{SystemTime, UNIX_EPOCH};

        const ED_PRIV: &[u8] = &[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20, 0xbf, 0xb5, 0xcd, 0x6d, 0x82, 0xec, 0x0e, 0x21, 0x15, 0xe7, 0x6b, 0x03,
            0x48, 0x76, 0xd0, 0x90, 0xf4, 0x3e, 0xb5, 0x28, 0x01, 0x8f, 0x36, 0x01, 0xf8, 0xae,
            0xf9, 0x5d, 0xac, 0xc5, 0xa1, 0xef,
        ];
        const ED_PUB_X: &str = "bXUj6dVFBJp4oH4PZBzpnTQAuK8oEtKDiftREsbKRFI";

        let auth_cfg = crate::auth::AuthConfig::parse_yaml_or_json(
            r#"
issuers:
  - name: okta
    issuer: https://idp.example.com
    audiences: [plat5-cp]
    cli:
      client_id: cli-pub
      scopes: [openid, email]
    rules:
      - access: read
        claims:
          groups: [eng]
      - access: apply
        claims:
          groups: [admins]
"#,
        )
        .unwrap();
        let jwks: JwkSet = serde_json::from_value(json!({
            "keys": [{ "kty": "OKP", "crv": "Ed25519", "kid": "k1", "use": "sig", "alg": "EdDSA", "x": ED_PUB_X }]
        }))
        .unwrap();
        let mut map = HashMap::new();
        map.insert("https://idp.example.com".to_string(), jwks);
        let auth = crate::auth::Authenticator::with_static_jwks(None, auth_cfg, map);

        let (_tx, rx) = watch::channel(false);
        let state = AppState {
            store: Store::lazy_for_test(),
            feed: Feed::new_for_test(0, rx),
            counts: Arc::new(NoCounts),
            auth,
        };
        let router = public_router(state);

        // GET /auth/info is public and never leaks rules.
        let resp = router
            .clone()
            .oneshot(Request::get("/auth/info").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let info: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(info["methods"], json!(["oidc"]));
        assert_eq!(info["issuers"][0]["cli"]["client_id"], json!("cli-pub"));
        assert!(info["issuers"][0].get("rules").is_none());

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let sign = |groups: &[&str]| {
            let mut h = Header::new(Algorithm::EdDSA);
            h.kid = Some("k1".into());
            encode(
                &h,
                &json!({
                    "iss": "https://idp.example.com",
                    "aud": "plat5-cp",
                    "sub": "alice@example.com",
                    "exp": now + 300,
                    "groups": groups
                }),
                &EncodingKey::from_ed_der(ED_PRIV),
            )
            .unwrap()
        };

        // Read-only JWT: /auth/whoami succeeds with access=read; mutating POST /apply is 403.
        let ro_tok = sign(&["eng"]);
        let resp = router
            .clone()
            .oneshot(
                Request::get("/auth/whoami")
                    .header("authorization", format!("Bearer {ro_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let who: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(who["access"], json!("read"));
        assert_eq!(who["actor"]["subject"], json!("alice@example.com"));
        assert_eq!(who["actor"]["issuer_name"], json!("okta"));

        let resp = router
            .clone()
            .oneshot(
                Request::post("/apply")
                    .header("authorization", format!("Bearer {ro_tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], json!("FORBIDDEN"));
        assert_eq!(body["error"]["details"]["required_access"], json!("apply"));

        // Admin JWT with overlong X-Plat5-Change-Reason is rejected with 400.
        let rw_tok = sign(&["admins"]);
        let resp = router
            .clone()
            .oneshot(
                Request::post("/apply")
                    .header("authorization", format!("Bearer {rw_tok}"))
                    .header("x-plat5-change-reason", "x".repeat(600))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}
