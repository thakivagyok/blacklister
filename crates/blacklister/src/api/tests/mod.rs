//! Test harness for the HTTP API: the real router (all middleware included) over
//! `TestDeps`, driven with `tower::ServiceExt::oneshot`, plus the cross-cutting tests.

mod auth;
mod openapi;
mod problems;
mod ratelimit;
mod stack;

use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::ConnectInfo,
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header},
};
use blacklister_core::{
    domain::{Cidr, RblDefinition, RblZone, Severity},
    engine::{Engine, EngineConfig, EngineHandle},
    storage::{KeyRepo, NewRbl, NewTarget, Rbl, RblRepo, RblSource, Scope, Target, TargetRepo},
    testkit::{MemoryStore, TestDeps},
};
use serde_json::Value;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tower::ServiceExt as _;

use super::{
    router,
    secrets::fake::FakeSealer,
    state::{ApiConfig, ApiSecrets, AppState},
};
use crate::crypto::apikey::{self, testing::pepper_ring};

/// The legacy key every test app accepts.
pub(crate) const LEGACY_KEY: &str = "legacy-secret-key";
/// Default client address of test requests.
pub(crate) const PEER: &str = "198.51.100.10:40000";

/// A running API over fakes, with one key per scope.
pub(crate) struct TestApp {
    /// The fakes; clone parts out to script or inspect them.
    pub(crate) deps: Arc<TestDeps>,
    /// The application state (shares the fakes).
    pub(crate) state: AppState<TestDeps>,
    router: Router,
    /// Token with `admin`.
    pub(crate) admin: String,
    /// Token with `write`.
    pub(crate) write: String,
    /// Token with `read`.
    pub(crate) read: String,
}

fn secrets() -> ApiSecrets {
    ApiSecrets {
        peppers: pepper_ring(&[("p2", b"test-pepper-two"), ("p1", b"test-pepper-one")]),
        legacy_key: Some(LEGACY_KEY.as_bytes().to_vec()),
    }
}

/// Waits until `engine` leads and has finished its startup scan.
async fn settle(engine: &EngineHandle<TestDeps>) {
    for _ in 0..500 {
        let status = engine.status();
        if status.is_leader && status.current_scan.is_none() && status.last_success_at.is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the engine did not settle: {:?}", engine.status());
}

impl TestApp {
    /// Default configuration, no engine.
    pub(crate) async fn new() -> Self {
        Self::with_config(ApiConfig::default()).await
    }

    /// Custom configuration, no engine: engine endpoints answer `503`.
    pub(crate) async fn with_config(config: ApiConfig) -> Self {
        let deps = Arc::new(TestDeps::new());
        let state =
            AppState::without_engine(Arc::clone(&deps), config, secrets(), Arc::new(FakeSealer));
        Self::finish(deps, state).await
    }

    /// Default configuration with a real engine over the same fakes. Returns once the engine
    /// leads and its startup scan (of no targets) has finished, so no scan is running and
    /// the health prober stays idle for `health_interval`.
    pub(crate) async fn with_engine() -> Self {
        Self::with_engine_config(EngineConfig::default()).await
    }

    /// [`Self::with_engine`] with a custom engine configuration.
    pub(crate) async fn with_engine_config(engine_config: EngineConfig) -> Self {
        let deps = Arc::new(TestDeps::new());
        let engine = Engine::start(
            Arc::clone(&deps),
            engine_config,
            CancellationToken::new(),
            TaskTracker::new(),
        );
        settle(&engine).await;
        let state = AppState::new(
            Arc::clone(&deps),
            engine,
            ApiConfig::default(),
            secrets(),
            Arc::new(FakeSealer),
        );
        Self::finish(deps, state).await
    }

    async fn finish(deps: Arc<TestDeps>, state: AppState<TestDeps>) -> Self {
        let router = router(state.clone());
        let mut app = Self {
            deps,
            state,
            router,
            admin: String::new(),
            write: String::new(),
            read: String::new(),
        };
        app.admin = app.create_key("admin", &[Scope::Admin]).await;
        app.write = app.create_key("writer", &[Scope::Write]).await;
        app.read = app.create_key("reader", &[Scope::Read]).await;
        app
    }

    /// The in-memory store.
    pub(crate) fn store(&self) -> &MemoryStore {
        &self.deps.store
    }

    /// Creates a key directly in the store and returns its token.
    pub(crate) async fn create_key(&self, name: &str, scopes: &[Scope]) -> String {
        let generated = apikey::generate(
            self.state.secrets().peppers.active(),
            scopes.iter().copied().collect::<BTreeSet<_>>(),
        );
        self.store()
            .create_api_key(
                generated.new_api_key(name.to_owned(), None),
                self.state.now(),
            )
            .await
            .unwrap();
        generated.token.expose().to_owned()
    }

    /// Creates a target directly in the store.
    pub(crate) async fn seed_target(&self, cidr: &str) -> Target {
        self.store()
            .create_target(NewTarget::new(Cidr::parse(cidr).unwrap()), self.state.now())
            .await
            .unwrap()
    }

    /// Creates an enabled custom RBL directly in the store.
    pub(crate) async fn seed_rbl(&self, zone: &str) -> Rbl {
        let zone: RblZone = zone.parse().unwrap();
        self.store()
            .create_rbl(
                NewRbl {
                    definition: RblDefinition::simple(
                        zone.clone(),
                        zone.to_string(),
                        Severity::High,
                    ),
                    enabled: true,
                    source: RblSource::Custom,
                },
                self.state.now(),
            )
            .await
            .unwrap()
    }

    /// Starts a request.
    pub(crate) fn request(&self, method: Method, uri: &str) -> TestRequest<'_> {
        TestRequest {
            app: self,
            method,
            uri: uri.to_owned(),
            headers: HeaderMap::new(),
            body: Body::empty(),
            peer: PEER.parse().unwrap(),
        }
    }

    /// `GET` request.
    pub(crate) fn get(&self, uri: &str) -> TestRequest<'_> {
        self.request(Method::GET, uri)
    }

    /// `POST` request.
    pub(crate) fn post(&self, uri: &str) -> TestRequest<'_> {
        self.request(Method::POST, uri)
    }

    /// `PATCH` request.
    pub(crate) fn patch(&self, uri: &str) -> TestRequest<'_> {
        self.request(Method::PATCH, uri)
    }

    /// `DELETE` request.
    pub(crate) fn delete(&self, uri: &str) -> TestRequest<'_> {
        self.request(Method::DELETE, uri)
    }
}

/// A request under construction.
pub(crate) struct TestRequest<'a> {
    app: &'a TestApp,
    method: Method,
    uri: String,
    headers: HeaderMap,
    body: Body,
    peer: SocketAddr,
}

impl TestRequest<'_> {
    /// `Authorization: Bearer <token>`.
    pub(crate) fn token(self, token: &str) -> Self {
        self.header(header::AUTHORIZATION.as_str(), &format!("Bearer {token}"))
    }

    /// Any header.
    pub(crate) fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
        self
    }

    /// A JSON body.
    pub(crate) fn json(mut self, value: &Value) -> Self {
        self.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        self.body = Body::from(serde_json::to_vec(value).unwrap());
        self
    }

    /// A raw body with a content type.
    pub(crate) fn raw_body(mut self, content_type: &str, body: impl Into<Body>) -> Self {
        self.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_str(content_type).unwrap(),
        );
        self.body = body.into();
        self
    }

    /// The socket peer (the client address unless trusted proxies say otherwise).
    pub(crate) fn peer(mut self, ip: &str) -> Self {
        self.peer = SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 40000);
        self
    }

    /// Sends the request through the whole router.
    pub(crate) async fn send(self) -> TestResponse {
        let mut request = Request::builder()
            .method(self.method)
            .uri(self.uri)
            .body(self.body)
            .unwrap();
        *request.headers_mut() = self.headers;
        request.extensions_mut().insert(ConnectInfo(self.peer));
        let response = self.app.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        TestResponse {
            status,
            headers,
            body,
        }
    }
}

/// A buffered response.
#[derive(Debug)]
pub(crate) struct TestResponse {
    /// Status.
    pub(crate) status: StatusCode,
    /// Headers.
    pub(crate) headers: HeaderMap,
    /// Body.
    pub(crate) body: Bytes,
}

impl TestResponse {
    /// The body as JSON.
    pub(crate) fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|error| panic!("body is not JSON ({error}): {:?}", self.text()))
    }

    /// The body as text.
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// A header value as text.
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// Asserts the status, printing the body on failure.
    #[track_caller]
    pub(crate) fn assert_status(&self, expected: StatusCode) -> &Self {
        assert_eq!(self.status, expected, "body: {}", self.text());
        self
    }

    /// Asserts a problem document of the given type slug and returns it.
    #[track_caller]
    pub(crate) fn problem(&self, slug: &str) -> Value {
        assert_eq!(
            self.header("content-type"),
            Some("application/problem+json"),
            "not a problem: {} {}",
            self.status,
            self.text()
        );
        let problem = self.json();
        assert_eq!(
            problem["type"],
            format!("urn:blacklister:problem:{slug}"),
            "{problem}"
        );
        assert_eq!(problem["status"], self.status.as_u16(), "{problem}");
        problem
    }
}

/// Removes volatile fields (ids, timestamps) from a JSON value for snapshots.
pub(crate) fn redact(mut value: Value, keys: &[&str]) -> Value {
    fn walk(value: &mut Value, keys: &[&str]) {
        match value {
            Value::Object(map) => {
                for (key, child) in map.iter_mut() {
                    if keys.contains(&key.as_str()) && !child.is_null() {
                        *child = Value::String(format!("[{key}]"));
                    } else {
                        walk(child, keys);
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(|item| walk(item, keys)),
            _ => {}
        }
    }
    walk(&mut value, keys);
    value
}
