//! Proof tests for the single-use bootstrap token on `sys/init`.
//!
//! These tests exercise behavior that is already delivered: only the holder of
//! the bootstrap token can initialize the instance, even under concurrency.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request as HttpRequest, StatusCode};
use egide_api::proto::{sys_service_server::SysService, InitRequest};
use egide_api::ServiceContext;
use egide_auth::{
    AuthService, BootstrapCredential, BootstrapOrigin, RootTokenBackend, ServiceTokenBackend,
    ServiceTokenStore,
};
use egide_seal::SealManager;
use egide_server::{build_router, grpc::SysGrpc};
use egide_storage::StorageBackend;
use tokio::sync::{Mutex, RwLock};
use tonic::{Code, Request};
use tower::ServiceExt;

fn known_token() -> String {
    format!("egb_{}", "ab".repeat(32))
}

fn wrong_token(index: usize) -> String {
    format!("egb_{index:064x}")
}

async fn uninitialized_context(
    origin: BootstrapOrigin,
) -> (tempfile::TempDir, Arc<ServiceContext>) {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let seal_manager = SealManager::new(tmp.path()).await.expect("seal manager");
    let storage: Arc<dyn StorageBackend> = Arc::new(seal_manager.storage());
    let service_store = ServiceTokenStore::new(storage);
    let auth = AuthService::new(vec![
        Box::new(RootTokenBackend::new(Arc::new(seal_manager.storage()))),
        Box::new(ServiceTokenBackend::new(service_store.clone())),
    ]);
    let credential =
        BootstrapCredential::from_token(&known_token(), origin).expect("valid bootstrap token");
    let ctx = Arc::new(ServiceContext {
        auth,
        seal: RwLock::new(seal_manager),
        secrets: RwLock::new(None),
        transit: RwLock::new(None),
        data_dir: PathBuf::from(tmp.path()),
        start_time: Instant::now(),
        version: "0.1.0-test",
        service_tokens: service_store,
        bootstrap: Mutex::new(Some(credential)),
    });
    (tmp, ctx)
}

/// Index of the legitimate task in [`race_presentations`]: spawned last, so a
/// missing check lets an illegitimate task win instead.
const LEGITIMATE_INDEX: usize = 15;

/// How a racing client presents (or omits) its credential.
#[derive(Clone)]
enum Presentation {
    Bearer(String),
    Missing,
    Basic(String),
}

fn rest_request(presentation: &Presentation) -> HttpRequest<Body> {
    let mut builder = HttpRequest::builder()
        .method("POST")
        .uri("/v1/sys/init")
        .header(header::CONTENT_TYPE, "application/json");
    builder = match presentation {
        Presentation::Bearer(token) => {
            builder.header(header::AUTHORIZATION, format!("Bearer {token}"))
        },
        Presentation::Basic(token) => {
            builder.header(header::AUTHORIZATION, format!("Basic {token}"))
        },
        Presentation::Missing => builder,
    };
    builder.body(Body::from("{}")).expect("request")
}

async fn rest_init(router: axum::Router, presentation: Presentation) -> (StatusCode, String) {
    let response = router
        .oneshot(rest_request(&presentation))
        .await
        .expect("oneshot");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn grpc_init(service: SysGrpc, presentation: Presentation) -> Result<(), tonic::Status> {
    let mut request = Request::new(InitRequest {
        shares: 0,
        threshold: 0,
    });
    let value = match &presentation {
        Presentation::Bearer(token) => Some(format!("Bearer {token}")),
        Presentation::Basic(token) => Some(format!("Basic {token}")),
        Presentation::Missing => None,
    };
    if let Some(value) = value {
        request
            .metadata_mut()
            .insert("authorization", value.parse().expect("metadata value"));
    }
    service.init(request).await.map(|_| ())
}

/// Extracts the `error` field of a REST error body.
fn error_message(body: &str) -> String {
    let json: serde_json::Value = serde_json::from_str(body).expect("json error body");
    json["error"].as_str().expect("error string").to_owned()
}

/// Fifteen presentations, none of which carries the right Bearer token.
fn illegitimate_presentations() -> Vec<Presentation> {
    let mut all: Vec<Presentation> = (0..5).map(|_| Presentation::Missing).collect();
    all.extend((0..5).map(|i| Presentation::Bearer(wrong_token(i))));
    all.extend((0..5).map(|_| Presentation::Basic(known_token())));
    all
}

fn race_presentations() -> Vec<Presentation> {
    let mut all: Vec<Presentation> = (0..5).map(|_| Presentation::Missing).collect();
    all.extend((0..5).map(|i| Presentation::Bearer(wrong_token(i))));
    all.extend((0..5).map(|_| Presentation::Basic(known_token())));
    all.push(Presentation::Bearer(known_token()));
    all
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_race_only_the_token_holder_initializes() {
    let (_tmp, ctx) = uninitialized_context(BootstrapOrigin::Provided).await;
    let router = build_router(ctx);

    let barrier = Arc::new(tokio::sync::Barrier::new(16));
    let handles: Vec<_> = race_presentations()
        .into_iter()
        .enumerate()
        .map(|(index, presentation)| {
            let router = router.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                (index, rest_init(router, presentation).await)
            })
        })
        .collect();

    let mut successes = Vec::new();
    for handle in handles {
        let (index, (status, body)) = handle.await.expect("join");
        match status {
            StatusCode::OK => successes.push(index),
            StatusCode::UNAUTHORIZED => {
                assert_eq!(error_message(&body), "bootstrap token required");
            },
            StatusCode::BAD_REQUEST => assert!(body.contains("already initialized")),
            other => panic!("unexpected status {other}: {body}"),
        }
    }
    assert_eq!(
        successes,
        vec![LEGITIMATE_INDEX],
        "only the legitimate task may succeed"
    );

    let (status, body) = rest_init(router, Presentation::Bearer(known_token())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("already initialized"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_race_only_the_token_holder_initializes() {
    let (_tmp, ctx) = uninitialized_context(BootstrapOrigin::Provided).await;
    let service = SysGrpc { state: ctx };

    let barrier = Arc::new(tokio::sync::Barrier::new(16));
    let handles: Vec<_> = race_presentations()
        .into_iter()
        .enumerate()
        .map(|(index, presentation)| {
            let service = service.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                (index, grpc_init(service, presentation).await)
            })
        })
        .collect();

    let mut successes = Vec::new();
    for handle in handles {
        let (index, result) = handle.await.expect("join");
        match result {
            Ok(()) => successes.push(index),
            Err(status) => match status.code() {
                Code::Unauthenticated => assert_eq!(status.message(), "bootstrap token required"),
                Code::InvalidArgument => assert_eq!(status.message(), "already initialized"),
                other => panic!("unexpected code {other:?}: {}", status.message()),
            },
        }
    }
    assert_eq!(
        successes,
        vec![LEGITIMATE_INDEX],
        "only the legitimate task may succeed"
    );

    let replay = grpc_init(service, Presentation::Bearer(known_token()))
        .await
        .expect_err("replay must fail");
    assert_eq!(replay.code(), Code::InvalidArgument);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_right_tokens_yield_one_success() {
    let (_tmp, ctx) = uninitialized_context(BootstrapOrigin::Provided).await;
    let router = build_router(ctx);

    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let router = router.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                rest_init(router, Presentation::Bearer(known_token())).await
            })
        })
        .collect();

    let mut ok = 0;
    let mut already_initialized = 0;
    for handle in handles {
        let (status, body) = handle.await.expect("join");
        match status {
            StatusCode::OK => ok += 1,
            StatusCode::BAD_REQUEST => {
                assert!(body.contains("already initialized"));
                already_initialized += 1;
            },
            other => panic!("unexpected status {other}: {body}"),
        }
    }
    assert_eq!(ok, 1);
    assert_eq!(already_initialized, 7);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_token_does_not_burn_the_credential() {
    let (_tmp, ctx) = uninitialized_context(BootstrapOrigin::Provided).await;
    let router = build_router(ctx);

    let (status, body) = rest_init(router.clone(), Presentation::Bearer(wrong_token(1))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_message(&body), "bootstrap token required");

    let (status, _) = rest_init(router, Presentation::Bearer(known_token())).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn generated_file_disappears_after_init() {
    let file_dir = tempfile::TempDir::new().expect("tempdir");
    let path = file_dir.path().join("bootstrap-token");
    std::fs::write(&path, known_token()).expect("write");
    let (_tmp, ctx) =
        uninitialized_context(BootstrapOrigin::Generated { path: path.clone() }).await;
    let router = build_router(ctx);

    let (status, _) = rest_init(router.clone(), Presentation::Bearer(wrong_token(2))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(path.exists(), "a refusal must not delete the file");

    let (status, _) = rest_init(router, Presentation::Bearer(known_token())).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!path.exists(), "the generated file must be deleted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rest_race_without_the_token_never_initializes() {
    let (_tmp, ctx) = uninitialized_context(BootstrapOrigin::Provided).await;
    let router = build_router(ctx.clone());

    let barrier = Arc::new(tokio::sync::Barrier::new(15));
    let handles: Vec<_> = illegitimate_presentations()
        .into_iter()
        .map(|presentation| {
            let router = router.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                rest_init(router, presentation).await
            })
        })
        .collect();

    for handle in handles {
        let (status, body) = handle.await.expect("join");
        assert_eq!(status, StatusCode::UNAUTHORIZED, "body: {body}");
        assert_eq!(error_message(&body), "bootstrap token required");
    }
    assert!(
        !ctx.status().await.initialized,
        "vault must stay uninitialized"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_race_without_the_token_never_initializes() {
    let (_tmp, ctx) = uninitialized_context(BootstrapOrigin::Provided).await;
    let service = SysGrpc { state: ctx.clone() };

    let barrier = Arc::new(tokio::sync::Barrier::new(15));
    let handles: Vec<_> = illegitimate_presentations()
        .into_iter()
        .map(|presentation| {
            let service = service.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                grpc_init(service, presentation).await
            })
        })
        .collect();

    for handle in handles {
        let status = handle
            .await
            .expect("join")
            .expect_err("an illegitimate caller must be refused");
        assert_eq!(status.code(), Code::Unauthenticated);
        assert_eq!(status.message(), "bootstrap token required");
    }
    assert!(
        !ctx.status().await.initialized,
        "vault must stay uninitialized"
    );
}
