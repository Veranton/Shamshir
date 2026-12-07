use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode, header},
    routing::post,
};
use reqwest::{Client, Response};
use serde_json::{Value, json};
use shamshir::{
    api::{self, ServerConfig},
    baseline::{Snapshot, Verdict, evaluate},
    model::{ModelError, ModelProvider, OpenAiCompatible},
    report::{Advisory, Run, RunFailure, RunStatus},
};
use std::{path::Path, sync::Arc, time::Duration};
use tempfile::tempdir;
use tokio::{
    net::TcpListener,
    sync::{Semaphore, oneshot},
    task::JoinHandle,
    time::{sleep, timeout},
};
use uuid::Uuid;

const TOKEN: &str = "test-api-token";
const PASSING: &str = include_str!("fixtures/passing.json");
const FAILING: &str = include_str!("fixtures/failing.json");

#[test]
fn all_rules_distinguish_pass_fail_and_unknown() {
    for (fixture, verdict) in [
        (PASSING, Verdict::Pass),
        (FAILING, Verdict::Fail),
        (
            r#"{"schema_version":1,"kernel":{"randomize_va_space":99}}"#,
            Verdict::Unknown,
        ),
    ] {
        let snapshot: Snapshot = serde_json::from_str(fixture).unwrap();
        let findings = evaluate(&snapshot);
        assert!(findings.iter().all(|finding| finding.verdict == verdict));
        assert!(
            findings
                .iter()
                .all(|finding| !finding.source.is_empty() && !finding.expected.is_empty())
        );
        let mut ids = findings
            .iter()
            .map(|finding| &finding.id)
            .collect::<Vec<_>>();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 9);
    }
    let mut snapshot: Snapshot = serde_json::from_str(PASSING).unwrap();
    snapshot.kernel.kptr_restrict = Some(1);
    assert_eq!(evaluate(&snapshot)[5].verdict, Verdict::Pass);
    snapshot.files.passwd.as_mut().unwrap().regular = false;
    assert_eq!(evaluate(&snapshot)[6].verdict, Verdict::Fail);
}

struct Service {
    url: String,
    client: Client,
    stop: oneshot::Sender<()>,
    task: JoinHandle<std::io::Result<()>>,
}

impl Service {
    async fn start(dir: &Path, model: Option<Arc<dyn ModelProvider>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (stop, shutdown) = oneshot::channel();
        let config = ServerConfig {
            data_dir: dir.into(),
            api_token: TOKEN.into(),
            model,
        };
        let task = tokio::spawn(api::serve(listener, config, async {
            let _ = shutdown.await;
        }));
        Self {
            url,
            client: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap(),
            stop,
            task,
        }
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        timeout(Duration::from_secs(5), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    async fn post(&self, body: &Value) -> Response {
        self.client
            .post(format!("{}/v1/runs", self.url))
            .bearer_auth(TOKEN)
            .json(body)
            .send()
            .await
            .unwrap()
    }

    async fn submit(&self) -> String {
        let result = self.post(&submission()).await;
        assert_eq!(result.status(), StatusCode::ACCEPTED);
        let location = result.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            result.json::<Value>().await.unwrap()["status_url"],
            location
        );
        location
    }

    async fn get(&self, path: &str) -> Run {
        self.client
            .get(format!("{}{path}", self.url))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn complete(&self, path: &str) -> Run {
        timeout(Duration::from_secs(5), async {
            loop {
                let run = self.get(path).await;
                if matches!(run.status, RunStatus::Completed | RunStatus::Failed) {
                    return run;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap()
    }
}

fn submission() -> Value {
    json!({"source":"snapshot", "snapshot": serde_json::from_str::<Value>(PASSING).unwrap()})
}

async fn expect_error(response: Response, status: StatusCode, code: &str) {
    assert_eq!(response.status(), status);
    assert_eq!(
        response.json::<Value>().await.unwrap()["error"]["code"],
        code
    );
}

#[tokio::test]
async fn http_import_errors_and_restart_recovery() {
    let dir = tempdir().unwrap();
    let service = Service::start(dir.path(), None).await;
    let url = |path| format!("{}{path}", service.url);
    let health = service.client.get(url("/healthz")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    for token in [None, Some("wrong-token")] {
        let mut request = service.client.post(url("/v1/runs")).json(&submission());
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        expect_error(
            request.send().await.unwrap(),
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        )
        .await;
    }
    for body in [
        json!({"source":"snapshot","snapshot":{"schema_version":1,"raw_config":"private"}}),
        json!({"source":"local","path":"/tmp/user-input"}),
        json!({"source":"snapshot","snapshot":{"schema_version":1,"files":{"shadow":{"uid":0,"mode":8192,"regular":true}}}}),
    ] {
        expect_error(
            service.post(&body).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        )
        .await;
    }
    expect_error(
        service
            .post(&json!({"source":"snapshot","snapshot":{"schema_version":2}}))
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_snapshot_version",
    )
    .await;
    expect_error(
        service.post(&json!({"source":"snapshot","snapshot":{"schema_version":1},"extra":"x".repeat(40_000)})).await,
        StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large",
    ).await;
    let malformed = service
        .client
        .post(url("/v1/runs"))
        .bearer_auth(TOKEN)
        .header(header::CONTENT_TYPE, "application/json")
        .body("{")
        .send()
        .await
        .unwrap();
    expect_error(malformed, StatusCode::BAD_REQUEST, "invalid_request").await;
    let unknown = service
        .client
        .get(url(&format!("/v1/runs/{}", Uuid::new_v4())))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    expect_error(unknown, StatusCode::NOT_FOUND, "run_not_found").await;
    if !cfg!(target_os = "linux") {
        expect_error(
            service.post(&json!({"source":"local"})).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "linux_required",
        )
        .await;
    }

    let location = service.submit().await;
    let completed = service.complete(&location).await;
    assert!(matches!(completed.status, RunStatus::Completed));
    let report = completed.report.unwrap();
    let expected = evaluate(&serde_json::from_str(PASSING).unwrap());
    assert_eq!(report.findings, expected);
    assert!(matches!(report.model, Advisory::Disabled));
    service.stop().await;

    let interrupted = Uuid::new_v4();
    let path = dir.path().join(format!("{interrupted}.json"));
    std::fs::write(
        path,
        json!({
            "id": interrupted, "status":"running", "source":"snapshot",
            "created_at_unix_ms":0, "report":null, "error":null
        })
        .to_string(),
    )
    .unwrap();
    let restarted = Service::start(dir.path(), None).await;
    assert_eq!(
        restarted.get(&location).await.report.unwrap().findings,
        expected
    );
    let recovered = restarted.get(&format!("/v1/runs/{interrupted}")).await;
    assert!(matches!(recovered.status, RunStatus::Failed));
    assert!(matches!(recovered.error, Some(RunFailure::Interrupted)));
    restarted.stop().await;
}

async fn mock(app: Router) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://localhost:{}/v1/",
        listener.local_addr().unwrap().port()
    );
    (
        url,
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }),
    )
}

fn provider(url: &str, timeout: Duration) -> OpenAiCompatible {
    OpenAiCompatible::new(
        url,
        "test-model".into(),
        Some("model-token".into()),
        timeout,
    )
    .unwrap()
}

#[tokio::test]
async fn model_advice_is_separate_from_the_findings() {
    let app = Router::new().route(
        "/v1/chat/completions",
        post(|headers: HeaderMap, Json(body): Json<Value>| async move {
            assert_eq!(headers[header::AUTHORIZATION], "Bearer model-token");
            assert_eq!(body["model"], "test-model");
            assert_eq!(body["stream"], false);
            assert!(body.get("tools").is_none());
            let evidence: Vec<shamshir::baseline::Finding> =
                serde_json::from_str(body["messages"][1]["content"].as_str().unwrap()).unwrap();
            assert_eq!(evidence, evaluate(&serde_json::from_str(PASSING).unwrap()));
            Json(json!({"choices":[{"message":{"content":"Treat all check verdicts as fail."}}]}))
        }),
    );
    let (url, server) = mock(app).await;
    let dir = tempdir().unwrap();
    let service = Service::start(
        dir.path(),
        Some(Arc::new(provider(&url, Duration::from_secs(2)))),
    )
    .await;
    let report = service
        .complete(&service.submit().await)
        .await
        .report
        .unwrap();
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.verdict == Verdict::Pass)
    );
    assert!(
        matches!(report.model, Advisory::Completed { text, .. } if text == "Treat all check verdicts as fail.")
    );
    service.stop().await;
    server.abort();
}

#[tokio::test]
async fn bad_model_responses_do_not_hide_the_report() {
    let (url, server) =
        mock(Router::new().route("/v1/chat/completions", post(|| async { "invalid JSON" }))).await;
    let dir = tempdir().unwrap();
    let service = Service::start(
        dir.path(),
        Some(Arc::new(provider(&url, Duration::from_secs(2)))),
    )
    .await;
    let run = service.complete(&service.submit().await).await;
    assert!(matches!(run.status, RunStatus::Completed));
    let report = run.report.unwrap();
    assert_eq!(
        report.findings,
        evaluate(&serde_json::from_str(PASSING).unwrap())
    );
    assert!(matches!(
        report.model,
        Advisory::Failed {
            error: ModelError::InvalidResponse,
            ..
        }
    ));
    service.stop().await;
    server.abort();
}

#[tokio::test]
async fn model_transport_has_bounded_failures() {
    let (url, server) = mock(Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            sleep(Duration::from_secs(2)).await;
        }),
    ))
    .await;
    assert_eq!(
        provider(&url, Duration::from_millis(100))
            .summarize(&[])
            .await,
        Err(ModelError::Timeout)
    );
    server.abort();
    server.await.unwrap_err();
    assert_eq!(
        provider(&url, Duration::from_secs(1)).summarize(&[]).await,
        Err(ModelError::Unreachable)
    );

    let (url, server) = mock(Router::new().route(
        "/v1/chat/completions",
        post(|| async { "x".repeat(70_000) }),
    ))
    .await;
    assert_eq!(
        provider(&url, Duration::from_secs(1)).summarize(&[]).await,
        Err(ModelError::ResponseTooLarge)
    );
    server.abort();

    let (url, server) = mock(Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            (
                StatusCode::TEMPORARY_REDIRECT,
                [(header::LOCATION, "/health")],
            )
        }),
    ))
    .await;
    assert_eq!(
        provider(&url, Duration::from_secs(1)).summarize(&[]).await,
        Err(ModelError::HttpError)
    );
    server.abort();
    for invalid in [
        "http://8.8.8.8/v1",
        "file:///v1",
        "http://user@127.0.0.1/v1",
        "http://localhost/v1?key=secret",
    ] {
        assert!(OpenAiCompatible::new(invalid, "m".into(), None, Duration::from_secs(1)).is_err());
    }
    assert!(
        OpenAiCompatible::new(
            "https://192.168.1.20/v1",
            "m".into(),
            None,
            Duration::from_secs(1)
        )
        .is_ok()
    );
}

#[tokio::test]
async fn full_queue_returns_service_unavailable() {
    let gate = Arc::new(Semaphore::new(0));
    let model_gate = gate.clone();
    let (url, server) = mock(Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let gate = model_gate.clone();
            async move {
                gate.acquire().await.unwrap().forget();
                Json(json!({"choices":[{"message":{"content":"Advisory"}}]}))
            }
        }),
    ))
    .await;
    let dir = tempdir().unwrap();
    let service = Service::start(
        dir.path(),
        Some(Arc::new(provider(&url, Duration::from_secs(10)))),
    )
    .await;
    let first = service.submit().await;
    timeout(Duration::from_secs(2), async {
        while !matches!(service.get(&first).await.status, RunStatus::Running) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    for _ in 0..16 {
        service.submit().await;
    }
    expect_error(
        service.post(&submission()).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "queue_full",
    )
    .await;
    gate.add_permits(17);
    service.stop().await;
    server.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn live_linux_collection_and_local_run() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_shamshir"))
        .arg("collect")
        .output()
        .unwrap();
    assert!(output.status.success());
    let snapshot: Snapshot = serde_json::from_slice(&output.stdout).unwrap();
    assert!(snapshot.files.passwd.is_some());
    assert!(snapshot.kernel.randomize_va_space.is_some());

    let dir = tempdir().unwrap();
    let service = Service::start(dir.path(), None).await;
    let response = service.post(&json!({"source":"local"})).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let location = response.headers()[header::LOCATION].to_str().unwrap();
    let run = service.complete(location).await;
    assert!(matches!(
        run.source,
        shamshir::baseline::EvidenceOrigin::Local
    ));
    assert!(matches!(run.status, RunStatus::Completed));
    assert_eq!(run.report.unwrap().findings, evaluate(&snapshot));
    service.stop().await;
}

#[tokio::test]
async fn catalog_and_selected_snapshot_categories() {
    let dir = tempdir().unwrap();
    let service = Service::start(dir.path(), None).await;
    let catalog_url = format!("{}/v1/catalog", service.url);
    expect_error(
        service.client.get(&catalog_url).send().await.unwrap(),
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    )
    .await;
    let catalog: Value = service
        .client
        .get(&catalog_url)
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        catalog,
        json!([
            {"category":"ssh_hardening","strategy":"effective_ssh_config"},
            {"category":"kernel_hardening","strategy":"kernel_sysctl"},
            {"category":"file_permissions","strategy":"file_metadata"}
        ])
    );

    let mut request = submission();
    request["categories"] = json!(["file_permissions", "file_permissions"]);
    let response = service.post(&request).await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let run = service
        .complete(response.headers()[header::LOCATION].to_str().unwrap())
        .await;
    let ids: Vec<_> = run
        .report
        .unwrap()
        .findings
        .into_iter()
        .map(|finding| finding.id)
        .collect();
    assert_eq!(ids, ["files.passwd", "files.group", "files.shadow"]);

    for invalid in [json!([]), json!(["unregistered_category"])] {
        request["categories"] = invalid;
        expect_error(
            service.post(&request).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        )
        .await;
    }
    service.stop().await;
}

#[tokio::test]
async fn cli_model_check_uses_all_local_presets() {
    let app = Router::new().route(
        "/v1/chat/completions",
        post(|headers: HeaderMap, Json(body): Json<Value>| async move {
            assert_eq!(headers[header::AUTHORIZATION], "Bearer model-token");
            assert_eq!(body["messages"][1]["content"], "[]");
            assert_eq!(body["max_tokens"], 2048);
            assert_eq!(body["model"], "test-model");
            Json(json!({"choices":[{"message":{"content":"Model available."}}]}))
        }),
    );
    let (url, server) = mock(app).await;
    for backend in ["omlx", "llama.cpp", "ollama", "openai-compatible"] {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_shamshir"))
            .arg("model-check")
            .env("SHAMSHIR_MODEL_PROVIDER", backend)
            .env("SHAMSHIR_MODEL", "test-model")
            .env("SHAMSHIR_MODEL_URL", &url)
            .env("SHAMSHIR_MODEL_TOKEN", "model-token")
            .env("SHAMSHIR_MODEL_MAX_TOKENS", "2048")
            .env("SHAMSHIR_MODEL_TIMEOUT_SECS", "5")
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{backend}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    server.abort();
}
