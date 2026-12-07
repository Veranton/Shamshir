use crate::{
    assessment::{AssessmentPlan, CATALOG, Category, assess},
    baseline::{EvidenceOrigin, SNAPSHOT_VERSION, Snapshot},
    collector,
    model::{ModelProvider, valid_token},
    report::{Run, RunFailure, RunStatus},
    store::Store,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State, rejection::JsonRejection},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use std::{
    future::Future,
    io,
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::mpsc, task::spawn_blocking};
use uuid::Uuid;

const MAX_REQUEST_BYTES: usize = 32 * 1024;
const QUEUE_CAPACITY: usize = 16;

#[derive(Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
enum Submission {
    Local {
        categories: Option<Vec<Category>>,
    },
    Snapshot {
        snapshot: Snapshot,
        categories: Option<Vec<Category>>,
    },
}

pub struct ServerConfig {
    pub data_dir: PathBuf,
    pub api_token: String,
    pub model: Option<Arc<dyn ModelProvider>>,
}

struct Job {
    run: Run,
    snapshot: Option<Snapshot>,
    plan: AssessmentPlan,
}

#[derive(Clone)]
struct AppState {
    store: Arc<Store>,
    queue: mpsc::Sender<Job>,
}

pub async fn serve(
    listener: TcpListener,
    config: ServerConfig,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "API must bind to loopback",
        ));
    }
    if !valid_token(&config.api_token) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "API token must consist of visible ASCII without spaces",
        ));
    }
    let store = Arc::new(spawn_blocking(move || Store::open(&config.data_dir)).await??);
    let (queue, receiver) = mpsc::channel(QUEUE_CAPACITY);
    let state = AppState {
        store: store.clone(),
        queue,
    };
    let routes = Router::new()
        .route("/v1/catalog", get(|| async { Json(CATALOG) }))
        .route("/v1/runs", post(submit))
        .route("/v1/runs/{id}", get(get_run))
        .route_layer(middleware::from_fn_with_state(
            Arc::new(config.api_token),
            authorize,
        ))
        .route(
            "/healthz",
            get(|| async { Json(serde_json::json!({ "status": "ok" })) }),
        )
        .fallback(|| async { ApiError::new(StatusCode::NOT_FOUND, "not_found") })
        .method_not_allowed_fallback(|| async {
            ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed")
        })
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(state);

    let http = async {
        axum::serve(listener, routes)
            .with_graceful_shutdown(shutdown)
            .await
    };
    let worker = run_jobs(store, receiver, config.model);
    tokio::pin!(http, worker);
    tokio::select! {
        result = &mut http => {
            result?;
            worker.await
        }
        result = &mut worker => result,
    }
}

async fn authorize(State(token): State<Arc<String>>, request: Request, next: Next) -> Response {
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.split_once(' '))
        .is_some_and(|(scheme, supplied)| {
            scheme.eq_ignore_ascii_case("Bearer")
                && bool::from(supplied.as_bytes().ct_eq(token.as_bytes()))
        });
    if authorized {
        next.run(request).await
    } else {
        (
            [(header::WWW_AUTHENTICATE, "Bearer")],
            ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized"),
        )
            .into_response()
    }
}

async fn submit(
    State(state): State<AppState>,
    payload: Result<Json<Submission>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let Json(submission) = payload.map_err(|error| match error.status() {
        StatusCode::PAYLOAD_TOO_LARGE => ApiError::new(error.status(), "payload_too_large"),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => {
            ApiError::new(error.status(), "unsupported_media_type")
        }
        _ => ApiError::new(StatusCode::BAD_REQUEST, "invalid_request"),
    })?;
    let (source, snapshot, categories) = match submission {
        Submission::Local { .. } if !collector::LOCAL_SUPPORTED => {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "linux_required",
            ));
        }
        Submission::Local { categories } => (EvidenceOrigin::Local, None, categories),
        Submission::Snapshot { snapshot, .. } if snapshot.schema_version != SNAPSHOT_VERSION => {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unsupported_snapshot_version",
            ));
        }
        Submission::Snapshot {
            snapshot,
            categories,
        } => (EvidenceOrigin::Snapshot, Some(snapshot), categories),
    };
    let plan = AssessmentPlan::new(categories)
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request"))?;
    let permit = state
        .queue
        .try_reserve_owned()
        .map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => {
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "queue_full")
            }
            mpsc::error::TrySendError::Closed(_) => {
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "worker_unavailable")
            }
        })?;
    let id = Uuid::new_v4();
    let run = Run {
        id,
        source,
        status: RunStatus::Queued,
        created_at_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        report: None,
        error: None,
    };
    spawn_blocking(move || {
        state.store.write(&run)?;
        permit.send(Job {
            run,
            snapshot,
            plan,
        });
        Ok::<_, io::Error>(())
    })
    .await
    .map_err(internal_error)?
    .map_err(internal_error)?;

    let status_url = format!("/v1/runs/{id}");
    Ok((
        StatusCode::ACCEPTED,
        [(header::LOCATION, status_url.clone())],
        Json(serde_json::json!({ "id": id, "status_url": status_url })),
    ))
}

async fn get_run(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Run>, ApiError> {
    let id = Uuid::parse_str(&id)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid_run_id"))?;
    let run = spawn_blocking(move || state.store.get(id))
        .await
        .map_err(internal_error)?
        .map_err(internal_error)?;
    run.map(Json)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "run_not_found"))
}

async fn run_jobs(
    store: Arc<Store>,
    mut receiver: mpsc::Receiver<Job>,
    model: Option<Arc<dyn ModelProvider>>,
) -> io::Result<()> {
    while let Some(Job {
        mut run,
        snapshot,
        plan,
    }) = receiver.recv().await
    {
        run.status = RunStatus::Running;
        let store_for_write = store.clone();
        run = spawn_blocking(move || {
            store_for_write.write(&run)?;
            Ok::<_, io::Error>(run)
        })
        .await??;

        match assess(&plan, snapshot, model.as_deref()).await {
            Ok(report) => {
                run.status = RunStatus::Completed;
                run.report = Some(report);
            }
            Err(_) => {
                run.status = RunStatus::Failed;
                run.error = Some(RunFailure::CollectionFailed);
            }
        }
        let store_for_write = store.clone();
        spawn_blocking(move || store_for_write.write(&run)).await??;
    }
    Ok(())
}

struct ApiError {
    status: StatusCode,
    code: &'static str,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str) -> Self {
        Self { status, code }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": { "code": self.code } })),
        )
            .into_response()
    }
}

fn internal_error(error: impl std::fmt::Display) -> ApiError {
    eprintln!("run storage error: {error}");
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "storage_error")
}
