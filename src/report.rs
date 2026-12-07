use crate::{
    baseline::{EvidenceOrigin, Finding},
    model::ModelError,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Queued,
    Running,
    Completed,
    Failed,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunFailure {
    Interrupted,
    CollectionFailed,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Run {
    pub id: Uuid,
    pub status: RunStatus,
    pub source: EvidenceOrigin,
    pub created_at_unix_ms: u64,
    pub report: Option<Report>,
    pub error: Option<RunFailure>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Report {
    pub baseline_version: u16,
    pub findings: Vec<Finding>,
    pub model: Advisory,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Advisory {
    Disabled,
    Completed { model: String, text: String },
    Failed { model: String, error: ModelError },
}
