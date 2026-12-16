//! `GET /healthz`: whether the server can do its work, from a real query.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_proto::api::{Health, HealthStatus};

use crate::log::Value;
use crate::respond;
use crate::state::{AppState, ServerMode};

/// Asks the database one question and reports the answer: `200` when it answered, and `503` when it did not
/// or took longer than the health timeout. In candidate mode (`ServerMode::Candidate`), also verifies schema
/// migration level and sealing-key readiness on every health probe. The body is the same shape either way,
/// and says which commit is running. Like every response it leaves with `cache-control: no-store`, so a proxy
/// never answers for the server.
pub async fn healthz(State(state): State<AppState>) -> Response {
    let state = &state.0;
    let check = async {
        match state.mode {
            ServerMode::Active => state.db.ping().await,
            ServerMode::Candidate => state.db.check_candidate_readiness(&state.sealing_keys).await,
        }
    };
    let failure = match tokio::time::timeout(state.bounds.health_timeout, check).await {
        Ok(Ok(())) => None,
        // The error's own text names the kind of failure and never the connection string (`ownrmm_db::Error`).
        Ok(Err(error)) => Some(format!("{:?}", error.kind())),
        Err(_) => Some("Timeout".to_owned()),
    };
    if let Some(kind) = &failure {
        let event = match state.mode {
            ServerMode::Active => "health_database_unavailable",
            ServerMode::Candidate => "candidate_health_unavailable",
        };
        state.log.warn(event, &[("kind", Value::Text(kind))]);
    }
    let database = if failure.is_none() { HealthStatus::Ok } else { HealthStatus::Unavailable };
    let status = if failure.is_none() { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    let body = Health { status: database, revision: state.revision.to_owned(), database };
    respond::json(status, serde_json::to_vec(&body).ok())
}
