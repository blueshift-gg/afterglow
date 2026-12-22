//! HTTP router and error type.

use afterglow_core::api::{ErrorBody, PATH_ATTESTATIONS, PATH_REGISTRATIONS};
use axum::{
    Json, Router,
    extract::DefaultBodyLimit,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};

use crate::state::AppState;
use crate::{ingest, read, registrations};

pub const BODY_LIMIT: usize = 2 * 1024 * 1024;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    /// Log the cause and return an opaque 500.
    pub fn internal(e: impl std::fmt::Display) -> Self {
        tracing::error!("internal error: {e}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal error",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            error: self.code.to_string(),
            message: self.message,
        };
        (self.status, Json(body)).into_response()
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/metrics",
            get(|| async {
                (
                    [(
                        axum::http::header::CONTENT_TYPE,
                        "text/plain; version=0.0.4",
                    )],
                    crate::metrics::render(),
                )
            }),
        )
        .route(PATH_REGISTRATIONS, post(registrations::register))
        .route(PATH_ATTESTATIONS, post(ingest::ingest))
        .route("/v1/slots/{slot}", get(read::slot_status))
        .route("/v1/slots/{slot}/bundle", get(read::bundle))
        .route("/v1/finalized", get(read::finalized))
        .route("/v1/validators", get(read::validators))
        .route("/v1/epochs/{epoch}/stakes", get(read::stakes))
        .route("/v1/epochs/{epoch}/registry", get(read::registry_of))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(state)
}
