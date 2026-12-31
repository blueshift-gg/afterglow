//! The coordinator's checkpoint cadence (`GET /v1/cadence`): which slot of
//! each window this sidecar signs.
//!
//! Every sidecar pointed at one coordinator signs on its cadence, so their
//! signatures land on the same slots. A sidecar fetches it at the start of
//! each session, when the coordinator restarts (a new boot id) and every
//! [`REFRESH_EVERY`], and signs nothing until it has
//! one. A cadence outside the bounds `afterglow_core` sets is refused, so a
//! coordinator cannot make validators sign every slot.

use std::sync::Arc;
use std::time::Duration;

use afterglow_core::Cadence;
use anyhow::{anyhow, bail, Context, Result};
use tokio::sync::{watch, Notify};

use crate::commands::redact_url;

/// How often the cadence is fetched again, besides each new session and
/// each coordinator restart: a change announced with the minimum notice
/// (1,500 slots, 300 s at 200 ms slots) is seen within a few tries.
pub const REFRESH_EVERY: Duration = Duration::from_secs(60);

/// `GET <coordinator>/v1/cadence`, validated. A 404 is a coordinator from
/// before the cadence was configurable: [`Cadence::DEFAULT`].
pub async fn fetch(client: &reqwest::Client, coordinator: &str) -> Result<Cadence> {
    let url = format!("{}/v1/cadence", coordinator.trim_end_matches('/'));
    let shown = format!("{}/v1/cadence", redact_url(coordinator));
    let resp = client
        .get(&url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| anyhow!("GET {shown}: {}", e.without_url()))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(Cadence::DEFAULT);
    }
    if !status.is_success() {
        bail!("GET {shown}: HTTP {status}");
    }
    let c: Cadence = resp
        .json()
        .await
        .map_err(|e| anyhow!("GET {shown}: not a cadence: {}", e.without_url()))?;
    c.validate()
        .with_context(|| format!("GET {shown}: refused {c:?}"))?;
    Ok(c)
}

/// The cadence in force (`None` until the first fetch succeeds), and a way
/// to ask for a fetch now.
pub struct CadenceHandle {
    pub rx: watch::Receiver<Option<Cadence>>,
    pub refresh: Arc<Notify>,
}

impl CadenceHandle {
    /// A handle that never changes (tests).
    pub fn fixed(c: Cadence) -> Self {
        let (tx, rx) = watch::channel(Some(c));
        // With the sender gone the value never changes, and stays readable.
        drop(tx);
        CadenceHandle {
            rx,
            refresh: Arc::new(Notify::new()),
        }
    }

    /// Fetches now, then every [`REFRESH_EVERY`] or when `refresh` is
    /// notified. A failed or refused fetch keeps the last cadence.
    pub fn spawn(client: reqwest::Client, coordinator: String) -> Self {
        let (tx, rx) = watch::channel(None);
        let refresh = Arc::new(Notify::new());
        let wake = refresh.clone();
        tokio::spawn(async move {
            loop {
                match fetch(&client, &coordinator).await {
                    Ok(c) => {
                        let changed = *tx.borrow() != Some(c);
                        if changed {
                            tracing::info!(
                                window = c.window,
                                from_slot = c.from_slot,
                                next = ?c.next,
                                "checkpoint cadence"
                            );
                            if tx.send(Some(c)).is_err() {
                                return;
                            }
                        }
                    }
                    Err(e) if e.chain().any(|c| c.is::<afterglow_core::CadenceError>()) => {
                        tracing::error!("the coordinator's cadence: {e:#}; keeping the last one");
                    }
                    Err(e) => tracing::warn!("fetching the cadence: {e:#}"),
                }
                if tx.is_closed() {
                    return;
                }
                tokio::select! {
                    _ = tokio::time::sleep(REFRESH_EVERY) => {}
                    _ = wake.notified() => {}
                }
            }
        });
        CadenceHandle { rx, refresh }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{serve, wait_until};
    use afterglow_core::{Cadence, Change};
    use axum::routing::get;
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};

    fn client() -> reqwest::Client {
        reqwest::Client::new()
    }

    async fn serving(body: serde_json::Value) -> String {
        serve(Router::new().route(
            "/v1/cadence",
            get(move || {
                let b = body.clone();
                async move { Json(b) }
            }),
        ))
        .await
    }

    #[tokio::test]
    async fn fetch_reads_and_validates() {
        let url = serving(serde_json::json!({"window": 128, "from_slot": 0, "next": null})).await;
        assert_eq!(
            fetch(&client(), &url).await.unwrap(),
            Cadence {
                window: 128,
                from_slot: 0,
                next: None
            }
        );
        let url = serving(serde_json::json!({"window": 8, "from_slot": 0, "next": null})).await;
        let e = fetch(&client(), &url).await.unwrap_err();
        assert!(format!("{e:#}").contains("window"), "{e:#}");
        let url = serving(serde_json::json!({
            "window": 64, "from_slot": 0, "next": {"window": 128, "from_slot": 5120}
        }))
        .await;
        assert_eq!(
            fetch(&client(), &url).await.unwrap().next,
            Some(Change {
                window: 128,
                from_slot: 5120
            })
        );
    }

    #[tokio::test]
    async fn missing_endpoint_means_default_cadence() {
        let url = serve(Router::new()).await;
        assert_eq!(fetch(&client(), &url).await.unwrap(), Cadence::DEFAULT);
    }

    #[tokio::test]
    async fn other_errors_are_errors() {
        let url = serve(Router::new().route(
            "/v1/cadence",
            get(|| async { (axum::http::StatusCode::SERVICE_UNAVAILABLE, "down") }),
        ))
        .await;
        assert!(fetch(&client(), &url).await.is_err());
        assert!(fetch(&client(), "http://127.0.0.1:1").await.is_err());
    }

    #[tokio::test]
    async fn watch_keeps_the_last_good_cadence() {
        let body = Arc::new(Mutex::new(
            serde_json::json!({"window": 128, "from_slot": 0, "next": null}),
        ));
        let b = body.clone();
        let url = serve(Router::new().route(
            "/v1/cadence",
            get(move || {
                let v = b.lock().unwrap().clone();
                async move { Json(v) }
            }),
        ))
        .await;
        let h = CadenceHandle::spawn(client(), url);
        let good = Some(Cadence {
            window: 128,
            from_slot: 0,
            next: None,
        });
        let rx = h.rx.clone();
        wait_until("the first cadence", || {
            let rx = rx.clone();
            async move { *rx.borrow() == good }
        })
        .await;
        *body.lock().unwrap() = serde_json::json!({"window": 8, "from_slot": 0, "next": null});
        h.refresh.notify_one();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(*h.rx.borrow(), good);
        // A valid change is taken.
        *body.lock().unwrap() = serde_json::json!({"window": 256, "from_slot": 0, "next": null});
        h.refresh.notify_one();
        let rx = h.rx.clone();
        wait_until("the new cadence", || {
            let rx = rx.clone();
            async move { rx.borrow().is_some_and(|c| c.window == 256) }
        })
        .await;
    }

    /// A change announced with the minimum notice reaches a sidecar through
    /// several refreshes even at 200 ms slots, with fetches failing for a
    /// while.
    #[test]
    fn refreshes_fit_in_the_notice() {
        let notice = Duration::from_millis(200) * afterglow_core::MIN_NOTICE_SLOTS as u32;
        assert!(
            notice >= REFRESH_EVERY * 4,
            "{notice:?} vs {REFRESH_EVERY:?}"
        );
    }

    #[test]
    fn fixed_handle_holds_its_cadence() {
        let h = CadenceHandle::fixed(Cadence::DEFAULT);
        assert_eq!(*h.rx.borrow(), Some(Cadence::DEFAULT));
    }
}
