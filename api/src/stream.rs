//! The coordinator's checkpoint stream, held and passed through.
//!
//! [`Hub`] keeps the coordinator's live candidates (one row per
//! `(slot, message_hash)`, so competing bank hashes at a slot are separate
//! rows) and the newest slot that reached `final_offchain`, and re-broadcasts
//! every event to the API's own `/v1/stream` subscribers.
//!
//! [`relay`] holds the connection to the coordinator's `GET /v1/stream`:
//! it reconnects with backoff (1 s doubling to 30 s), treats a connection
//! silent for [`READ_TIMEOUT`] as dead (the coordinator sends a keep-alive
//! every 15 s), and keeps `Health::stream_up` false while disconnected. The
//! API's subscribers stay connected to the API throughout.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use afterglow_core::api::{CheckpointEvent, CheckpointState};
use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::{Stream, StreamExt};
use tokio::sync::broadcast::{self, error::RecvError};

use crate::http::App;
use crate::indexer::Health;

/// Events buffered per subscriber.
pub const CAPACITY: usize = 1024;
/// No byte from the coordinator for this long: reconnect.
pub const READ_TIMEOUT: Duration = Duration::from_secs(45);
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// Slots a row is kept behind the newest slot seen: the coordinator's
/// `CANDIDATE_LIFETIME`. A coordinator restart drops its candidates without
/// an event, so rows age out by slot rather than waiting for a terminal
/// state. (Finalized history is the store's, from chain.)
pub const ROW_LIFETIME: u64 = afterglow_core::CANDIDATE_LIFETIME;

#[derive(Default)]
struct Rows {
    rows: BTreeMap<(u64, String), CheckpointEvent>,
    newest_slot: u64,
    latest_final_offchain: Option<u64>,
}

pub struct Hub {
    tx: broadcast::Sender<CheckpointEvent>,
    rows: Mutex<Rows>,
}

impl Default for Hub {
    fn default() -> Self {
        Self {
            tx: broadcast::channel(CAPACITY).0,
            rows: Mutex::default(),
        }
    }
}

impl Hub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes one event from the coordinator: upserts its row, tracks the
    /// newest final-offchain slot, ages out old rows, and broadcasts it.
    pub fn publish(&self, mut ev: CheckpointEvent) {
        {
            let mut r = self.rows.lock().unwrap();
            let key = (ev.slot, ev.message_hash.clone());
            // A duplicate `finalized` event may come without `tx` after one
            // with it: keep what is known.
            if let Some(old) = r.rows.get(&key) {
                if ev.tx.is_none() {
                    ev.tx = old.tx.clone();
                }
            }
            if matches!(
                ev.state,
                CheckpointState::FinalOffchain | CheckpointState::Finalized
            ) {
                r.latest_final_offchain = Some(r.latest_final_offchain.unwrap_or(0).max(ev.slot));
            }
            r.newest_slot = r.newest_slot.max(ev.slot);
            r.rows.insert(key, ev.clone());
            let floor = r.newest_slot.saturating_sub(ROW_LIFETIME);
            r.rows.retain(|(slot, _), _| *slot >= floor);
        }
        let _ = self.tx.send(ev);
    }

    /// The newest slot whose candidate reached 60% of stake offchain
    /// (`final_offchain`, or `finalized`), since this process started.
    pub fn latest_final_offchain(&self) -> Option<u64> {
        self.rows.lock().unwrap().latest_final_offchain
    }

    /// The live rows, oldest slot first.
    pub fn live(&self) -> Vec<CheckpointEvent> {
        self.rows.lock().unwrap().rows.values().cloned().collect()
    }

    /// The live rows, oldest slot first, and a receiver for what follows:
    /// taken under one lock, so nothing falls between them.
    pub fn subscribe(&self) -> (Vec<CheckpointEvent>, broadcast::Receiver<CheckpointEvent>) {
        let r = self.rows.lock().unwrap();
        (r.rows.values().cloned().collect(), self.tx.subscribe())
    }
}

/// Reconnect delays: from `min`, doubling, at most `max`; back to `min`
/// after a connection that delivered.
#[derive(Clone, Copy, Debug)]
pub struct Backoff {
    pub min: Duration,
    pub max: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            min: Duration::from_secs(1),
            max: Duration::from_secs(30),
        }
    }
}

/// Follows `coordinator`'s `/v1/stream` into `hub` forever.
pub async fn relay(coordinator: String, hub: Arc<Hub>, health: Arc<Health>) {
    relay_with(coordinator, hub, health, Backoff::default()).await
}

pub async fn relay_with(coordinator: String, hub: Arc<Hub>, health: Arc<Health>, backoff: Backoff) {
    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .build()
        .expect("reqwest client builds");
    let url = format!("{coordinator}/v1/stream");
    let mut delay = backoff.min;
    loop {
        match follow(&http, &url, &hub, &health).await {
            Ok(()) => tracing::warn!("coordinator stream ended"),
            Err(e) => tracing::warn!(error = %format!("{e:#}"), "coordinator stream failed"),
        }
        if health.stream_up.swap(false, Relaxed) {
            delay = backoff.min;
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(backoff.max);
    }
}

/// One connection: returns when it ends.
async fn follow(
    http: &reqwest::Client,
    url: &str,
    hub: &Hub,
    health: &Health,
) -> anyhow::Result<()> {
    let get = http.get(url).header("accept", "text/event-stream").send();
    let resp = tokio::time::timeout(READ_TIMEOUT, get)
        .await
        .map_err(|_| anyhow::anyhow!("no answer for {}s", READ_TIMEOUT.as_secs()))?
        .map_err(reqwest::Error::without_url)?
        .error_for_status()
        .map_err(reqwest::Error::without_url)?;
    health.stream_up.store(true, Relaxed);
    tracing::info!("connected to the coordinator stream");
    let mut body = resp.bytes_stream();
    let mut parser = SseParser::default();
    loop {
        let chunk = match tokio::time::timeout(READ_TIMEOUT, body.next()).await {
            Err(_) => anyhow::bail!("no data for {}s", READ_TIMEOUT.as_secs()),
            Ok(None) => return Ok(()),
            Ok(Some(c)) => c.map_err(reqwest::Error::without_url)?,
        };
        for (name, data) in parser.push(&chunk) {
            if name.as_deref().unwrap_or("message") != "checkpoint" {
                continue;
            }
            match serde_json::from_str::<CheckpointEvent>(&data) {
                Ok(ev) => hub.publish(ev),
                Err(e) => tracing::warn!(error = %e, "bad checkpoint event"),
            }
        }
    }
}

/// Splits a Server-Sent Events byte stream into `(event name, data)`.
#[derive(Default)]
pub struct SseParser {
    buf: String,
    raw: Vec<u8>,
}

impl SseParser {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<(Option<String>, String)> {
        // Keep bytes until they form whole UTF-8 characters.
        self.raw.extend_from_slice(chunk);
        let valid = match std::str::from_utf8(&self.raw) {
            Ok(s) => s.len(),
            Err(e) => e.valid_up_to(),
        };
        self.buf
            .push_str(std::str::from_utf8(&self.raw[..valid]).expect("checked"));
        self.raw.drain(..valid);
        if self.buf.contains('\r') {
            self.buf = self.buf.replace("\r\n", "\n").replace('\r', "\n");
        }
        let mut out = Vec::new();
        while let Some(end) = self.buf.find("\n\n") {
            let block: String = self.buf.drain(..end + 2).collect();
            let (mut name, mut data, mut any) = (None, Vec::new(), false);
            for line in block.lines() {
                if line.starts_with(':') {
                    continue;
                }
                let (field, value) = line.split_once(':').unwrap_or((line, ""));
                let value = value.strip_prefix(' ').unwrap_or(value);
                match field {
                    "event" => name = Some(value.to_string()),
                    "data" => {
                        data.push(value);
                        any = true;
                    }
                    _ => {}
                }
            }
            if any {
                out.push((name, data.join("\n")));
            }
        }
        out
    }
}

/// `GET /v1/stream`: first the live candidates the API holds (oldest slot
/// first), then every event as the coordinator sends it.
pub async fn stream(
    State(app): State<Arc<App>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let (rows, rx) = app.hub.subscribe();
    let event = |ev: &CheckpointEvent| -> Result<Event, Infallible> {
        Ok(Event::default()
            .event("checkpoint")
            .json_data(ev)
            .expect("serializable"))
    };
    let replay = futures_util::stream::iter(rows.iter().map(event).collect::<Vec<_>>());
    let live = futures_util::stream::unfold(rx, move |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => return Some((event(&ev), rx)),
                // Missed some: carry on from the oldest still held.
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(replay.chain(live)).keep_alive(KeepAlive::new().interval(KEEP_ALIVE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{router, App};
    use crate::store::MemStore;
    use axum::routing::get;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    fn ev(slot: u64, hash: &str, state: CheckpointState) -> CheckpointEvent {
        CheckpointEvent {
            slot,
            message_hash: hash.into(),
            bank_hash: "bb".into(),
            state,
            signed_stake: 70,
            locked_stake: 10,
            total_stake: 100,
            signers: 3,
            tx: None,
        }
    }

    /// A stand-in coordinator on `addr` (or a free port): its `/v1/stream`
    /// sends whatever goes into `tx`.
    struct Standin {
        addr: std::net::SocketAddr,
        tx: broadcast::Sender<CheckpointEvent>,
        stop: tokio::sync::watch::Sender<bool>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Standin {
        /// Stops listening and ends every open stream, like a process exit.
        fn kill(self) {
            let _ = self.stop.send(true);
            self.server.abort();
        }
    }

    async fn coordinator(addr: &str) -> Standin {
        let (tx, _) = broadcast::channel::<CheckpointEvent>(16);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let t = tx.clone();
        let app = axum::Router::new().route(
            "/v1/stream",
            get(move || {
                let rx = t.subscribe();
                let stopped = stopped.clone();
                async move {
                    let s = futures_util::stream::unfold(
                        (rx, stopped),
                        |(mut rx, mut stopped)| async move {
                            let ev = tokio::select! {
                                r = rx.recv() => r.ok()?,
                                _ = stopped.wait_for(|s| *s) => return None,
                            };
                            let e = Event::default().event("checkpoint").json_data(&ev).unwrap();
                            Some((Ok::<_, Infallible>(e), (rx, stopped)))
                        },
                    );
                    Sse::new(s).keep_alive(KeepAlive::new())
                }
            }),
        );
        let listener = TcpListener::bind(addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Standin {
            addr,
            tx,
            stop,
            server,
        }
    }

    /// The API on a free port, relaying from `coordinator`.
    async fn api(coordinator: std::net::SocketAddr) -> (Arc<App>, std::net::SocketAddr) {
        let health = Arc::new(Health::default());
        let hub = Arc::new(Hub::new());
        let app = Arc::new(App::new(
            Arc::new(MemStore::new()),
            Arc::default(),
            health.clone(),
            hub.clone(),
        ));
        let fast = Backoff {
            min: Duration::from_millis(20),
            max: Duration::from_millis(100),
        };
        tokio::spawn(relay_with(
            format!("http://{coordinator}"),
            hub,
            health,
            fast,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let r = router(app.clone(), "*", "");
        tokio::spawn(async move { axum::serve(listener, r).await.unwrap() });
        (app, addr)
    }

    /// Events a client of the API's `/v1/stream` receives.
    async fn client(api: std::net::SocketAddr) -> mpsc::UnboundedReceiver<CheckpointEvent> {
        let resp = reqwest::get(format!("http://{api}/v1/stream"))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream"));
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut body = resp.bytes_stream();
            let mut p = SseParser::default();
            while let Some(Ok(chunk)) = body.next().await {
                for (name, data) in p.push(&chunk) {
                    assert_eq!(name.as_deref(), Some("checkpoint"));
                    let _ = tx.send(serde_json::from_str(&data).unwrap());
                }
            }
        });
        rx
    }

    async fn until(what: &str, mut f: impl FnMut() -> bool) {
        for _ in 0..500 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {what}");
    }

    async fn next(rx: &mut mpsc::UnboundedReceiver<CheckpointEvent>) -> CheckpointEvent {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("an event")
            .expect("open")
    }

    #[tokio::test]
    async fn stream_relays_coordinator_events() {
        let c = coordinator("127.0.0.1:0").await;
        let tx = c.tx.clone();
        let (app, a) = api(c.addr).await;
        until("stream up", || app.health.stream_up.load(Relaxed)).await;
        let mut rx = client(a).await;
        // Competing candidates at one slot are both passed through.
        let first = ev(128, "aa", CheckpointState::Pending);
        let rival = ev(128, "cc", CheckpointState::Pending);
        tx.send(first.clone()).unwrap();
        tx.send(rival.clone()).unwrap();
        assert_eq!(next(&mut rx).await, first);
        assert_eq!(next(&mut rx).await, rival);
        // A late subscriber hears the live rows first.
        let mut late = client(a).await;
        assert_eq!(next(&mut late).await, first);
        assert_eq!(next(&mut late).await, rival);
    }

    #[tokio::test]
    async fn stream_reconnects_to_coordinator() {
        let c = coordinator("127.0.0.1:0").await;
        let tx = c.tx.clone();
        let (app, a) = api(c.addr).await;
        until("stream up", || app.health.stream_up.load(Relaxed)).await;
        let mut rx = client(a).await;
        tx.send(ev(128, "aa", CheckpointState::Pending)).unwrap();
        assert_eq!(next(&mut rx).await.slot, 128);
        // The coordinator stops: its streams end and it no longer listens.
        let addr = c.addr;
        c.kill();
        until("stream down", || !app.health.stream_up.load(Relaxed)).await;
        // It comes back on the same address.
        let c2 = coordinator(&addr.to_string()).await;
        until("stream up again", || app.health.stream_up.load(Relaxed)).await;
        c2.tx
            .send(ev(192, "dd", CheckpointState::FinalOffchain))
            .unwrap();
        // The same client, never reconnected, hears the new session.
        assert_eq!(next(&mut rx).await.slot, 192);
    }

    #[tokio::test]
    async fn summary_tracks_latest_final_offchain() {
        let c = coordinator("127.0.0.1:0").await;
        let tx = c.tx.clone();
        let (app, a) = api(c.addr).await;
        until("stream up", || app.health.stream_up.load(Relaxed)).await;
        let summary = || async move {
            let j: serde_json::Value = reqwest::get(format!("http://{a}/v1/summary"))
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            j["latest_final_offchain_slot"].clone()
        };
        assert_eq!(summary().await, serde_json::Value::Null);
        tx.send(ev(300, "aa", CheckpointState::FinalOffchain))
            .unwrap();
        until("final offchain", || {
            app.hub.latest_final_offchain() == Some(300)
        })
        .await;
        assert_eq!(summary().await, 300);
        // Pending candidates don't count; an older final one doesn't move it back.
        tx.send(ev(400, "bb", CheckpointState::Pending)).unwrap();
        tx.send(ev(256, "cc", CheckpointState::Finalized)).unwrap();
        tx.send(ev(320, "dd", CheckpointState::Finalized)).unwrap();
        until("finalized", || app.hub.latest_final_offchain() == Some(320)).await;
        assert_eq!(summary().await, 320);
    }

    #[test]
    fn hub_upserts_keeps_tx_and_ages_out() {
        let hub = Hub::new();
        let mut fin = ev(128, "aa", CheckpointState::Finalized);
        fin.tx = Some("sig".into());
        hub.publish(ev(128, "aa", CheckpointState::Pending));
        hub.publish(fin.clone());
        // A duplicate finalized event without `tx` keeps the known one.
        hub.publish(ev(128, "aa", CheckpointState::Finalized));
        let (rows, _) = hub.subscribe();
        assert_eq!(rows, vec![fin]);
        // A restarted coordinator never expires its old candidates: they age out.
        hub.publish(ev(130, "bb", CheckpointState::Pending));
        hub.publish(ev(128 + ROW_LIFETIME + 1, "cc", CheckpointState::Pending));
        let (rows, _) = hub.subscribe();
        let slots: Vec<u64> = rows.iter().map(|r| r.slot).collect();
        assert_eq!(slots, vec![130, 128 + ROW_LIFETIME + 1]);
    }

    #[test]
    fn sse_parser_handles_split_chunks_and_comments() {
        let mut p = SseParser::default();
        assert!(p.push(b": keep-alive\n\nevent: check").is_empty());
        let out = p.push("point\r\ndata: {\"a\":\n\n".as_bytes());
        assert_eq!(out, vec![(Some("checkpoint".into()), "{\"a\":".into())]);
        // A multi-byte character split across chunks.
        let bytes = "data: é\n\n".as_bytes();
        assert!(p.push(&bytes[..7]).is_empty());
        assert_eq!(p.push(&bytes[7..]), vec![(None, "é".into())]);
    }
}
