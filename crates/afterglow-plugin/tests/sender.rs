use std::time::{Duration, Instant};

use afterglow_core::api::{AttestationBatch, AttestationWire, PATH_ATTESTATIONS};
use afterglow_core::token::ApiToken;
use afterglow_plugin::sender::{Sender, SenderConfig, SenderStats};
use mockito::Server;

fn cfg(url: &str) -> SenderConfig {
    SenderConfig {
        aggregator_url: url.to_string(),
        identity: [7; 32],
        api_token: ApiToken::from_seed(&[9; 32]),
        max_batch: 64,
        flush_interval: Duration::from_millis(50),
        max_queued: 10_000,
        backoff_min: Duration::from_millis(20),
        backoff_max: Duration::from_millis(100),
        request_timeout: Duration::from_secs(4),
        connect_timeout: Duration::from_secs(2),
    }
}

fn wire(slot: u64) -> AttestationWire {
    AttestationWire {
        slot,
        block_id: [1; 32],
        bank_hash: [2; 32],
        signature: vec![3; 8],
    }
}

fn wait_for(s: &Sender, f: impl Fn(&SenderStats) -> bool) -> SenderStats {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let st = s.stats();
        if f(&st) || Instant::now() > deadline {
            return st;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn slots(body: &[u8]) -> Vec<u64> {
    let b: AttestationBatch = serde_json::from_slice(body).unwrap();
    b.attestations.iter().map(|a| a.slot).collect()
}

#[test]
fn batches_by_size() {
    let mut server = Server::new();
    let m = server
        .mock("POST", PATH_ATTESTATIONS)
        .with_status(200)
        .with_body(r#"{"queued":64}"#)
        .match_request(|r| slots(r.body().unwrap()).len() == 64)
        .expect(2)
        .create();
    let mut c = cfg(&server.url());
    c.flush_interval = Duration::from_secs(30);
    let s = Sender::spawn(c).unwrap();
    for i in 0..128 {
        s.submit(wire(i));
    }
    let st = wait_for(&s, |st| st.sent == 128);
    assert_eq!(st.sent, 128);
    m.assert();
    s.shutdown(Duration::from_secs(5));
}

#[test]
fn flushes_partial_batch_on_interval() {
    let mut server = Server::new();
    let m = server
        .mock("POST", PATH_ATTESTATIONS)
        .with_status(200)
        .with_body(r#"{"queued":3}"#)
        .match_request(|r| slots(r.body().unwrap()).len() == 3)
        .expect(1)
        .create();
    let mut c = cfg(&server.url());
    c.flush_interval = Duration::from_millis(300);
    let s = Sender::spawn(c).unwrap();
    for i in 0..3 {
        s.submit(wire(i));
    }
    let st = wait_for(&s, |st| st.sent == 3);
    assert_eq!(st.sent, 3);
    m.assert();
    s.shutdown(Duration::from_secs(5));
}

#[test]
fn retries_on_503_then_succeeds() {
    let mut server = Server::new();
    let fail = server
        .mock("POST", PATH_ATTESTATIONS)
        .with_status(503)
        .expect(1)
        .create();
    let ok = server
        .mock("POST", PATH_ATTESTATIONS)
        .with_status(200)
        .with_body(r#"{"queued":5}"#)
        .match_request(|r| slots(r.body().unwrap()) == vec![0, 1, 2, 3, 4])
        .expect(1)
        .create();
    let s = Sender::spawn(cfg(&server.url())).unwrap();
    for i in 0..5 {
        s.submit(wire(i));
    }
    let st = wait_for(&s, |st| st.sent == 5);
    assert_eq!(st.sent, 5);
    assert!(st.retries >= 1);
    assert_eq!(st.dropped_overflow + st.dropped_rejected, 0);
    fail.assert();
    ok.assert();
    s.shutdown(Duration::from_secs(5));
}

#[test]
fn drops_on_400() {
    let mut server = Server::new();
    let m = server
        .mock("POST", PATH_ATTESTATIONS)
        .with_status(400)
        .with_body("bad")
        .expect(1)
        .create();
    let s = Sender::spawn(cfg(&server.url())).unwrap();
    for i in 0..4 {
        s.submit(wire(i));
    }
    let st = wait_for(&s, |st| st.dropped_rejected == 4);
    assert_eq!(st.dropped_rejected, 4);
    assert_eq!(st.retries, 0);
    assert_eq!(st.sent, 0);
    std::thread::sleep(Duration::from_millis(300));
    m.assert();
    s.shutdown(Duration::from_secs(5));
}

#[test]
fn overflow_drops_oldest() {
    let mut server = Server::new();
    let fail = server
        .mock("POST", PATH_ATTESTATIONS)
        .with_status(503)
        .create();
    let mut c = cfg(&server.url());
    c.max_queued = 10;
    let s = Sender::spawn(c).unwrap();
    for i in 0..15 {
        let t = Instant::now();
        s.submit(wire(i));
        assert!(t.elapsed() < Duration::from_millis(20), "submit blocked");
    }
    assert_eq!(s.stats().dropped_overflow, 5);
    fail.remove();
    let ok = server
        .mock("POST", PATH_ATTESTATIONS)
        .with_status(200)
        .with_body(r#"{"queued":10}"#)
        .match_request(|r| slots(r.body().unwrap()) == (5..15).collect::<Vec<u64>>())
        .expect(1)
        .create();
    let st = wait_for(&s, |st| st.sent == 10);
    assert_eq!(st.sent, 10);
    assert_eq!(st.dropped_overflow, 5);
    ok.assert();
    s.shutdown(Duration::from_secs(5));
}

#[test]
fn shutdown_is_prompt() {
    // Nothing listens on this port.
    let mut c = cfg("http://127.0.0.1:1");
    c.backoff_min = Duration::from_secs(60);
    c.backoff_max = Duration::from_secs(60);
    let s = Sender::spawn(c).unwrap();
    for i in 0..3 {
        s.submit(wire(i));
    }
    let _ = wait_for(&s, |st| st.retries >= 1);
    let t = Instant::now();
    assert!(s.shutdown(Duration::from_secs(5)));
    assert!(t.elapsed() < Duration::from_millis(5500));
}

#[test]
fn shutdown_joins_with_unresolvable_host() {
    // `.invalid` never resolves (RFC 6761). Resolution is async (hickory) and
    // bounded by the request timeout, so shutdown returns and the worker is
    // joined (shutdown never detaches).
    let mut c = cfg("http://afterglow-test.invalid:9/");
    c.flush_interval = Duration::from_millis(1);
    c.backoff_min = Duration::from_millis(1);
    c.backoff_max = Duration::from_millis(1);
    let s = Sender::spawn(c).unwrap();
    for i in 0..3 {
        s.submit(wire(i));
    }
    // Resolution failed at least once, and requests keep being attempted.
    let st = wait_for(&s, |st| st.retries >= 1);
    assert!(st.retries >= 1, "{st:?}");
    let t = Instant::now();
    s.shutdown(Duration::from_secs(5));
    assert!(t.elapsed() < Duration::from_secs(15), "{:?}", t.elapsed());
}

#[test]
fn drop_without_shutdown_joins_worker() {
    let mut c = cfg("http://127.0.0.1:1");
    c.backoff_min = Duration::from_secs(60);
    c.backoff_max = Duration::from_secs(60);
    let s = Sender::spawn(c).unwrap();
    s.submit(wire(0));
    let _ = wait_for(&s, |st| st.retries >= 1);
    let t = Instant::now();
    drop(s);
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
}

#[test]
fn submit_does_not_block_during_inflight_request() {
    let mut server = Server::new();
    let entered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let e2 = entered.clone();
    let _m = server
        .mock("POST", PATH_ATTESTATIONS)
        .with_status(200)
        .with_chunked_body(move |w| {
            e2.store(true, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(Duration::from_secs(2));
            w.write_all(br#"{"queued":1}"#)
        })
        .create();
    let mut c = cfg(&server.url());
    c.max_batch = 1;
    let s = Sender::spawn(c).unwrap();
    s.submit(wire(0));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !entered.load(std::sync::atomic::Ordering::SeqCst) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        entered.load(std::sync::atomic::Ordering::SeqCst),
        "request never in flight"
    );
    let total = Instant::now();
    for i in 1..20 {
        let t = Instant::now();
        s.submit(wire(i));
        assert!(t.elapsed() < Duration::from_millis(20), "submit blocked");
        let _ = s.stats();
    }
    assert!(total.elapsed() < Duration::from_millis(500));
    assert!(s.is_alive());
    s.shutdown(Duration::from_secs(5));
}

#[test]
fn sends_bearer_token_header() {
    let token = ApiToken::from_seed(&[9; 32]);
    let mut server = Server::new();
    let m = server
        .mock("POST", PATH_ATTESTATIONS)
        .match_header("authorization", token.bearer().as_str())
        .with_status(200)
        .with_body(r#"{"queued":1}"#)
        .expect(1)
        .create();
    let s = Sender::spawn(cfg(&server.url())).unwrap();
    s.submit(wire(1));
    let st = wait_for(&s, |st| st.sent == 1);
    assert_eq!(st.sent, 1);
    m.assert();
    s.shutdown(Duration::from_secs(5));
}

#[test]
fn unauthorized_is_dropped_not_retried() {
    let mut server = Server::new();
    let m = server
        .mock("POST", PATH_ATTESTATIONS)
        .with_status(401)
        .with_body(r#"{"error":"unauthorized"}"#)
        .expect(1)
        .create();
    let s = Sender::spawn(cfg(&server.url())).unwrap();
    s.submit(wire(1));
    let st = wait_for(&s, |st| st.dropped_rejected == 1);
    assert_eq!(st.dropped_rejected, 1);
    assert_eq!(st.retries, 0);
    std::thread::sleep(Duration::from_millis(300));
    m.assert();
    s.shutdown(Duration::from_secs(5));
}

#[test]
fn sender_config_debug_hides_token() {
    let token = ApiToken::from_seed(&[9; 32]);
    let c = SenderConfig::new("http://x".into(), [7; 32], token);
    let dbg = format!("{c:?}");
    let hex = token.bearer().trim_start_matches("Bearer ").to_string();
    assert!(!dbg.contains(&hex), "{dbg}");
    assert!(dbg.contains("ApiToken(..)"), "{dbg}");
}
