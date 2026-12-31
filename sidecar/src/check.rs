//! `check`: everything `run` needs, verified without signing anything.
//!
//! In order: the key files, the slot-record directory (read and write), the
//! lock (no sidecar running on this key or vote), the checkpoint source
//! (Agave: RPC reachable and on `genesis_hash`'s cluster; Firedancer: the
//! tap trusted, started, its hello received and its genesis hash matching,
//! then stopped), the coordinator's `/v1/boot`, and the registration (the
//! vote's `FalconKey` holds the local key; unknown without `rpc`). Every
//! check runs; any failure makes the command exit non-zero.

use std::fmt;
use std::future::Future;
use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};

use crate::commands::{fetch_falcon_key, fetch_genesis_hash, redact_url};
use crate::config::{parse_hash, Config};
use crate::signer::{FalconKeypair, HighWater};

/// What one check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok(String),
    /// Could not be told (no `rpc`, or what it needs failed already). Not a
    /// failure.
    Unknown(String),
    Fail(String),
}

#[derive(Debug, Default)]
pub struct Report {
    pub items: Vec<(&'static str, Outcome)>,
}

impl Report {
    fn push(&mut self, name: &'static str, r: Result<String>) {
        let o = match r {
            Ok(s) => Outcome::Ok(s),
            Err(e) => Outcome::Fail(format!("{e:#}")),
        };
        self.items.push((name, o));
    }

    /// The outcome of check `name`.
    pub fn outcome(&self, name: &str) -> Option<&Outcome> {
        self.items.iter().find(|(n, _)| *n == name).map(|(_, o)| o)
    }

    /// The checks that failed.
    pub fn failed(&self) -> Vec<&'static str> {
        self.items
            .iter()
            .filter(|(_, o)| matches!(o, Outcome::Fail(_)))
            .map(|(n, _)| *n)
            .collect()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (name, o) in &self.items {
            let (tag, text) = match o {
                Outcome::Ok(s) => ("ok", s),
                Outcome::Unknown(s) => ("unknown", s),
                Outcome::Fail(s) => ("FAIL", s),
            };
            writeln!(f, "{tag:<8} {name}: {text}")?;
        }
        Ok(())
    }
}

/// Runs every check. `source` is the client's own: its name (`rpc` or
/// `tap`) and the check, e.g. [`agave_source`]. `binary` names the command
/// in hints.
pub async fn check(
    cfg: &Config,
    binary: &str,
    source: (&'static str, impl Future<Output = Result<String>>),
) -> Report {
    let mut r = Report::default();
    let vote = cfg.vote_pubkey();
    let key = FalconKeypair::load(&cfg.falcon_key);
    r.push(
        "key files",
        match &key {
            Ok(k) => Ok(format!(
                "{} is a Falcon-512 key ({})",
                cfg.falcon_key.display(),
                afterglow_client::falcon_key::key_name(&k.public)
            )),
            Err(e) => Err(anyhow!(
                "{e:#} (make one with `{binary} keygen --out {}` and set falcon_key to the path it prints)",
                cfg.falcon_key
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."))
                    .display()
            )),
        },
    );
    r.push("slot record directory", slot_dir(cfg));
    r.push(
        "lock",
        match &vote {
            Ok(vote) => lock(&cfg.falcon_key, vote, binary),
            Err(e) => Err(anyhow!("{e:#}")),
        },
    );
    r.push(
        "metrics address",
        match std::net::TcpListener::bind(cfg.metrics_bind) {
            Ok(_) => Ok(format!("{} is free", cfg.metrics_bind)),
            Err(e) => Err(anyhow!("metrics_bind {}: {e}", cfg.metrics_bind)),
        },
    );
    r.push(source.0, source.1.await);
    r.push("coordinator", boot(&cfg.coordinator).await);
    let registration = match (&cfg.rpc, &key, &vote) {
        (None, _, _) => Err("no rpc configured, so the FalconKey cannot be read"),
        (_, Err(_), _) => Err("the key files did not load"),
        (_, _, Err(_)) => Err("the vote did not parse"),
        // The `rpc` source check has compared the genesis hash already.
        (Some(rpc), Ok(key), Ok(vote)) => Ok(match source.0 {
            "rpc" => Ok(()),
            _ => same_cluster(rpc, &cfg.genesis_hash).await,
        }
        .and(registered(rpc, vote, key, binary).await)),
    };
    match registration {
        Ok(found) => r.push("registration", found),
        Err(why) => r.items.push(("registration", Outcome::Unknown(why.into()))),
    }
    r
}

/// The directory beside the key holds the slot record, kept posts and the
/// lock: it must take a new file, and a slot record there must parse.
fn slot_dir(cfg: &Config) -> Result<String> {
    use std::io::Write;
    let dir = match cfg.falcon_key.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => ".".into(),
    };
    let probe = dir.join(format!(".afterglow-check.{}", std::process::id()));
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::File::create(&probe)?;
        f.write_all(b"check")?;
        f.sync_all()?;
        std::fs::remove_file(&probe)
    };
    write().with_context(|| {
        format!(
            "{} is not writable by this user; the sidecar records each slot it signs there",
            dir.display()
        )
    })?;
    let vote = cfg.vote_pubkey()?;
    let record = cfg.falcon_key.with_file_name(format!("{vote}.slot"));
    match std::fs::read_to_string(&record) {
        Ok(s) => {
            let slot: u64 = s
                .trim()
                .parse()
                .with_context(|| format!("{}: not a slot", record.display()))?;
            Ok(format!(
                "{} is writable; newest slot signed {slot}",
                dir.display()
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(format!("{} is writable; nothing signed yet", dir.display()))
        }
        Err(e) => Err(e).with_context(|| format!("reading {}", record.display())),
    }
}

/// `run` refuses an `rpc` on another cluster, so `check` must too.
async fn same_cluster(rpc: &str, genesis_hash: &str) -> Result<()> {
    let got = fetch_genesis_hash(rpc).await?;
    if got != parse_hash(genesis_hash)? {
        bail!(
            "`rpc` {} is on another cluster (genesis {}) than genesis_hash {genesis_hash}",
            redact_url(rpc),
            bs58::encode(got).into_string()
        );
    }
    Ok(())
}

/// No sidecar holds the key's or the vote's lock.
fn lock(key: &Path, vote: &solana_pubkey::Pubkey, binary: &str) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    // Taking the lock creates `<vote>.slot.lock`: made by another user (root,
    // say), the service could not open it afterwards.
    let (owner, me) = (std::fs::metadata(key).map(|m| m.uid()), unsafe {
        libc::geteuid()
    });
    if let Ok(owner) = owner {
        if owner != me {
            bail!(
                "{} belongs to uid {owner}, not to this user (uid {me}): run `check` as the \
                 service's user",
                key.display()
            );
        }
    }
    match HighWater::load(key, vote) {
        Ok(_) => Ok("free (no sidecar running on this key or vote)".into()),
        Err(e) if format!("{e:#}").contains("in use") => Err(anyhow!(
            "{e:#}: stop the running sidecar first (`systemctl stop {binary}`)"
        )),
        Err(e) => Err(e),
    }
}

/// The coordinator answers `GET /v1/boot`, and serves a cadence `run` would
/// sign on.
async fn boot(coordinator: &str) -> Result<String> {
    let url = format!("{}/v1/boot", coordinator.trim_end_matches('/'));
    let shown = format!("{}/v1/boot", redact_url(coordinator));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()?;
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| anyhow!("GET {shown}: {}", e.without_url()))?;
    let status = resp.status();
    if !status.is_success() {
        bail!("GET {shown}: HTTP {status}");
    }
    let b: afterglow_core::api::BootId = resp
        .json()
        .await
        .map_err(|e| anyhow!("GET {shown}: not a boot id: {}", e.without_url()))?;
    let c = crate::cadence::fetch(&client, coordinator).await?;
    let mut cadence = format!(
        "signing the last block of every {} slots, counted from slot {}",
        c.window, c.from_slot
    );
    if let Some(n) = c.next {
        cadence += &format!("; every {} from slot {}", n.window, n.from_slot);
    }
    Ok(format!("{shown} answers, boot id {}; {cadence}", b.boot_id))
}

/// The vote's `FalconKey` holds the local key.
async fn registered(
    rpc: &str,
    vote: &solana_pubkey::Pubkey,
    key: &FalconKeypair,
    binary: &str,
) -> Result<String> {
    let st = fetch_falcon_key(rpc, vote)
        .await
        .with_context(|| format!("`{binary} register --vote {vote} ...` registers the key"))?;
    if st.prepared_key != key.prepared()? {
        bail!(
            "the FalconKey of {vote} holds another key than the local one (rotated, or taken \
             over); `{binary} status` says more"
        );
    }
    Ok(format!(
        "{vote} has the local key, registered at slot {}, BLS recovery {}",
        st.registered_slot,
        if st.bls_recovery { "on" } else { "off" }
    ))
}

/// Agave: the node's RPC answers, on `genesis`'s cluster.
#[cfg(feature = "agave")]
pub async fn agave_source(rpc: &str, genesis: [u8; 32]) -> Result<String> {
    let got = fetch_genesis_hash(rpc).await?;
    if got != genesis {
        bail!(
            "{} is on another cluster (genesis {}) than genesis_hash {}",
            redact_url(rpc),
            bs58::encode(got).into_string(),
            bs58::encode(genesis).into_string()
        );
    }
    // The two calls `run` signs from.
    let (newest, _) =
        crate::source::agave::finalized(rpc, None, u64::MAX, &afterglow_core::Cadence::DEFAULT)
            .await
            .context("reading SlotHashes")?;
    crate::source::agave::rooted(rpc, &[newest])
        .await
        .context("getBlocks at `finalized`, which every signature waits for")?;
    Ok(format!(
        "{} answers, on genesis_hash's cluster, newest finalized slot {newest}",
        redact_url(rpc)
    ))
}

/// How long `check` waits for the tap's hello.
#[cfg(feature = "firedancer")]
pub const TAP_HELLO_TIMEOUT: Duration = Duration::from_secs(30);

/// Firedancer: the tap and the validator's config pass the trust checks,
/// then [`probe_tap`].
#[cfg(feature = "firedancer")]
pub async fn firedancer_source(
    tap: &Path,
    fd_config: &Path,
    genesis: [u8; 32],
    timeout: Duration,
) -> Result<String> {
    use crate::source::firedancer::{trusted_fd_config, trusted_tap};
    let tap = trusted_tap(tap)?;
    let fd_config = trusted_fd_config(fd_config)?;
    probe_tap(&tap, &fd_config, genesis, timeout).await
}

/// Starts the tap, waits up to `timeout` for its hello, checks its genesis
/// hash against `genesis`, and stops it.
#[cfg(feature = "firedancer")]
pub async fn probe_tap(
    tap: &Path,
    fd_config: &Path,
    genesis: [u8; 32],
    timeout: Duration,
) -> Result<String> {
    let metrics = std::sync::Arc::new(crate::run::Metrics::default());
    let mut fd = crate::source::firedancer::Firedancer::process(
        tap.to_path_buf(),
        fd_config.to_path_buf(),
        metrics,
    );
    let (version, got) = fd.hello(timeout).await?;
    let got = got.context(
        "the tap did not report a genesis hash (the validator's genesis.bin is unreadable)",
    )?;
    if got != genesis {
        bail!(
            "the validator is on another cluster (genesis {}) than genesis_hash {}",
            bs58::encode(got).into_string(),
            bs58::encode(genesis).into_string()
        );
    }
    Ok(format!(
        "{} attached to Firedancer {version}, on genesis_hash's cluster (stopped again)",
        tap.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{falcon_key_account, serve};
    use axum::{routing::get, routing::post, Json, Router};
    use serde_json::{json, Value};
    use solana_pubkey::Pubkey;

    const GENESIS: [u8; 32] = [0x6E; 32];

    /// A node on cluster `genesis` whose `FalconKey` for `vote` holds `pk`
    /// (no account when `None`).
    async fn rpc(genesis: [u8; 32], vote: Pubkey, pk: Option<Vec<u8>>) -> String {
        rpc_with(genesis, vote, pk, false).await
    }

    /// [`rpc`], without `getBlocks` if `no_blocks` (as on Firedancer).
    async fn rpc_with(
        genesis: [u8; 32],
        vote: Pubkey,
        pk: Option<Vec<u8>>,
        no_blocks: bool,
    ) -> String {
        let account = pk.map(|pk| falcon_key_account(&vote, &pk));
        serve(Router::new().route(
            "/",
            post(move |Json(req): Json<Value>| {
                let result = match req["method"].as_str().unwrap() {
                    "getGenesisHash" => json!(bs58::encode(genesis).into_string()),
                    "getAccountInfo"
                        if req["params"][0] == "SysvarS1otHashes111111111111111111111111111" =>
                    {
                        use base64::Engine;
                        let hashes: solana_slot_hashes::SlotHashes =
                            [(9, [9; 32].into()), (8, [8; 32].into())]
                                .into_iter()
                                .collect();
                        let data = base64::engine::general_purpose::STANDARD
                            .encode(wincode::serialize(&hashes).unwrap());
                        json!({"value": {"data": [data, "base64"]}})
                    }
                    "getBlocks" if no_blocks => {
                        json!(null)
                    }
                    "getBlocks" => json!([9]),
                    "getAccountInfo" => {
                        json!({"context": {"slot": 1}, "value": account.clone()})
                    }
                    m => panic!("unexpected {m}"),
                };
                let mut reply = json!({"jsonrpc": "2.0", "id": 1, "result": result});
                if no_blocks && req["method"] == "getBlocks" {
                    reply = json!({"error": {"code": -32601, "message": "unimplemented"}});
                }
                async move { Json(reply) }
            }),
        ))
        .await
    }

    async fn coordinator() -> String {
        serve(Router::new().route(
            "/v1/boot",
            get(|| async { Json(json!({"boot_id": "b00t"})) }),
        ))
        .await
    }

    struct World {
        dir: tempfile::TempDir,
        cfg: Config,
        vote: Pubkey,
        pk: Vec<u8>,
    }

    async fn world() -> World {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("falcon.key");
        crate::commands::keygen(Some(&key)).unwrap();
        let pk = FalconKeypair::load(&key).unwrap().public;
        let vote = Pubkey::new_unique();
        let mut cfg = crate::config::test_config(&key, &vote, None);
        cfg.genesis_hash = bs58::encode(GENESIS).into_string();
        cfg.rpc = Some(rpc(GENESIS, vote, Some(pk.clone())).await);
        cfg.coordinator = coordinator().await;
        cfg.metrics_bind = "127.0.0.1:0".parse().unwrap();
        World { dir, cfg, vote, pk }
    }

    async fn agave(cfg: &Config) -> Report {
        let rpc = cfg.rpc.clone().unwrap();
        check(
            cfg,
            "afterglow-agave",
            (
                "rpc",
                agave_source(&rpc, parse_hash(&cfg.genesis_hash).unwrap()),
            ),
        )
        .await
    }

    /// Only `name` failed, and its message says `says`.
    fn fails(r: &Report, name: &str, says: &str) {
        assert_eq!(r.failed(), [name], "\n{r}");
        match r.outcome(name) {
            Some(Outcome::Fail(m)) => assert!(m.contains(says), "{says:?} in\n{r}"),
            o => panic!("{name}: {o:?}"),
        }
    }

    fn fake_tap(
        dir: &Path,
        records: &[crate::source::tap::Record],
        tail: &str,
    ) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let bytes: Vec<u8> = records.iter().flat_map(|r| r.encode()).collect();
        let data = dir.join("records");
        std::fs::write(&data, bytes).unwrap();
        let tap = dir.join("tap.sh");
        std::fs::write(&tap, format!("#!/bin/sh\ncat {}\n{tail}\n", data.display())).unwrap();
        std::fs::set_permissions(&tap, std::fs::Permissions::from_mode(0o755)).unwrap();
        tap
    }

    #[tokio::test]
    async fn check_reports_each_failure() {
        use crate::source::firedancer::tests::hello;
        use crate::source::tap::{Record, FORMAT_VERSION};

        // All good.
        let w = world().await;
        let r = agave(&w.cfg).await;
        assert!(r.failed().is_empty(), "\n{r}");
        let names: Vec<_> = r.items.iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names,
            [
                "key files",
                "slot record directory",
                "lock",
                "metrics address",
                "rpc",
                "coordinator",
                "registration"
            ]
        );
        assert!(r.to_string().contains("ok       registration: "), "\n{r}");
        // No /v1/cadence: an older coordinator, on the default cadence.
        assert!(
            r.to_string()
                .contains("signing the last block of every 64 slots, counted from slot 0"),
            "\n{r}"
        );

        // Key files: the public half belongs to another key.
        let w = world().await;
        // (A raw PQClean pair: a JSON key carries its own public half.)
        let kp = FalconKeypair::load(&w.cfg.falcon_key).unwrap();
        std::fs::remove_file(&w.cfg.falcon_key).unwrap();
        kp.save(&w.cfg.falcon_key).unwrap();
        std::fs::write(
            crate::signer::public_path(&w.cfg.falcon_key),
            FalconKeypair::generate().public,
        )
        .unwrap();
        let r = agave(&w.cfg).await;
        assert!(
            matches!(r.outcome("key files"), Some(Outcome::Fail(m)) if m.contains(".pub")),
            "\n{r}"
        );
        assert!(
            matches!(r.outcome("registration"), Some(Outcome::Unknown(_))),
            "\n{r}"
        );
        assert_eq!(r.failed(), ["key files"], "\n{r}");

        // Slot record directory: read-only (root writes anyway).
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let w = world().await;
            let perm = |m| std::fs::Permissions::from_mode(m);
            std::fs::set_permissions(w.dir.path(), perm(0o500)).unwrap();
            let r = agave(&w.cfg).await;
            std::fs::set_permissions(w.dir.path(), perm(0o700)).unwrap();
            assert!(r.failed().contains(&"slot record directory"), "\n{r}");
            match r.outcome("slot record directory") {
                Some(Outcome::Fail(m)) => assert!(m.contains("not writable"), "\n{r}"),
                o => panic!("{o:?}"),
            }
        }

        // A slot record that is not a slot.
        let w = world().await;
        std::fs::write(w.dir.path().join(format!("{}.slot", w.vote)), "garbage").unwrap();
        let r = agave(&w.cfg).await;
        assert!(r.failed().contains(&"slot record directory"), "\n{r}");

        // Lock: a sidecar runs on this key.
        let w = world().await;
        let _held = HighWater::load(&w.cfg.falcon_key, &w.vote).unwrap();
        fails(&agave(&w.cfg).await, "lock", "in use");

        // RPC: unreachable (the registration cannot be read either), then
        // on another cluster.
        let mut w = world().await;
        w.cfg.rpc = Some("http://127.0.0.1:1".into());
        let r = agave(&w.cfg).await;
        assert_eq!(r.failed(), ["rpc", "registration"], "\n{r}");
        let mut w = world().await;
        w.cfg.rpc = Some(rpc([1; 32], w.vote, Some(w.pk.clone())).await);
        fails(&agave(&w.cfg).await, "rpc", "another cluster");
        // A node without `getBlocks`: `run` would sign nothing.
        let mut w = world().await;
        w.cfg.rpc = Some(rpc_with(GENESIS, w.vote, Some(w.pk.clone()), true).await);
        fails(&agave(&w.cfg).await, "rpc", "getBlocks");

        // The metrics address is taken: `run` would exit.
        let mut w = world().await;
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        w.cfg.metrics_bind = held.local_addr().unwrap();
        fails(&agave(&w.cfg).await, "metrics address", "in use");

        // Coordinator: nothing listening, then no /v1/boot.
        let mut w = world().await;
        w.cfg.coordinator = "http://127.0.0.1:1".into();
        fails(&agave(&w.cfg).await, "coordinator", "127.0.0.1:1");
        let mut w = world().await;
        w.cfg.coordinator = serve(Router::new()).await;
        fails(&agave(&w.cfg).await, "coordinator", "404");
        // A cadence out of bounds is refused.
        let mut w = world().await;
        w.cfg.coordinator = serve(
            Router::new()
                .route("/v1/boot", get(|| async { Json(json!({"boot_id": "b"})) }))
                .route(
                    "/v1/cadence",
                    get(|| async { Json(json!({"window": 8, "from_slot": 0, "next": null})) }),
                ),
        )
        .await;
        fails(&agave(&w.cfg).await, "coordinator", "window");
        // A scheduled change is shown.
        let mut w = world().await;
        w.cfg.coordinator = serve(
            Router::new()
                .route("/v1/boot", get(|| async { Json(json!({"boot_id": "b"})) }))
                .route(
                    "/v1/cadence",
                    get(|| async {
                        Json(json!({"window": 64, "from_slot": 0,
                                    "next": {"window": 128, "from_slot": 5120}}))
                    }),
                ),
        )
        .await;
        let r = agave(&w.cfg).await;
        assert!(r.failed().is_empty(), "\n{r}");
        assert!(
            r.to_string()
                .contains("every 64 slots, counted from slot 0; every 128 from slot 5120"),
            "\n{r}"
        );

        // Registration: no FalconKey, then another key; unknown without rpc.
        let mut w = world().await;
        w.cfg.rpc = Some(rpc(GENESIS, w.vote, None).await);
        fails(&agave(&w.cfg).await, "registration", "register");
        let mut w = world().await;
        let other = FalconKeypair::generate().public;
        w.cfg.rpc = Some(rpc(GENESIS, w.vote, Some(other)).await);
        fails(&agave(&w.cfg).await, "registration", "another key");
        let mut w = world().await;
        w.cfg.rpc = None;
        let r = check(
            &w.cfg,
            "afterglow-firedancer",
            ("tap", async { Ok("fake".into()) }),
        )
        .await;
        assert!(r.failed().is_empty(), "\n{r}");
        assert!(
            matches!(r.outcome("registration"), Some(Outcome::Unknown(m)) if m.contains("no rpc")),
            "\n{r}"
        );

        // `rpc` on another cluster, with a source that does not use it: `run`
        // would refuse to start.
        let mut w = world().await;
        w.cfg.rpc = Some(rpc([1; 32], w.vote, Some(w.pk.clone())).await);
        let r = check(
            &w.cfg,
            "afterglow-firedancer",
            ("tap", async { Ok("fake".into()) }),
        )
        .await;
        fails(&r, "registration", "another cluster");

        // Tap: a fake tap's hello, matching or not; a tap that exits first;
        // one that never says hello; one the trust check refuses.
        let w = world().await;
        let fd_cfg = w.dir.path().join("fd.toml");
        std::fs::write(&fd_cfg, "").unwrap();
        let t = Duration::from_secs(5);
        let tap = fake_tap(w.dir.path(), &[hello()], "exec sleep 60");
        let ok = probe_tap(&tap, &fd_cfg, crate::source::firedancer::tests::GENESIS, t).await;
        assert!(ok.as_ref().is_ok_and(|s| s.contains("test")), "{ok:?}");
        let e = probe_tap(&tap, &fd_cfg, [1; 32], t).await.unwrap_err();
        assert!(format!("{e:#}").contains("another cluster"), "{e:#}");
        let other = Record::Hello {
            format_version: FORMAT_VERSION,
            genesis_hash: None,
            fd_version: "x".into(),
        };
        let tap = fake_tap(w.dir.path(), &[other], "exec sleep 60");
        let e = probe_tap(&tap, &fd_cfg, [1; 32], t).await.unwrap_err();
        assert!(format!("{e:#}").contains("genesis"), "{e:#}");
        let tap = fake_tap(w.dir.path(), &[], "echo boom >&2; exit 7");
        let e = probe_tap(&tap, &fd_cfg, [1; 32], t).await.unwrap_err();
        assert!(format!("{e:#}").contains("exit status: 7"), "{e:#}");
        let tap = fake_tap(w.dir.path(), &[], "exec sleep 60");
        let e = probe_tap(&tap, &fd_cfg, [1; 32], Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("no hello"), "{e:#}");
        if unsafe { libc::geteuid() } != 0 {
            let e = firedancer_source(&tap, &fd_cfg, [1; 32], t)
                .await
                .unwrap_err();
            assert!(
                format!("{e:#}").contains("refusing to run the tap"),
                "{e:#}"
            );
        }
        // Through `check`: a failing tap is the `tap` check's failure.
        let r = check(
            &w.cfg,
            "afterglow-firedancer",
            ("tap", firedancer_source(&tap, &fd_cfg, GENESIS, t)),
        )
        .await;
        if unsafe { libc::geteuid() } != 0 {
            fails(&r, "tap", "refusing to run the tap");
        }
    }
}
