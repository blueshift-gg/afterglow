//! An in-process coordinator on a [`FakeChain`] seeded with the validators, for
//! `--mock-chain` and tests. The coordinator code is the real one; only the
//! chain is modelled (including the program, so finalization runs).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use afterglow_coordinator::chain::LatestInfo;
use afterglow_coordinator::fake::{stake_set_data, FakeChain};
use afterglow_coordinator::finalizer;
use afterglow_coordinator::http::{router, App};
use afterglow_coordinator::state::{State, StateConfig};
use afterglow_coordinator::tx::Payer;
use anyhow::Result;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;

use crate::{run, Params, Report, Validator};

pub const GENESIS: [u8; 32] = [7; 32];
pub const BASE_SLOT: u64 = 6400;
const SLOTS_PER_EPOCH: u64 = 1 << 40;
/// Mainnet stakes (descending), lamports.
const STAKES: &str = include_str!("../../program/tests/fixtures/stakes.json");

/// `n` descending stakes: the real mainnet ones, then (past those) a
/// tail of the smallest.
pub fn stakes(n: usize) -> Vec<u64> {
    let real: Vec<u64> = serde_json::from_str(STAKES).expect("stakes.json");
    (0..n)
        .map(|i| real.get(i).copied().unwrap_or(*real.last().unwrap()))
        .collect()
}

/// `n` validators with fresh Falcon keys, generated on all cores.
pub fn validators(n: usize) -> Vec<Validator> {
    let threads = std::thread::available_parallelism().map_or(4, |t| t.get());
    let per = n.div_ceil(threads).max(1);
    let mut out = Vec::with_capacity(n);
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..n.div_ceil(per))
            .map(|t| {
                let k = per.min(n - t * per);
                s.spawn(move || (0..k).map(|_| Validator::generate()).collect::<Vec<_>>())
            })
            .collect();
        for h in hs {
            out.extend(h.join().expect("keygen"));
        }
    });
    out
}

/// A running mock coordinator.
pub struct Mock {
    pub app: Arc<App<FakeChain>>,
    pub addr: SocketAddr,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Mock {
    /// Starts the coordinator on `127.0.0.1:0` with `vals` registered and staked.
    pub async fn start(vals: &[Validator], base_slot: u64) -> Result<Mock> {
        let chain = FakeChain::new(GENESIS, SLOTS_PER_EPOCH);
        let entries: Vec<(Pubkey, u64)> = vals
            .iter()
            .zip(stakes(vals.len()))
            .map(|(v, s)| (v.vote, s))
            .collect();
        chain.with(|c| {
            c.slot = base_slot;
            c.stake_sets.insert(0, stake_set_data(0, &entries));
            for v in vals {
                c.falcon_keys.insert(v.vote, (v.prepared, 0));
            }
            c.latest = Some(LatestInfo {
                slot: 0,
                quorum: Pubkey::default(),
                message_hash: [0; 32],
            });
        });
        // Rate limits are for the real internet; a single-IP load test
        // would only measure them.
        let cfg = StateConfig {
            tip_ttl: Duration::ZERO,
            ip_rate: (1_000_000, 1_000_000),
            vote_fetch_rate: (1_000_000, 1_000_000),
            refetch_rate: (1_000_000, 1_000_000),
            // The fake chain models no blocks, and the load posts window
            // starts, not checkpoints: the check is not what is measured.
            check_checkpoints: false,
            ..StateConfig::default()
        };
        let payer = Payer {
            keypair: Keypair::new(),
            priority_fee: 0,
            confirm_timeout: Duration::from_secs(60),
            confirm_poll: Duration::ZERO,
            resend_every: Duration::ZERO,
        };
        let app = Arc::new(App {
            state: State::new(cfg),
            chain,
            payer: Some(payer),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let a = app.clone();
        let serve = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router(a).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let a = app.clone();
        let fin = tokio::spawn(async move {
            let payer = a.payer.as_ref().expect("payer");
            loop {
                finalizer::tick(&a.state, &a.chain, payer).await;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        Ok(Mock {
            app,
            addr,
            tasks: vec![serve, fin],
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Moves the modelled chain to `slot`.
    pub fn set_slot(&self, slot: u64) {
        self.app.chain.with(|c| c.slot = slot);
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Generates validators, starts a mock coordinator and runs `p` against it.
pub async fn run_mock(p: &Params) -> Result<Report> {
    let vals = validators(p.validators);
    let mock = Mock::start(&vals, p.base_slot).await?;
    run(&mock.url(), p, vals, |slot| mock.set_slot(slot)).await
}
