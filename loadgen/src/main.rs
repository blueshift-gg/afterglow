use std::time::Duration;

use afterglow_loadgen::mock::{validators, Mock};
use afterglow_loadgen::{fetch_cadence, prom, run, Params};
use anyhow::{bail, Context, Result};
use clap::Parser;

/// Posts synthetic Falcon-signed attestations at an Afterglow coordinator.
///
/// With `--mock-chain` the coordinator runs in-process against a modelled chain
/// holding the validators (real mainnet stakes, up to 690) and finalizes.
/// Against a real `--coordinator` the posted slots (window starts) are not
/// checkpoints and the synthetic votes are not registered, so expect 422s and
/// 404s: it then measures the rejection path.
#[derive(Parser)]
#[command(name = "afterglow-loadgen", version, about)]
struct Cli {
    /// Coordinator base URL (ignored with --mock-chain).
    #[arg(long, alias = "server", default_value = "http://127.0.0.1:8080")]
    coordinator: String,
    #[arg(long, default_value_t = 100)]
    validators: usize,
    #[arg(long, default_value_t = 5)]
    windows: usize,
    /// Run the coordinator in-process against a mock chain.
    #[arg(long)]
    mock_chain: bool,
    /// Posts in flight at once.
    #[arg(long, default_value_t = 64)]
    concurrency: usize,
    /// Slot of the first window (remote coordinators: near the chain tip).
    #[arg(long)]
    slot: Option<u64>,
    /// Cluster genesis hash, base58 (remote coordinators).
    #[arg(long)]
    genesis: Option<String>,
    /// Seconds to wait for Latest per window; 0 skips (no payer on coordinator).
    #[arg(long, default_value_t = 60)]
    latest_timeout: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut p = Params::new(cli.validators, cli.windows);
    p.concurrency = cli.concurrency;
    p.latest_timeout = Duration::from_secs(cli.latest_timeout);
    if let Some(s) = cli.slot {
        p.base_slot = s;
    }
    if let Some(g) = &cli.genesis {
        p.genesis = bs58::decode(g)
            .into_vec()
            .context("genesis")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("genesis must be 32 bytes"))?;
    }
    eprintln!("generating {} Falcon keys", cli.validators);
    let vals = validators(cli.validators);
    let (url, _mock) = if cli.mock_chain {
        let m = Mock::start(&vals, p.base_slot).await?;
        (m.url(), Some(m))
    } else {
        if cli.slot.is_none() || cli.genesis.is_none() {
            bail!("without --mock-chain, pass --slot and --genesis");
        }
        (cli.coordinator.clone(), None)
    };
    // Windows of the coordinator's cadence in force at the first one.
    let cadence = fetch_cadence(&url).await?;
    p.window = cadence.window_end(p.base_slot) - cadence.window_start(p.base_slot);
    p.base_slot = cadence.window_start(p.base_slot);
    let mock = _mock.as_ref();
    let report = run(&url, &p, vals, |slot| {
        if let Some(m) = mock {
            m.set_slot(slot)
        }
    })
    .await?;
    println!("{report}");
    for w in &report.windows {
        println!(
            "window slot={} accepted={} late={} rejected={} threshold={:?} latest={:?}",
            w.slot, w.accepted, w.late, w.rejected, w.time_to_threshold, w.time_to_latest
        );
    }
    if let Ok(text) = reqwest::get(format!("{url}/metrics")).await?.text().await {
        let m = prom::parse(&text);
        for name in [
            "afterglow_coordinator_attestations_accepted_total",
            "afterglow_coordinator_finalized_total",
        ] {
            if let Some(v) = m.get(name, &[]) {
                println!("{name} {v}");
            }
        }
    }
    Ok(())
}
