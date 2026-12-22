use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use afterglow_loadgen::ids::{World, first_slot};
use afterglow_loadgen::mockrpc::{self, Chain};
use afterglow_loadgen::run::{RunConfig, print_summary, run};
use afterglow_loadgen::{aggregator_toml, stats};
use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "afterglow-loadgen",
    about = "Load test the Afterglow aggregator"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve the mock RPC, register every validator and drive slots.
    Run(RunArgs),
    /// Serve only the mock RPC (until Ctrl-C).
    Rpc(ClusterArgs),
}

#[derive(Args, Clone)]
struct ClusterArgs {
    /// Mock Solana JSON-RPC listen address (the aggregator's `rpc_url`).
    #[arg(long, default_value = "127.0.0.1:18899")]
    rpc_listen: String,
    /// Simulated validators.
    #[arg(long, default_value_t = 1000)]
    validators: u32,
    /// Seed for identities, ML-DSA keys, stakes, genesis hash and draws.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Epoch the run happens in (slots start at epoch·432000 + 1000).
    #[arg(long, default_value_t = 100)]
    epoch: u64,
}

#[derive(Args)]
struct RunArgs {
    #[command(flatten)]
    cluster: ClusterArgs,
    /// Aggregator base URL.
    #[arg(long, default_value = "http://127.0.0.1:18080")]
    aggregator: String,
    /// Aggregator metrics URL [default: <aggregator>/metrics].
    #[arg(long)]
    aggregator_metrics: Option<String>,
    /// Milliseconds between slots.
    #[arg(long, default_value_t = 400)]
    slot_ms: u64,
    /// Seconds of load.
    #[arg(long, default_value_t = 600)]
    duration_secs: u64,
    /// Probability that a validator signs a given slot.
    #[arg(long, default_value_t = 0.97)]
    participation: f64,
    /// Seconds between report lines.
    #[arg(long, default_value_t = 10)]
    report_secs: u64,
    /// Measure finalization latency of every n-th slot.
    #[arg(long, default_value_t = 10)]
    sample_every: u64,
    /// Each signature is submitted after a uniform delay in [0, this] ms.
    #[arg(long, default_value_t = 300)]
    max_sign_delay_ms: u64,
    /// The aggregator's threshold_bps (to count slots that can finalize).
    #[arg(long, default_value_t = 6000)]
    threshold_bps: u16,
    /// Threads signing ML-DSA-44.
    #[arg(long, default_value_t = 4)]
    sign_threads: usize,
    /// Seconds to wait for the aggregator's /healthz.
    #[arg(long, default_value_t = 300)]
    wait_aggregator_secs: u64,
    /// Write an aggregator config for this run (genesis, rpc_url, listen address).
    #[arg(long)]
    write_aggregator_config: Option<PathBuf>,
    /// database_url for the written config.
    #[arg(long, default_value = "postgres://afterglow@localhost:54329/postgres")]
    database_url: String,
    /// Start this aggregator binary with the written config and stop it at the
    /// end; its output goes to <config>.log. Requires --write-aggregator-config.
    #[arg(long, requires = "write_aggregator_config")]
    spawn_aggregator: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                // Sender retry warnings would flood under overload; retries are counted.
                .unwrap_or_else(|_| {
                    tracing_subscriber::EnvFilter::new("info,afterglow_plugin=error")
                }),
        )
        .init();
    match Cli::parse().cmd {
        Cmd::Rpc(c) => {
            let (_world, _chain, url) = start_rpc(&c).await?;
            println!("mock rpc at {url}; Ctrl-C to stop");
            tokio::signal::ctrl_c().await?;
            Ok(())
        }
        Cmd::Run(a) => {
            let ok = run_cmd(a).await?;
            if !ok {
                std::process::exit(1);
            }
            Ok(())
        }
    }
}

async fn start_rpc(c: &ClusterArgs) -> anyhow::Result<(Arc<World>, Arc<Chain>, String)> {
    let world = Arc::new(World::new(c.seed, c.validators));
    let chain = Arc::new(Chain::new(&world, first_slot(c.epoch)));
    let listener = tokio::net::TcpListener::bind(&c.rpc_listen)
        .await
        .with_context(|| format!("binding mock rpc to {}", c.rpc_listen))?;
    let url = format!("http://{}", listener.local_addr()?);
    mockrpc::serve(listener, chain.clone());
    println!(
        "mock rpc at {url}; genesis_hash = {}",
        bs58::encode(world.genesis).into_string()
    );
    Ok((world, chain, url))
}

/// host:port of a base URL, for the aggregator's `listen_addr`.
fn listen_addr(url: &str) -> anyhow::Result<String> {
    let u = reqwest::Url::parse(url).with_context(|| format!("parsing {url}"))?;
    let host = u.host_str().context("aggregator URL has no host")?;
    let port = u
        .port_or_known_default()
        .context("aggregator URL has no port")?;
    Ok(format!("{host}:{port}"))
}

fn stop_child(child: &mut Child) {
    // SAFETY: plain kill(2) on our own child's pid.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
}

async fn run_cmd(a: RunArgs) -> anyhow::Result<bool> {
    let nofile = stats::raise_nofile(65_536);
    if nofile < u64::from(a.cluster.validators) * 2 + 256 {
        eprintln!(
            "WARNING: open-file limit is {nofile}; {} validators need about {} (ulimit -n)",
            a.cluster.validators,
            a.cluster.validators * 2 + 256
        );
    }
    let (world, chain, rpc_url) = start_rpc(&a.cluster).await?;

    let mut child: Option<Child> = None;
    if let Some(path) = &a.write_aggregator_config {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        std::fs::create_dir_all(&dir)?;
        let dir = std::fs::canonicalize(&dir)?;
        let bundles = dir.join("loadgen-bundles");
        let text = aggregator_toml(
            &world.genesis,
            &rpc_url,
            &listen_addr(&a.aggregator)?,
            &a.database_url,
            &bundles.to_string_lossy(),
        );
        std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
        println!("wrote aggregator config {}", path.display());
        if let Some(bin) = &a.spawn_aggregator {
            let log_path = path.with_extension("log");
            let log = std::fs::File::create(&log_path)?;
            let c = Command::new(bin)
                .arg("--config")
                .arg(path)
                .stdin(Stdio::null())
                .stdout(log.try_clone()?)
                .stderr(log)
                .spawn()
                .with_context(|| format!("starting {}", bin.display()))?;
            println!(
                "started aggregator {} (pid {}), log {}",
                bin.display(),
                c.id(),
                log_path.display()
            );
            child = Some(c);
        }
    }

    let cfg = RunConfig {
        metrics_url: a.aggregator_metrics.clone(),
        slot_ms: a.slot_ms,
        duration: Duration::from_secs(a.duration_secs),
        participation: a.participation,
        epoch: a.cluster.epoch,
        report_every: Duration::from_secs(a.report_secs.max(1)),
        sample_every: a.sample_every,
        max_sign_delay_ms: a.max_sign_delay_ms,
        threshold_bps: a.threshold_bps,
        sign_threads: a.sign_threads,
        wait_aggregator: Duration::from_secs(a.wait_aggregator_secs),
        ..RunConfig::new(a.aggregator.clone())
    };
    let result = match child.as_mut() {
        None => run(cfg, world, chain).await,
        Some(c) => {
            let pid = c.id();
            let fut = run(cfg, world, chain);
            tokio::pin!(fut);
            loop {
                tokio::select! {
                    r = &mut fut => break r,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {
                        if let Some(status) = c.try_wait()? {
                            bail!("aggregator (pid {pid}) exited early with {status}; see its log");
                        }
                    }
                }
            }
        }
    };
    if let Some(mut c) = child {
        stop_child(&mut c);
    }
    let summary = result?;
    print_summary(&summary);
    Ok(summary.passed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_addr_from_url() {
        assert_eq!(
            listen_addr("http://127.0.0.1:18080").unwrap(),
            "127.0.0.1:18080"
        );
        assert_eq!(listen_addr("http://localhost/").unwrap(), "localhost:80");
        assert!(listen_addr("not a url").is_err());
    }

    #[test]
    fn cli_parses() {
        Cli::try_parse_from([
            "afterglow-loadgen",
            "run",
            "--validators",
            "10",
            "--write-aggregator-config",
            "x.toml",
            "--spawn-aggregator",
            "bin",
        ])
        .unwrap();
        // --spawn-aggregator needs a config to start it with.
        assert!(
            Cli::try_parse_from(["afterglow-loadgen", "run", "--spawn-aggregator", "bin"]).is_err()
        );
        Cli::try_parse_from(["afterglow-loadgen", "rpc", "--seed", "3"]).unwrap();
    }
}
