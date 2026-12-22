use std::path::PathBuf;
use std::time::Duration;

use afterglow_aggregator::{blobs, config::Config, serve};
use clap::Parser;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(name = "afterglow-aggregator")]
struct Args {
    /// Path to the aggregator TOML config.
    #[arg(long)]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    let cfg = Config::load(&args.config)?;
    cfg.validate()?;
    let store = blobs::from_config(&cfg.object_store)?;
    let listener = tokio::net::TcpListener::bind(&cfg.listen_addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "listening");

    let shutdown = CancellationToken::new();
    let mut handle = serve(cfg, listener, store, shutdown.clone()).await?;
    tracing::info!("ready");

    tokio::select! {
        _ = wait_for_signal() => {}
        r = &mut handle => {
            // The server stopped by itself.
            return r?;
        }
    }
    tracing::info!("shutting down");
    shutdown.cancel();
    match tokio::time::timeout(Duration::from_secs(10), handle).await {
        Ok(r) => r?,
        Err(_) => {
            tracing::error!("shutdown timed out after 10s");
            anyhow::bail!("shutdown timed out after 10s")
        }
    }
}

async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}
