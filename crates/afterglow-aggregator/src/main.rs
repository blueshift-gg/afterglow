use std::path::PathBuf;

use afterglow_aggregator::{config::Config, db};
use clap::Parser;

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
    let _pool = db::connect(&cfg.database_url).await?;
    tracing::info!("ready");
    Ok(())
}
