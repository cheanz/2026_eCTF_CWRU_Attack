use clap::Parser;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use tracing::{info, warn, error};
use tracing_subscriber;

mod engine;

#[derive(Parser)]
#[command(name = "fuzzer")]
#[command(about = "Serial port fuzzer for eCTF targets")]
struct Cli {
    /// Config file with targets
    #[arg(short, long)]
    config: PathBuf,

    /// Specific target ID to fuzz
    #[arg(short, long)]
    target: Option<String>,

    /// Number of iterations per target
    #[arg(short, long, default_value = "1000")]
    iterations: usize,

    /// Enable verbose logging
    #[arg(short, long)]
    verbose: bool,

    /// Output directory for crash reports
    #[arg(short, long, default_value = "results/crashes")]
    output: PathBuf,
}

#[derive(Debug, Deserialize, Serialize)]
struct Config {
    targets: Vec<Target>,
}

#[derive(Debug, Deserialize, Serialize)]
struct Target {
    id: String,
    serial_port: Option<String>,
    ip: Option<String>,
    firmware: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialize logging
    if cli.verbose {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .init();
    }

    // Load config
    let config_str = fs::read_to_string(&cli.config)?;
    let config: Config = serde_yaml::from_str(&config_str)?;

    // Create output directory
    fs::create_dir_all(&cli.output)?;

    // Filter targets
    let targets: Vec<_> = if let Some(target_id) = cli.target {
        config.targets.into_iter().filter(|t| t.id == target_id).collect()
    } else {
        config.targets
    };

    if targets.is_empty() {
        error!("No targets found matching criteria");
        return Ok(());
    }

    info!("Fuzzing {} target(s) with {} iterations each", targets.len(), cli.iterations);

    for target in targets {
        info!("Starting fuzzing for target: {}", target.id);
        
        if let Some(port) = target.serial_port {
            match engine::fuzz_target(&target.id, &port, cli.iterations, &cli.output).await {
                Ok(crashes) => {
                    info!("Fuzzing complete for {}: {} crashes found", target.id, crashes);
                }
                Err(e) => {
                    error!("Fuzzing failed for {}: {}", target.id, e);
                }
            }
        } else {
            warn!("No serial port configured for target: {}", target.id);
        }
    }

    info!("All fuzzing operations complete!");
    Ok(())
}
