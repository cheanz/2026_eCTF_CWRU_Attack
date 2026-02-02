use clap::{Parser, Subcommand};
use anyhow::Result;
use tracing_subscriber;

mod timing;
mod power;

#[derive(Parser)]
#[command(name = "side-channel")]
#[command(about = "Side-channel analysis tools for eCTF")]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Enable verbose logging
    #[arg(short, long)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Perform timing analysis
    Timing {
        /// Serial port
        #[arg(short, long)]
        port: String,

        /// Number of samples to collect
        #[arg(short, long, default_value = "1000")]
        samples: usize,

        /// Output file for timing data
        #[arg(short, long)]
        output: String,
    },

    /// Perform power analysis (requires external hardware)
    Power {
        /// Serial port for target device
        #[arg(short, long)]
        port: String,

        /// Serial port for power measurement device
        #[arg(short = 'm', long)]
        measurement_port: Option<String>,

        /// Output file for power traces
        #[arg(short, long)]
        output: String,
    },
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

    match cli.command {
        Commands::Timing { port, samples, output } => {
            timing::analyze(&port, samples, &output).await?;
        }
        Commands::Power { port, measurement_port, output } => {
            power::analyze(&port, measurement_port.as_deref(), &output).await?;
        }
    }

    Ok(())
}
