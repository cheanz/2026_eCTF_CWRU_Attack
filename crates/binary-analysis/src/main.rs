use clap::{Parser, Subcommand};
use anyhow::Result;
use tracing_subscriber;

mod elf_parser;
mod disassembler;
mod vulnerabilities;

#[derive(Parser)]
#[command(name = "binary-analysis")]
#[command(about = "Static analysis tools for eCTF firmware binaries")]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Enable verbose logging
    #[arg(short, long)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Parse ELF file structure
    Parse {
        /// Path to ELF binary
        #[arg(short, long)]
        file: String,
    },

    /// Disassemble binary
    Disassemble {
        /// Path to ELF binary
        #[arg(short, long)]
        file: String,

        /// Symbol/function name to disassemble
        #[arg(short, long)]
        symbol: Option<String>,

        /// Virtual address to disassemble from
        #[arg(short, long)]
        address: Option<String>,

        /// Number of instructions to show
        #[arg(short, long, default_value = "50")]
        count: usize,
    },

    /// Scan for common vulnerabilities
    Scan {
        /// Path to ELF binary
        #[arg(short, long)]
        file: String,

        /// Output JSON report
        #[arg(short, long)]
        output: Option<String>,
    },

    /// Find interesting strings in binary
    Strings {
        /// Path to ELF binary
        #[arg(short, long)]
        file: String,

        /// Minimum string length
        #[arg(short = 'n', long, default_value = "4")]
        min_length: usize,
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
        Commands::Parse { file } => {
            elf_parser::parse(&file)?;
        }
        Commands::Disassemble { file, symbol, address, count } => {
            disassembler::disassemble(&file, symbol.as_deref(), address.as_deref(), count)?;
        }
        Commands::Scan { file, output } => {
            vulnerabilities::scan(&file, output.as_deref())?;
        }
        Commands::Strings { file, min_length } => {
            elf_parser::find_strings(&file, min_length)?;
        }
    }

    Ok(())
}
