//! Blind Signature Evaluation CLI
//!
//! Usage:
//!   cargo run -p eval --release -- --quick          # Quick test (3 trials, 1-4 signers)
//!   cargo run -p eval --release -- --full           # Full evaluation (50 trials, 1-64 signers)
//!   cargo run -p eval --release -- --gas-only       # Gas comparison only
//!   cargo run -p eval --release -- --scheme bjb     # Single scheme benchmark

use clap::Parser;
use anyhow::Result;
use tokio::runtime::Runtime;

use eval::config::{BenchmarkConfig, SchemeType};
use eval::runner::BenchmarkRunner;
use eval::gas::print_gas_comparison;

#[derive(Parser, Debug)]
#[command(name = "eval")]
#[command(about = "Benchmark blind signature schemes")]
struct Args {
    /// Run quick benchmark (3 trials, 1-4 signers)
    #[arg(long, default_value = "false")]
    quick: bool,
    
    /// Run full benchmark (50 trials, 1-64 signers)
    #[arg(long, default_value = "false")]
    full: bool,
    
    /// Run gas comparison only (no issuance benchmarks)
    #[arg(long, default_value = "false")]
    gas_only: bool,
    
    /// Specific scheme to benchmark (bjb, snowblind, or both)
    #[arg(long)]
    scheme: Option<String>,
    
    /// Number of trials per configuration
    #[arg(long)]
    trials: Option<usize>,
    
    /// Comma-separated list of signer counts
    #[arg(long)]
    signers: Option<String>,
    
    /// Output CSV file path
    #[arg(long, default_value = "benchmark_results.csv")]
    output: String,
    
    /// Verbose output
    #[arg(long, short, default_value = "true")]
    verbose: bool,
}

fn main() -> Result<()> {
    // Create Tokio runtime - needed for ark-circom WASM loading
    let rt = Runtime::new()?;
    let args = Args::parse();
    
    // Handle gas-only mode
    if args.gas_only {
        println!("\n🔥 Gas Cost Comparison (Static Estimates)");
        let signer_counts: Vec<usize> = if let Some(s) = &args.signers {
            s.split(',').filter_map(|x| x.trim().parse().ok()).collect()
        } else {
            vec![1, 2, 4, 8, 16, 32, 64]
        };
        print_gas_comparison(&signer_counts);
        return Ok(());
    }
    
    // Build configuration
    let mut config = if args.quick {
        BenchmarkConfig::quick()
    } else if args.full {
        BenchmarkConfig::full()
    } else {
        BenchmarkConfig::default()
    };
    
    // Override with CLI args
    if let Some(trials) = args.trials {
        config.trials = trials;
    }
    
    if let Some(signers) = &args.signers {
        config.signer_counts = signers.split(',')
            .filter_map(|x| x.trim().parse().ok())
            .collect();
    }
    
    if let Some(scheme) = &args.scheme {
        config.schemes = match scheme.to_lowercase().as_str() {
            "bjb" | "bjb_bmusig2" | "bmusig2" | "groth16" => vec![SchemeType::BJBMuSig2],
            "snowblind" | "bmsb" | "bm_sb" => vec![SchemeType::Snowblind],
            "both" | "all" => vec![SchemeType::BJBMuSig2, SchemeType::Snowblind],
            _ => {
                eprintln!("Unknown scheme: {}. Use 'bjb', 'snowblind', or 'both'", scheme);
                return Ok(());
            }
        };
    }
    
    config.output_path = args.output;
    config.verbose = args.verbose;
    
    // Run benchmarks inside Tokio runtime (required for ark-circom)
    rt.block_on(async {
        let mut runner = BenchmarkRunner::new(config);
        runner.run()
    })
}
