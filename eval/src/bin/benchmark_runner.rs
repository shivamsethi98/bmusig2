use clap::Parser;
use eval::config::{BenchmarkConfig, SchemeType};
use eval::runner::BenchmarkRunner;
use anyhow::Result;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Number of trials per configuration
    #[arg(short, long, default_value_t = 50)]
    trials: usize,

    /// List of signer counts to test (comma separated, e.g., "1,2,4,8")
    #[arg(short, long, value_delimiter = ',', default_value = "1,2,4,8,16,32,64")]
    signers: Vec<usize>,

    /// Schemes to benchmark (comma separated: bjb_bmusig2, snowblind, spartan)
    #[arg(long, value_delimiter = ',', default_value = "snowblind,spartan")]
    schemes: Vec<String>,

    /// Output CSV path
    #[arg(short, long, default_value = "benchmark_results.csv")]
    output: String,

    /// Verbose output
    #[arg(short, long, default_value_t = true)]
    verbose: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();

    let schemes = args.schemes.iter().map(|s| {
        match s.to_lowercase().as_str() {
            "bjb_bmusig2" | "bjb" => SchemeType::BJBMuSig2,
            "snowblind" | "sb" => SchemeType::Snowblind,
            "spartan" | "bmusig_spartan" => SchemeType::Spartan,
            _ => panic!("Unknown scheme: {}. Use: bjb_bmusig2, snowblind, or spartan", s),
        }
    }).collect();

    let config = BenchmarkConfig {
        signer_counts: args.signers,
        trials: args.trials,
        schemes,
        output_path: args.output,
        measure_gas: true,
        measure_verify: true,
        verbose: args.verbose,
    };

    let mut runner = BenchmarkRunner::new(config);
    runner.run()?;

    Ok(())
}
