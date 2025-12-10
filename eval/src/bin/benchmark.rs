//! Unified Benchmark Runner
//!
//! Slim CLI that runs benchmark functions and outputs CSV.
//! All actual measurement logic is in bench_*.rs modules.
//!
//! Usage:
//!   cargo run --bin benchmark --release -- --scheme all --signers 1,3,5 --trials 3
//!   cargo run --bin benchmark --release -- --scheme bjb --signers 3

use std::fs::File;
use std::io::Write;
use clap::{Parser, ValueEnum};
use eval::{BenchmarkResult, aggregate_results, bench_bjb, bench_spartan, bench_snowblind};

#[derive(Parser, Debug)]
#[command(name = "benchmark")]
#[command(about = "Unified benchmark for blind multi-signature schemes")]
struct Args {
    /// Scheme to benchmark
    #[arg(long, short, default_value = "all")]
    scheme: Scheme,
    
    /// Number of signers (comma-separated)
    #[arg(long, short = 'n', default_value = "3")]
    signers: String,
    
    /// Number of trials per configuration
    #[arg(long, short, default_value = "1")]
    trials: usize,
    
    /// Output CSV file
    #[arg(long, short, default_value = "benchmark_results.csv")]
    output: String,
}

#[derive(ValueEnum, Clone, Debug, PartialEq)]
enum Scheme {
    Bjb,
    Spartan,
    Snowblind,
    All,
}

fn main() {
    let args = Args::parse();
    
    // Parse signer counts
    let signer_counts: Vec<usize> = args.signers
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    
    if signer_counts.is_empty() {
        eprintln!("Error: No valid signer counts");
        std::process::exit(1);
    }
    
    let schemes: Vec<Scheme> = match args.scheme {
        Scheme::All => vec![Scheme::Bjb, Scheme::Spartan, Scheme::Snowblind],
        s => vec![s],
    };
    
    let mut all_results: Vec<BenchmarkResult> = Vec::new();
    
    for scheme in &schemes {
        for &n in &signer_counts {
            for trial in 1..=args.trials {
                let result = match scheme {
                    Scheme::Bjb => {
                        eprintln!("bjb n={} trial={}/{}", n, trial, args.trials);
                        bench_bjb::run_benchmark(n)
                    }
                    Scheme::Spartan => {
                        eprintln!("spartan n={} trial={}/{}", n, trial, args.trials);
                        bench_spartan::run_benchmark(n)
                    }
                    Scheme::Snowblind => {
                        eprintln!("snowblind n={} trial={}/{}", n, trial, args.trials);
                        bench_snowblind::run_benchmark(n)
                    }
                    Scheme::All => unreachable!(),
                };
                
                match result {
                    Ok(mut r) => {
                        r.trial = trial;
                        all_results.push(r);
                    }
                    Err(e) => {
                        eprintln!("  ERROR: {}", e);
                    }
                }
            }
        }
    }
    
    // Write CSV
    if !all_results.is_empty() {
        let mut file = File::create(&args.output).expect("Failed to create output file");
        writeln!(file, "{}", BenchmarkResult::csv_header()).unwrap();
        for r in &all_results {
            writeln!(file, "{}", r.to_csv_row()).unwrap();
        }
        eprintln!("Wrote {} results to {}", all_results.len(), args.output);
        
        // Print summary to stdout (aggregated)
        println!("{}", BenchmarkResult::csv_header());
        
        // Group by (scheme, signers) and aggregate
        let mut seen = std::collections::HashSet::new();
        for r in &all_results {
            let key = (r.scheme.clone(), r.signers);
            if seen.contains(&key) { continue; }
            seen.insert(key.clone());
            
            let matching: Vec<_> = all_results.iter()
                .filter(|x| x.scheme == r.scheme && x.signers == r.signers)
                .cloned()
                .collect();
            
            if let Some(avg) = aggregate_results(&matching) {
                println!("{}", avg.to_csv_row());
            }
        }
    }
}
