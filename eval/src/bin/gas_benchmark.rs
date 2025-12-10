//! Gas benchmark for all schemes using Anvil
//!
//! Runs each scheme's E2E test and captures gas costs.
//! Output: gas_results.csv with deploy_gas, verify_gas per scheme/signers

use std::process::{Command, Stdio};
use std::fs::File;
use std::io::Write;
use clap::Parser;

#[derive(Parser, Debug)]
#[command(name = "gas_benchmark")]
#[command(about = "Benchmark gas costs for all schemes")]
struct Args {
    /// Comma-separated signer counts
    #[arg(short, long, default_value = "1,3,5,7,10")]
    signers: String,
    
    /// Output CSV file
    #[arg(short, long, default_value = "gas_results.csv")]
    output: String,
    
    /// Schemes to benchmark (snowblind,spartan,bjb,all)
    #[arg(long, default_value = "all")]
    scheme: String,
}

#[derive(Debug, Clone)]
struct GasResult {
    scheme: String,
    signers: usize,
    deploy_gas: u64,
    verify_gas: u64,
    issuance_ms: u64,
}

impl GasResult {
    fn csv_header() -> &'static str {
        "scheme,signers,deploy_gas,verify_gas,issuance_ms"
    }
    
    fn to_csv_row(&self) -> String {
        format!("{},{},{},{},{}", 
            self.scheme, self.signers, self.deploy_gas, self.verify_gas, self.issuance_ms)
    }
}

/// Run E2E binary and parse gas from output
fn run_e2e_and_parse(binary: &str, num_signers: usize) -> Option<GasResult> {
    let output = Command::new(binary)
        .arg(num_signers.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    
    let stdout = String::from_utf8_lossy(&output.stdout);
    
    // Parse scheme name from binary
    let scheme = if binary.contains("snowblind") {
        "snowblind"
    } else if binary.contains("spartan") {
        "spartan"
    } else if binary.contains("bjb") {
        "bjb"
    } else {
        "unknown"
    };
    
    let mut deploy_gas: u64 = 0;
    let mut verify_gas: u64 = 0;
    let mut issuance_ms: u64 = 0;
    
    for line in stdout.lines() {
        // Parse Snowblind structured output
        // TIME|snowblind|3|issuance_ms|5|gas_original|123456|gas_optimized|45678
        if line.starts_with("TIME|snowblind") {
            let parts: Vec<&str> = line.split('|').collect();
            for i in 0..parts.len() {
                if parts[i] == "issuance_ms" && i + 1 < parts.len() {
                    issuance_ms = parts[i + 1].parse().unwrap_or(0);
                }
                if parts[i] == "gas_optimized" && i + 1 < parts.len() {
                    verify_gas = parts[i + 1].parse().unwrap_or(0);
                }
            }
        }
        
        // Parse Spartan structured output  
        // TIME|spartan|3|init_ms|1234|proof_ms|5678|issuance_ms|7890|gas|45678
        if line.starts_with("TIME|spartan") {
            let parts: Vec<&str> = line.split('|').collect();
            for i in 0..parts.len() {
                if parts[i] == "issuance_ms" && i + 1 < parts.len() {
                    issuance_ms = parts[i + 1].parse().unwrap_or(0);
                }
                if parts[i] == "gas" && i + 1 < parts.len() {
                    verify_gas = parts[i + 1].parse().unwrap_or(0);
                }
            }
        }
        
        // Parse deploy gas from output lines
        if line.contains("Deploy gas:") {
            if let Some(gas_str) = line.split_whitespace().last() {
                deploy_gas = gas_str.parse().unwrap_or(0);
            }
        }
    }
    
    // If we got verify_gas, we have a result
    if verify_gas > 0 {
        Some(GasResult {
            scheme: scheme.to_string(),
            signers: num_signers,
            deploy_gas,
            verify_gas,
            issuance_ms,
        })
    } else {
        eprintln!("  ⚠️  No gas data parsed from {}", binary);
        None
    }
}

fn main() {
    let args = Args::parse();
    
    let signer_counts: Vec<usize> = args.signers
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    
    let schemes: Vec<&str> = if args.scheme == "all" {
        vec!["snowblind", "spartan"]  // BJB doesn't have on-chain verifier yet
    } else {
        args.scheme.split(',').map(|s| s.trim()).collect()
    };
    
    println!("=== Gas Benchmark ===");
    println!("Schemes: {:?}", schemes);
    println!("Signers: {:?}", signer_counts);
    println!();
    
    let mut results: Vec<GasResult> = Vec::new();
    
    for scheme in &schemes {
        let binary = match *scheme {
            "snowblind" => "./target/release/e2e_snowblind",
            "spartan" => "./target/release/e2e_spartan",
            "bjb" => {
                eprintln!("⚠️  BJB on-chain gas benchmark not yet implemented");
                continue;
            }
            _ => {
                eprintln!("⚠️  Unknown scheme: {}", scheme);
                continue;
            }
        };
        
        for &n in &signer_counts {
            print!("Running {} n={}... ", scheme, n);
            std::io::stdout().flush().ok();
            
            if let Some(result) = run_e2e_and_parse(binary, n) {
                println!("✓ verify_gas={}", result.verify_gas);
                results.push(result);
            } else {
                println!("✗ failed");
            }
        }
    }
    
    // Write CSV
    if !results.is_empty() {
        let mut file = File::create(&args.output).expect("Failed to create output file");
        writeln!(file, "{}", GasResult::csv_header()).ok();
        for r in &results {
            writeln!(file, "{}", r.to_csv_row()).ok();
        }
        println!("\nWrote {} results to {}", results.len(), args.output);
        
        // Print summary table
        println!("\n{}", GasResult::csv_header());
        for r in &results {
            println!("{}", r.to_csv_row());
        }
    } else {
        eprintln!("\n⚠️  No results collected. Make sure Anvil is available and E2E binaries are built.");
    }
}
