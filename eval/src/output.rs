//! Output formatting and CSV generation

use std::io::Write;
use std::path::Path;
use anyhow::Result;
use csv::Writer;

use crate::config::{TrialResult, AggregatedResult};

/// Write trial results to CSV
pub fn write_trials_csv(path: &Path, results: &[TrialResult]) -> Result<()> {
    let mut wtr = Writer::from_path(path)?;
    
    // Write header
    wtr.write_record(&[
        "scheme",
        "signers",
        "trial",
        "issuance_ms",
        "verify_offchain_us",
        "verify_gas",
        "signature_bytes",
        "timestamp",
    ])?;
    
    // Write data
    for r in results {
        wtr.write_record(&[
            &r.scheme,
            &r.signers.to_string(),
            &r.trial.to_string(),
            &format!("{:.3}", r.issuance_ms),
            &format!("{:.3}", r.verify_offchain_us),
            &r.verify_gas.to_string(),
            &r.signature_bytes.to_string(),
            &r.timestamp,
        ])?;
    }
    
    wtr.flush()?;
    Ok(())
}

/// Write aggregated results to CSV
pub fn write_aggregated_csv(path: &Path, results: &[AggregatedResult]) -> Result<()> {
    let mut wtr = Writer::from_path(path)?;
    
    // Write header
    wtr.write_record(&[
        "scheme",
        "signers",
        "trials",
        "issuance_mean_ms",
        "issuance_std_ms",
        "verify_offchain_mean_us",
        "verify_offchain_std_us",
        "verify_gas_mean",
        "verify_gas_std",
        "signature_bytes",
    ])?;
    
    // Write data
    for r in results {
        wtr.write_record(&[
            &r.scheme,
            &r.signers.to_string(),
            &r.trials.to_string(),
            &format!("{:.3}", r.issuance_mean_ms),
            &format!("{:.3}", r.issuance_std_ms),
            &format!("{:.3}", r.verify_offchain_mean_us),
            &format!("{:.3}", r.verify_offchain_std_us),
            &format!("{:.1}", r.verify_gas_mean),
            &format!("{:.1}", r.verify_gas_std),
            &r.signature_bytes.to_string(),
        ])?;
    }
    
    wtr.flush()?;
    Ok(())
}

/// Print results summary to stdout
pub fn print_summary(results: &[AggregatedResult]) {
    println!("\n╔══════════════════════════════════════════════════════════════════════════════════════════╗");
    println!("║                              BENCHMARK RESULTS SUMMARY                                   ║");
    println!("╠═══════════════╦═════════╦═══════════════════╦═══════════════════════╦═══════════════════╣");
    println!("║    Scheme     ║ Signers ║  Issuance (ms)    ║  Verify Offchain (μs) ║  Verify Gas       ║");
    println!("╠═══════════════╬═════════╬═══════════════════╬═══════════════════════╬═══════════════════╣");
    
    for r in results {
        println!("║ {:13} ║ {:>7} ║ {:>8.2} ± {:>6.2} ║ {:>10.2} ± {:>7.2} ║ {:>17.0} ║",
                 r.scheme,
                 r.signers,
                 r.issuance_mean_ms,
                 r.issuance_std_ms,
                 r.verify_offchain_mean_us,
                 r.verify_offchain_std_us,
                 r.verify_gas_mean);
    }
    
    println!("╚═══════════════╩═════════╩═══════════════════╩═══════════════════════╩═══════════════════╝");
}

/// Print progress during benchmark
pub fn print_progress(scheme: &str, signers: usize, trial: usize, total_trials: usize) {
    print!("\r  [{}/{}] {} with {} signers...", 
           trial, total_trials, scheme, signers);
    std::io::stdout().flush().unwrap();
}

/// Print completion message
pub fn print_complete(scheme: &str, signers: usize, mean_ms: f64) {
    println!("\r  ✓ {} with {} signers: {:.2} ms avg                    ", 
             scheme, signers, mean_ms);
}
