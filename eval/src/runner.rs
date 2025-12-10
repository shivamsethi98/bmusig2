//! Benchmark Runner
//!
//! Orchestrates the benchmark execution across schemes and configurations.

use std::time::{Instant, Duration};
use std::path::PathBuf;
use anyhow::Result;
use chrono::Utc;

use crate::config::{BenchmarkConfig, SchemeType, TrialResult, AggregatedResult};
use crate::schemes::{
    EvaluatedScheme, 
    bjb_adapter::BJBMuSig2Eval, 
    snowblind_adapter::SnowblindEval,
};
use crate::output::{write_trials_csv, write_aggregated_csv, print_summary, print_progress, print_complete};

/// Main benchmark runner
pub struct BenchmarkRunner {
    config: BenchmarkConfig,
    results: Vec<TrialResult>,
}

impl BenchmarkRunner {
    /// Create new runner with configuration
    pub fn new(config: BenchmarkConfig) -> Self {
        Self {
            config,
            results: Vec::new(),
        }
    }
    
    /// Run all benchmarks
    pub fn run(&mut self) -> Result<()> {
        println!("\n🔬 Starting Blind Signature Benchmark");
        println!("   Schemes: {:?}", self.config.schemes);
        println!("   Signers: {:?}", self.config.signer_counts);
        println!("   Trials: {}", self.config.trials);
        println!();
        
        for scheme_type in &self.config.schemes.clone() {
            self.run_scheme(*scheme_type)?;
        }
        
        // Generate aggregated results
        let aggregated = self.aggregate_results();
        
        // Output results
        if self.config.verbose {
            print_summary(&aggregated);
        }
        
        // Write CSVs
        let trials_path = PathBuf::from(&self.config.output_path);
        write_trials_csv(&trials_path, &self.results)?;
        println!("\n📁 Trial results written to: {}", trials_path.display());
        
        let agg_path = trials_path.with_extension("aggregated.csv");
        write_aggregated_csv(&agg_path, &aggregated)?;
        println!("📁 Aggregated results written to: {}", agg_path.display());
        
        Ok(())
    }
    
    /// Run benchmarks for a single scheme
    fn run_scheme(&mut self, scheme_type: SchemeType) -> Result<()> {
        println!("\n📊 Benchmarking: {}", scheme_type);
        
        let mut scheme: Box<dyn EvaluatedScheme> = match scheme_type {
            SchemeType::BJBMuSig2 => Box::new(BJBMuSig2Eval::new()),
            SchemeType::Snowblind => Box::new(SnowblindEval::new()),
            SchemeType::Spartan => {
                println!("   Spartan benchmarking via E2E binary - skipping adapter");
                return Ok(());
            }
        };
        
        for &num_signers in &self.config.signer_counts.clone() {
            // Setup for this signer count
            scheme.setup(num_signers)?;
            
            let mut trial_results = Vec::new();
            
            for trial in 1..=self.config.trials {
                if self.config.verbose {
                    print_progress(scheme.name(), num_signers, trial, self.config.trials);
                }
                
                // Generate test message
                let message = format!("Benchmark message for trial {}", trial);
                
                // Measure issuance time
                let issuance_start = Instant::now();
                let signature = scheme.issue(message.as_bytes())?;
                let issuance_time = issuance_start.elapsed();
                
                // Measure verification time
                let verify_time = if self.config.measure_verify {
                    let verify_start = Instant::now();
                    let _valid = scheme.verify_offchain(message.as_bytes(), &signature)?;
                    verify_start.elapsed()
                } else {
                    Duration::ZERO
                };
                
                // Get gas estimate
                // Gas measurement is handled separately via onchain module with real tx receipts
                // Set to 0 here - actual gas will be measured via OnChainVerifier::verify_*
                let gas = 0u64;
                
                let result = TrialResult {
                    scheme: scheme.name().to_string(),
                    signers: num_signers,
                    trial,
                    issuance_ms: issuance_time.as_secs_f64() * 1000.0,
                    verify_offchain_us: verify_time.as_secs_f64() * 1_000_000.0,
                    verify_gas: gas,
                    signature_bytes: signature.signature.len(),
                    timestamp: Utc::now().to_rfc3339(),
                };
                
                trial_results.push(result.clone());
                self.results.push(result);
            }
            
            // Print summary for this configuration
            if self.config.verbose {
                let mean_ms: f64 = trial_results.iter()
                    .map(|r| r.issuance_ms)
                    .sum::<f64>() / trial_results.len() as f64;
                print_complete(scheme.name(), num_signers, mean_ms);
            }
        }
        
        Ok(())
    }
    
    /// Aggregate results by scheme and signer count
    fn aggregate_results(&self) -> Vec<AggregatedResult> {
        let mut aggregated = Vec::new();
        
        for scheme_type in &self.config.schemes {
            for &num_signers in &self.config.signer_counts {
                let scheme_name = match scheme_type {
                    SchemeType::BJBMuSig2 => "bjb_bmusig2",
                    SchemeType::Snowblind => "snowblind",
                    SchemeType::Spartan => "spartan",
                };
                
                let trials: Vec<_> = self.results.iter()
                    .filter(|r| r.scheme == scheme_name && r.signers == num_signers)
                    .cloned()
                    .collect();
                
                if let Some(agg) = AggregatedResult::from_trials(&trials) {
                    aggregated.push(agg);
                }
            }
        }
        
        aggregated
    }
    
    /// Get raw results
    pub fn results(&self) -> &[TrialResult] {
        &self.results
    }
}

/// Quick benchmark for testing
pub fn run_quick_benchmark() -> Result<()> {
    let config = BenchmarkConfig::quick();
    let mut runner = BenchmarkRunner::new(config);
    runner.run()
}

/// Full benchmark for evaluation
pub fn run_full_benchmark() -> Result<()> {
    let config = BenchmarkConfig::full();
    let mut runner = BenchmarkRunner::new(config);
    runner.run()
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_runner_creation() {
        let config = BenchmarkConfig::quick();
        let runner = BenchmarkRunner::new(config);
        assert!(runner.results.is_empty());
    }
}
