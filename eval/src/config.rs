//! Configuration for benchmark runs

use serde::{Deserialize, Serialize};

/// Configuration for a benchmark run
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkConfig {
    /// Number of signers to test (powers of 2)
    pub signer_counts: Vec<usize>,
    
    /// Number of trials per configuration for averaging
    pub trials: usize,
    
    /// Which schemes to benchmark
    pub schemes: Vec<SchemeType>,
    
    /// Output file path for CSV results
    pub output_path: String,
    
    /// Whether to run gas benchmarks (requires Anvil)
    pub measure_gas: bool,
    
    /// Whether to run verification benchmarks
    pub measure_verify: bool,
    
    /// Verbose output
    pub verbose: bool,
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self {
            signer_counts: vec![1, 2, 4, 8, 16, 32, 64],
            trials: 50,
            schemes: vec![SchemeType::Snowblind, SchemeType::Spartan],
            output_path: "benchmark_results.csv".to_string(),
            measure_gas: true,
            measure_verify: true,
            verbose: true,
        }
    }
}

impl BenchmarkConfig {
    /// Create config for quick testing (fewer trials, fewer signers)
    pub fn quick() -> Self {
        Self {
            signer_counts: vec![1, 2, 4],
            trials: 3,
            schemes: vec![SchemeType::BJBMuSig2, SchemeType::Snowblind],
            output_path: "benchmark_quick.csv".to_string(),
            measure_gas: true,
            measure_verify: true,
            verbose: true,
        }
    }
    
    /// Create config for full evaluation
    pub fn full() -> Self {
        Self {
            signer_counts: vec![1, 2, 4, 8, 16, 32, 64],
            trials: 50,
            schemes: vec![SchemeType::BJBMuSig2, SchemeType::Snowblind],
            output_path: "benchmark_full.csv".to_string(),
            measure_gas: true,
            measure_verify: true,
            verbose: true,
        }
    }
    
    /// Create config for gas-only benchmarks
    pub fn gas_only() -> Self {
        Self {
            signer_counts: vec![1, 2, 4, 8, 16, 32, 64],
            trials: 10,
            schemes: vec![SchemeType::BJBMuSig2, SchemeType::Snowblind],
            output_path: "benchmark_gas.csv".to_string(),
            measure_gas: true,
            measure_verify: false,
            verbose: true,
        }
    }
}

/// Supported signature schemes
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SchemeType {
    /// Baby Jubjub BMuSig2 with Groth16 proofs
    BJBMuSig2,
    /// Snowblind/BM_SB polynomial blinding
    Snowblind,
    /// Spartan BMuSig2 with NIZK proofs (E2E binary only)
    Spartan,
}

impl std::fmt::Display for SchemeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SchemeType::BJBMuSig2 => write!(f, "bjb_bmusig2"),
            SchemeType::Snowblind => write!(f, "snowblind"),
            SchemeType::Spartan => write!(f, "spartan"),
        }
    }
}

impl std::str::FromStr for SchemeType {
    type Err = String;
    
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "bjb_bmusig2" | "bjb" | "bmusig2" | "groth16" => Ok(SchemeType::BJBMuSig2),
            "snowblind" | "bm_sb" | "bmsb" => Ok(SchemeType::Snowblind),
            "spartan" | "bmusig_spartan" | "bmusig2_spartan" => Ok(SchemeType::Spartan),
            _ => Err(format!("Unknown scheme: {}. Use 'bjb_bmusig2', 'snowblind', or 'spartan'", s)),
        }
    }
}

/// Result of a single benchmark trial
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrialResult {
    pub scheme: String,
    pub signers: usize,
    pub trial: usize,
    pub issuance_ms: f64,
    pub verify_offchain_us: f64,
    pub verify_gas: u64,
    pub signature_bytes: usize,
    pub timestamp: String,
}

/// Aggregated results for a scheme/signer configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatedResult {
    pub scheme: String,
    pub signers: usize,
    pub trials: usize,
    pub issuance_mean_ms: f64,
    pub issuance_std_ms: f64,
    pub verify_offchain_mean_us: f64,
    pub verify_offchain_std_us: f64,
    pub verify_gas_mean: f64,
    pub verify_gas_std: f64,
    pub signature_bytes: usize,
}

impl AggregatedResult {
    /// Compute aggregated stats from trial results
    pub fn from_trials(trials: &[TrialResult]) -> Option<Self> {
        if trials.is_empty() {
            return None;
        }
        
        let first = &trials[0];
        let n = trials.len() as f64;
        
        // Issuance stats
        let issuance_mean = trials.iter().map(|t| t.issuance_ms).sum::<f64>() / n;
        let issuance_var = trials.iter()
            .map(|t| (t.issuance_ms - issuance_mean).powi(2))
            .sum::<f64>() / n;
        let issuance_std = issuance_var.sqrt();
        
        // Verify offchain stats
        let verify_mean = trials.iter().map(|t| t.verify_offchain_us).sum::<f64>() / n;
        let verify_var = trials.iter()
            .map(|t| (t.verify_offchain_us - verify_mean).powi(2))
            .sum::<f64>() / n;
        let verify_std = verify_var.sqrt();
        
        // Gas stats
        let gas_mean = trials.iter().map(|t| t.verify_gas as f64).sum::<f64>() / n;
        let gas_var = trials.iter()
            .map(|t| (t.verify_gas as f64 - gas_mean).powi(2))
            .sum::<f64>() / n;
        let gas_std = gas_var.sqrt();
        
        Some(Self {
            scheme: first.scheme.clone(),
            signers: first.signers,
            trials: trials.len(),
            issuance_mean_ms: issuance_mean,
            issuance_std_ms: issuance_std,
            verify_offchain_mean_us: verify_mean,
            verify_offchain_std_us: verify_std,
            verify_gas_mean: gas_mean,
            verify_gas_std: gas_std,
            signature_bytes: first.signature_bytes,
        })
    }
}
