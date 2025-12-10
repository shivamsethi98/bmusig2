//! Benchmark results data structure
//!
//! This module defines the unified `BenchmarkResult` struct used by all schemes.
//! Sizes are extracted from actual serialization, not hardcoded.

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Unified benchmark result for all schemes
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BenchmarkResult {
    /// Scheme name (bjb, spartan, snowblind)
    pub scheme: String,
    
    /// Number of signers
    pub signers: usize,
    
    /// Trial number (for multi-trial runs)
    pub trial: usize,
    
    // ========================================
    // Message Sizes (bytes) - EXTRACTED, not hardcoded
    // ========================================
    
    /// Init phase: User → Signers (e.g., C0 commitment)
    pub init_bytes: usize,
    
    /// Round 1 per signer: Signer → User (nonces)
    pub r1_per_signer: usize,
    
    /// Round 1 total: all signers' contributions
    pub r1_total: usize,
    
    /// Round 2: User → Signers (challenge + proof if any)
    pub r2_bytes: usize,
    
    /// Round 3 per signer: Signer → User (partial sig)
    pub r3_per_signer: usize,
    
    /// Round 3 total: all partial signatures
    pub r3_total: usize,
    
    /// Final signature size
    pub sig_bytes: usize,
    
    /// Total communication (init + r1 + r2 + r3)
    pub total_bytes: usize,
    
    /// Proof size (0 for Snowblind which has no NIZK)
    pub proof_bytes: usize,
    
    // ========================================
    // Timing (extracted from std::time::Instant)
    // ========================================
    
    /// Total issuance time
    pub issuance_us: u64,
    
    /// Proof generation time (0 for Snowblind)
    pub proof_gen_us: u64,
    
    /// Proof verification time (signer-side, 0 for Snowblind)
    pub proof_ver_us: u64,
    
    /// Off-chain signature verification time
    pub verify_us: u64,
    
    // ========================================
    // Gas costs (optional, requires Anvil)
    // ========================================
    
    /// Contract deployment gas
    pub deploy_gas: u64,
    
    /// On-chain verification gas
    pub verify_gas: u64,
}

impl BenchmarkResult {
    /// Create a new result with scheme name and signer count
    pub fn new(scheme: &str, signers: usize) -> Self {
        Self {
            scheme: scheme.to_string(),
            signers,
            ..Default::default()
        }
    }
    
    /// Set timing from Duration
    pub fn set_issuance_time(&mut self, d: Duration) {
        self.issuance_us = d.as_micros() as u64;
    }
    
    pub fn set_proof_gen_time(&mut self, d: Duration) {
        self.proof_gen_us = d.as_micros() as u64;
    }
    
    pub fn set_proof_ver_time(&mut self, d: Duration) {
        self.proof_ver_us = d.as_micros() as u64;
    }
    
    pub fn set_verify_time(&mut self, d: Duration) {
        self.verify_us = d.as_micros() as u64;
    }
    
    /// Compute total bytes from components
    pub fn compute_total(&mut self) {
        self.total_bytes = self.init_bytes + self.r1_total + self.r2_bytes + self.r3_total;
    }
    
    /// CSV header
    pub fn csv_header() -> &'static str {
        "scheme,signers,trial,init_bytes,r1_per_signer,r1_total,r2_bytes,r3_per_signer,r3_total,sig_bytes,total_bytes,proof_bytes,issuance_us,proof_gen_us,proof_ver_us,verify_us,deploy_gas,verify_gas"
    }
    
    /// Convert to CSV row
    pub fn to_csv_row(&self) -> String {
        format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            self.scheme,
            self.signers,
            self.trial,
            self.init_bytes,
            self.r1_per_signer,
            self.r1_total,
            self.r2_bytes,
            self.r3_per_signer,
            self.r3_total,
            self.sig_bytes,
            self.total_bytes,
            self.proof_bytes,
            self.issuance_us,
            self.proof_gen_us,
            self.proof_ver_us,
            self.verify_us,
            self.deploy_gas,
            self.verify_gas
        )
    }
    
    /// Pretty print for debugging (minimal)
    pub fn summary(&self) -> String {
        format!(
            "{}(n={}) total={}B proof={}B issuance={}μs",
            self.scheme,
            self.signers,
            self.total_bytes,
            self.proof_bytes,
            self.issuance_us
        )
    }
}

/// Aggregate multiple trial results into one averaged result
pub fn aggregate_results(results: &[BenchmarkResult]) -> Option<BenchmarkResult> {
    if results.is_empty() {
        return None;
    }
    
    let n = results.len() as u64;
    let first = &results[0];
    
    Some(BenchmarkResult {
        scheme: first.scheme.clone(),
        signers: first.signers,
        trial: 0, // Averaged
        
        // Sizes are constant across trials
        init_bytes: first.init_bytes,
        r1_per_signer: first.r1_per_signer,
        r1_total: first.r1_total,
        r2_bytes: first.r2_bytes,
        r3_per_signer: first.r3_per_signer,
        r3_total: first.r3_total,
        sig_bytes: first.sig_bytes,
        total_bytes: first.total_bytes,
        proof_bytes: first.proof_bytes,
        
        // Times are averaged
        issuance_us: results.iter().map(|r| r.issuance_us).sum::<u64>() / n,
        proof_gen_us: results.iter().map(|r| r.proof_gen_us).sum::<u64>() / n,
        proof_ver_us: results.iter().map(|r| r.proof_ver_us).sum::<u64>() / n,
        verify_us: results.iter().map(|r| r.verify_us).sum::<u64>() / n,
        
        // Gas is averaged (should be constant actually)
        deploy_gas: results.iter().map(|r| r.deploy_gas).sum::<u64>() / n,
        verify_gas: results.iter().map(|r| r.verify_gas).sum::<u64>() / n,
    })
}
