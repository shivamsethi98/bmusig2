//! Scheme adapters for benchmarking
//! 
//! This module provides unified interfaces for running both BJB_BMuSig2 and Snowblind schemes.

pub mod bjb_adapter;
pub mod snowblind_adapter;

use std::time::Duration;

/// Signature output from a scheme
#[derive(Debug, Clone)]
pub struct SignatureOutput {
    /// Raw signature bytes
    pub signature: Vec<u8>,
    
    /// Components for on-chain verification (scheme-specific)
    pub verify_data: VerifyData,
}

/// Data needed for on-chain verification
#[derive(Debug, Clone)]
pub enum VerifyData {
    /// BMuSig2: aggregated pubkey, nonce, signature scalar, challenge
    BMuSig2 {
        agg_pk_x: [u8; 32],
        agg_pk_y: [u8; 32],
        agg_nonce_x: [u8; 32],
        agg_nonce_y: [u8; 32],
        s: [u8; 32],
        challenge: [u8; 32],
    },
    /// Snowblind: array of pubkeys, aggregated values
    Snowblind {
        pubkey_xs: Vec<[u8; 32]>,
        pubkey_ys: Vec<[u8; 32]>,
        r_x: [u8; 32],
        r_y: [u8; 32],
        z: [u8; 32],
        c: [u8; 32],
    },
}

/// Trait for schemes that can be benchmarked
pub trait EvaluatedScheme: Send + Sync {
    /// Get the scheme name
    fn name(&self) -> &'static str;
    
    /// Initialize the scheme (e.g., load circuits, generate keys)
    fn setup(&mut self, num_signers: usize) -> anyhow::Result<()>;
    
    /// Run the full issuance protocol and return signature
    fn issue(&mut self, message: &[u8]) -> anyhow::Result<SignatureOutput>;
    
    /// Verify a signature off-chain (Rust-native)
    fn verify_offchain(&self, message: &[u8], signature: &SignatureOutput) -> anyhow::Result<bool>;
    
    /// Get verification data for on-chain gas measurement
    fn get_verify_data(&self, signature: &SignatureOutput) -> VerifyData;
}

/// Timing breakdown for detailed analysis
#[derive(Debug, Clone, Default)]
pub struct TimingBreakdown {
    pub setup_time: Duration,
    pub user_init_time: Duration,
    pub signer_nonce_time: Duration,
    pub proof_generation_time: Duration,
    pub signer_partial_sig_time: Duration,
    pub aggregation_time: Duration,
    pub total_time: Duration,
}
