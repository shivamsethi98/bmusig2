//! Evaluation Framework for Blind Signature Schemes
//! 
//! This crate provides benchmarking and evaluation tools for comparing:
//! - BJB_BMuSig2 (Baby Jubjub + Groth16)  
//! - BM_SB/Snowblind (secp256k1 polynomial blinding)
//!
//! Metrics measured:
//! - E2E issuance time (protocol execution)
//! - Off-chain signature verification time
//! - On-chain gas costs (via real Anvil transactions)

pub mod config;
pub mod schemes;
pub mod onchain;
pub mod runner;
pub mod output;

pub use config::BenchmarkConfig;
pub use runner::BenchmarkRunner;
