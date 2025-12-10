//! Evaluation Framework for Blind Signature Schemes
//! 
//! Benchmarking for:
//! - BJB_BMuSig2 (Baby Jubjub + Groth16)  
//! - Spartan BMuSig2 (secp256k1 + Spartan NIZK)
//! - Snowblind (secp256k1 polynomial blinding)

pub mod results;
pub mod bench_bjb;
pub mod bench_spartan;
pub mod bench_snowblind;

pub use results::{BenchmarkResult, aggregate_results};
