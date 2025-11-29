/// Mock ZK Proof for benchmarking purposes (Phase 2)
/// This will be replaced with Spartan proofs in Phase 3

use std::thread;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct MockProof {
    pub data: Vec<u8>,
}

impl MockProof {
    /// Simulate proof generation with a given delay in milliseconds
    pub fn prove(delay_ms: u64) -> Self {
        // Simulate proving time
        thread::sleep(Duration::from_millis(delay_ms));
        MockProof {
            data: vec![0u8; 256], // Dummy proof data
        }
    }

    /// Simulate proof verification (always returns true for mock)
    pub fn verify(&self) -> bool {
        true
    }
}
