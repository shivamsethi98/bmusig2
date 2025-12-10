//! Snowblind (BM_SB) benchmark runner
//!
//! Runs the Snowblind protocol and extracts actual sizes from serialization.
//! Snowblind has NO NIZK proof - uses polynomial blinding instead.

use std::time::Instant;
use ark_secp256k1::{Affine, Fr};
use ark_ff::UniformRand;
use rand::rngs::OsRng;

use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use bm_sb::protocol::{BMSBSigner, BMSBUser};

use crate::results::BenchmarkResult;

/// Create a set of signers with random keys
fn create_signer_set(n: usize) -> (Vec<BMSBSigner>, Vec<Affine>) {
    let mut rng = OsRng;
    let signers: Vec<BMSBSigner> = (0..n)
        .map(|i| BMSBSigner::new_with_index(Fr::rand(&mut rng), i))
        .collect();
    let pks: Vec<Affine> = signers.iter().map(|s| s.public_key).collect();
    (signers, pks)
}

/// Run Snowblind benchmark and return result with actual measured sizes
pub fn run_benchmark(num_signers: usize) -> Result<BenchmarkResult, String> {
    let mut result = BenchmarkResult::new("snowblind", num_signers);
    
    let message = b"Benchmark message for Snowblind";
    
    // Create signers (setup, not timed)
    let (mut signers, pubkeys) = create_signer_set(num_signers);
    let mut user = BMSBUser::new(pubkeys.clone(), message.to_vec());
    
    // ========== ISSUANCE PHASE (timed) ==========
    let issuance_start = Instant::now();
    let mut responses: Vec<ProtocolMessage> = Vec::new();
    
    // Track message sizes
    let mut r1_signer_bytes = 0;  // Signer's Round1: A_i, B_i, com_i
    let mut r1_user_bytes = 0;    // User's Round1: challenges + all (B_j, com_j)
    let mut r2_user_bytes = 0;    // User's Round2: all {b_j, y_j}, agg_y
    let mut r3_bytes = 0;         // Round3: z_i partial sigs
    
    // Snowblind has no Init phase - starts with signer commitments
    // Protocol loop
    loop {
        let user_msg = user.next_step(&responses).map_err(|e| e)?;
        if user_msg.is_none() {
            break;
        }
        let request = user_msg.unwrap();
        
        // Track user message sizes
        match &request {
            ProtocolMessage::Init(data) => {
                // Snowblind shouldn't have Init, but just in case
                result.init_bytes = data.len();
            }
            ProtocolMessage::Round1(data) => {
                // User's Round1: challenges to signers
                r1_user_bytes = data.len();
            }
            ProtocolMessage::Round2(data) => {
                // User's Round2: all (b_j, y_j) + agg_y
                r2_user_bytes = data.len();
            }
            _ => {}
        }
        
        responses.clear();
        for signer in signers.iter_mut() {
            let response = signer.handle_step(&request).map_err(|e| e)?;
            
            // Track signer response sizes (use first signer as representative)
            if responses.is_empty() {
                match &response {
                    ProtocolMessage::Round1(data) => {
                        // Signer's Round1: A_i, B_i, com_i
                        r1_signer_bytes = data.len();
                    }
                    ProtocolMessage::Round2(_) => {
                        // Signer's Round2: b_i, y_i (not tracked separately)
                    }
                    ProtocolMessage::Round3(data) => {
                        // Signer's Round3: z_i partial sig
                        r3_bytes = data.len();
                    }
                    _ => {}
                }
            }
            responses.push(response);
        }
    }
    
    let signature = user.finalize().map_err(|e| e)?;
    let issuance_time = issuance_start.elapsed();
    
    // ========== POPULATE RESULT ==========
    // Snowblind has no Init phase
    result.init_bytes = 0;
    
    // R1: Signer → User (commitments)
    result.r1_per_signer = r1_signer_bytes;
    result.r1_total = r1_signer_bytes * num_signers;
    
    // R2: In Snowblind's 5-move protocol:
    // - User sends challenges (r1_user_bytes)
    // - Signers respond with openings (r2_signer_bytes)
    // - User sends aggregated data (r2_user_bytes)
    // We consolidate into r2_bytes as the largest user→signer message
    result.r2_bytes = r1_user_bytes.max(r2_user_bytes);
    
    // R3: Partial signatures
    result.r3_per_signer = r3_bytes;
    result.r3_total = r3_bytes * num_signers;
    
    // Final signature
    result.sig_bytes = signature.len();
    
    // Snowblind has NO NIZK proof
    result.proof_bytes = 0;
    
    result.compute_total();
    result.set_issuance_time(issuance_time);
    
    // Snowblind doesn't have separate proof gen/ver times
    // but verification is O(n) on-chain
    
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_snowblind_benchmark() {
        let result = run_benchmark(3).expect("Benchmark should succeed");
        assert_eq!(result.proof_bytes, 0, "Snowblind should have no proof");
        assert!(result.total_bytes > 0, "Total should be computed");
        assert!(result.sig_bytes > 0, "Signature should have size");
        println!("{}", result.summary());
    }
}
