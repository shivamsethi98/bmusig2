//! Spartan (secp256k1 + Spartan NIZK) benchmark runner
//!
//! Runs the BMuSig2-Spartan protocol and extracts actual sizes from serialization.

use std::time::Instant;
use ark_secp256k1::{Affine, Fr};
use ark_ff::UniformRand;
use rand::rngs::OsRng;

use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use bmusig_spartan::{BMuSig2Signer, BMuSig2User, init_circuit, is_initialized};

use crate::results::BenchmarkResult;

/// Create a set of signers with random keys
fn create_signer_set(n: usize) -> (Vec<BMuSig2Signer>, Vec<Affine>) {
    let mut rng = OsRng;
    let signers: Vec<BMuSig2Signer> = (0..n)
        .map(|_| BMuSig2Signer::new(Fr::rand(&mut rng)))
        .collect();
    let pks: Vec<Affine> = signers.iter().map(|s| s.public_key).collect();
    (signers, pks)
}

/// Run Spartan benchmark and return result with actual measured sizes
pub fn run_benchmark(num_signers: usize) -> Result<BenchmarkResult, String> {
    let mut result = BenchmarkResult::new("spartan", num_signers);
    
    // Get workspace root for circuit files
    let workspace_root = std::env::current_dir()
        .map_err(|e| e.to_string())?
        .to_string_lossy()
        .to_string();
    
    // Initialize circuit (one-time cost, not included in benchmark)
    if !is_initialized() {
        init_circuit(&workspace_root).map_err(|e| format!("Circuit init failed: {}", e))?;
    }
    
    // Create signers (setup, not timed)
    let (mut signers, pubkeys) = create_signer_set(num_signers);
    for signer in &mut signers {
        signer.set_key_agg_coef(&pubkeys);
    }
    
    let message = b"Benchmark message for Spartan";
    let mut user = BMuSig2User::with_workspace(pubkeys.clone(), message.to_vec(), workspace_root);
    
    // ========== ISSUANCE PHASE (timed) ==========
    let issuance_start = Instant::now();
    let mut responses: Vec<ProtocolMessage> = Vec::new();
    
    // Step 1: User Init
    let user_msg = user.next_step(&responses).map_err(|e| e)?;
    let init_msg = user_msg.ok_or_else(|| "Expected Init message".to_string())?;
    
    // Extract init size
    let init_bytes = if let ProtocolMessage::Init(commitment) = &init_msg {
        commitment.len()
    } else { 0 };
    
    // Step 2: Signers respond with nonces
    responses.clear();
    for signer in signers.iter_mut() {
        let response = signer.handle_step(&init_msg).map_err(|e| e)?;
        responses.push(response);
    }
    
    // Extract R1 size from first signer response
    let r1_per_signer = if let Some(ProtocolMessage::Round1(nonces)) = responses.first() {
        nonces.len()
    } else { 0 };
    
    // Step 3: User computes challenge + NIZK proof
    let proof_start = Instant::now();
    let user_msg = user.next_step(&responses).map_err(|e| e)?;
    let challenge_msg = user_msg.ok_or_else(|| "Expected challenge message".to_string())?;
    let proof_time = proof_start.elapsed();
    
    // Extract R2 (challenge + proof) size
    let (r2_bytes, proof_bytes) = if let ProtocolMessage::Round1(payload) = &challenge_msg {
        // R2 contains: c (32) + b (32) + pub_inputs + proof
        // Proof is the variable part - estimate by subtracting fixed overhead
        // Fixed: c(32) + b(32) + length_prefix(4) + pub_inputs (5 points × 64 + 3 scalars × 32 = 416)
        let fixed_overhead = 32 + 32 + 4 + 416;
        let proof_size = payload.len().saturating_sub(fixed_overhead);
        (payload.len(), proof_size)
    } else { (0, 0) };
    
    // Step 4: Signers verify proof + generate partial signatures
    let verify_start = Instant::now();
    responses.clear();
    for signer in signers.iter_mut() {
        let response = signer.handle_step(&challenge_msg).map_err(|e| e)?;
        responses.push(response);
    }
    let proof_ver_time = verify_start.elapsed();
    
    // Extract R3 size (partial signature)
    let r3_per_signer = if let Some(ProtocolMessage::Round2(partial_sig)) = responses.first() {
        partial_sig.len()
    } else { 0 };
    
    // Step 5: User finalizes
    let _ = user.next_step(&responses).map_err(|e| e)?;
    let signature = user.finalize().map_err(|e| e)?;
    
    let issuance_time = issuance_start.elapsed();
    
    // ========== POPULATE RESULT ==========
    result.init_bytes = init_bytes;
    result.r1_per_signer = r1_per_signer;
    result.r1_total = r1_per_signer * num_signers;
    result.r2_bytes = r2_bytes;
    result.r3_per_signer = r3_per_signer;
    result.r3_total = r3_per_signer * num_signers;
    result.sig_bytes = signature.len();
    result.proof_bytes = proof_bytes;
    result.compute_total();
    
    result.set_issuance_time(issuance_time);
    result.set_proof_gen_time(proof_time);
    result.set_proof_ver_time(proof_ver_time);
    
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_spartan_benchmark() {
        let result = run_benchmark(3).expect("Benchmark should succeed");
        assert!(result.proof_bytes > 0, "Proof should have non-zero size");
        assert!(result.total_bytes > 0, "Total should be computed");
        println!("{}", result.summary());
    }
}
