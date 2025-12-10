//! BJB (Baby Jubjub + Groth16) benchmark runner
//!
//! Runs the BJB_BMuSig2 protocol and extracts actual sizes from serialization.

use std::path::PathBuf;
use std::time::Instant;
use ark_std::test_rng;
use ark_ed_on_bn254::EdwardsProjective;
use ark_serialize::CanonicalSerialize;

use bjb_bmusig2::protocol::{
    BJBFr, BN254Fr, bn254_to_bjb, circ_to_ark,
    BJBMuSig2Signer, BJBMuSig2User,
    aggregate_public_keys, aggregate_nonces,
    scalar_mul, point_add, to_affine,
};
use bjb_bmusig2::poseidon::PoseidonHasher;
use bjb_bmusig2::nizk::{self, BJBPoint, BJBPublicInputs, BJBWitness};

use crate::results::BenchmarkResult;

/// Run BJB benchmark and return result with actual measured sizes
/// Note: BJB circuit loading requires tokio runtime
pub fn run_benchmark(num_signers: usize) -> Result<BenchmarkResult, String> {
    // BJB's circuit loading uses async file operations internally
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(run_benchmark_inner(num_signers))
}

async fn run_benchmark_inner(num_signers: usize) -> Result<BenchmarkResult, String> {
    let mut result = BenchmarkResult::new("bjb", num_signers);
    
    // Base path for circuit files
    let base_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let mut rng = test_rng();

    // Initialize circuit (one-time cost, not included in benchmark)
    if !nizk::is_initialized() {
        nizk::init_circuit(&base_path).map_err(|e| format!("Circuit init failed: {:?}", e))?;
    }

    // Key Generation (setup, not timed)
    let mut signers: Vec<BJBMuSig2Signer> = (0..num_signers)
        .map(|_| BJBMuSig2Signer::new(&mut rng))
        .collect();
    let public_keys: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
    let x_agg = aggregate_public_keys(&public_keys);
    let mut user = BJBMuSig2User::new(&mut rng);
    let ek = user.encryption_key();

    // ========== ISSUANCE PHASE (timed) ==========
    let issuance_start = Instant::now();

    // Round 1: Signers generate nonces
    let nonces: Vec<_> = signers.iter_mut()
        .map(|s| s.generate_nonces(&mut rng))
        .collect();
    let r1s: Vec<_> = nonces.iter().map(|(r1, _)| *r1).collect();
    let r2s: Vec<_> = nonces.iter().map(|(_, r2)| *r2).collect();
    let r1_agg = aggregate_nonces(&r1s);
    let r2_agg = aggregate_nonces(&r2s);

    // Message
    let witness_data: Vec<BN254Fr> = vec![BN254Fr::from(12345u64)];
    let hasher = PoseidonHasher::new();
    let msg = hasher.hash(&witness_data);

    // User: Init (generates C0)
    let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);
    let b = BJBMuSig2User::compute_nonce_coeff(&x_agg, &r1_agg, &r2_agg, &msg);
    
    // Effective R calculation
    let b_bjb = bn254_to_bjb(&b);
    let r1_proj = EdwardsProjective::from(circ_to_ark(&r1_agg));
    let r2_proj = EdwardsProjective::from(circ_to_ark(&r2_agg));
    let b_r2 = scalar_mul(&b_bjb, &r2_proj);
    let r_eff = point_add(&r1_proj, &b_r2);
    let r_eff_affine = to_affine(&r_eff);
    
    let (c, k_hint) = user.compute_blinded_challenge_with_hint(&x_agg, &r_eff_affine, &msg);

    // Proof Generation (timed separately)
    let public_inputs = BJBPublicInputs {
        x: BJBPoint::from_affine(&x_agg),
        r1: BJBPoint::from_affine(&r1_agg),
        r2: BJBPoint::from_affine(&r2_agg),
        r: BJBPoint::from_affine(&r_eff_affine),
        b,
        c,
        cmsg,
        c0: BJBPoint::from_affine(&c0),
        ek: BJBPoint::from_affine(&ek),
    };

    let rho = user.get_rho().expect("rho set");
    let rho_bn254 = bjb_bmusig2::protocol::bjb_to_bn254(&rho);
    let witness = BJBWitness {
        rho: rho_bn254,
        witness: witness_data,
        k_hint,
    };

    let prove_start = Instant::now();
    let (proof, circuit_inputs) = nizk::prove(&base_path, &public_inputs, &witness)
        .map_err(|e| format!("Prove failed: {:?}", e))?;
    let prove_time = prove_start.elapsed();

    // Signer verification of proof
    let verify_start = Instant::now();
    let valid = nizk::verify(&circuit_inputs, &proof)
        .map_err(|e| format!("Verify failed: {:?}", e))?;
    let proof_ver_time = verify_start.elapsed();
    if !valid {
        return Err("Proof verification failed".to_string());
    }

    // Partial Signatures
    for signer in signers.iter_mut() {
        signer.set_key_agg_coeff(&public_keys);
    }
    let partial_sigs: Vec<BJBFr> = signers.iter().map(|s| s.partial_sign(&b, &c)).collect();
    
    // User Finalization
    let s_blinded = bjb_bmusig2::protocol::aggregate_signatures(&partial_sigs);
    let _s = user.unblind_signature(&s_blinded);
    
    let issuance_time = issuance_start.elapsed();

    // ========== EXTRACT ACTUAL SIZES ==========
    
    // Init: C0 point (serialize to get actual size)
    let mut c0_bytes = Vec::new();
    c0.serialize_uncompressed(&mut c0_bytes).unwrap();
    result.init_bytes = c0_bytes.len();
    
    // Round 1: Each signer sends (R1_i, R2_i) - two points
    let mut r1_sample = Vec::new();
    r1s[0].serialize_uncompressed(&mut r1_sample).unwrap();
    result.r1_per_signer = r1_sample.len() * 2;  // Two nonces per signer
    result.r1_total = result.r1_per_signer * num_signers;
    
    // Round 2: b + c + proof + public_inputs
    let proof_bytes = proof.to_bytes().map_err(|e| format!("Serialize proof: {:?}", e))?;
    result.proof_bytes = proof_bytes.len();
    
    let mut scalar_bytes = Vec::new();
    b.serialize_compressed(&mut scalar_bytes).unwrap();
    let scalar_size = scalar_bytes.len();
    
    // Public inputs: serialize one to get size, multiply by count
    // BJB has 6 points (X, R1, R2, R, C0, EK) + 3 scalars (b, c, cmsg)
    // But C0 sent at init, so 5 points + 3 scalars
    let mut point_bytes = Vec::new();
    x_agg.serialize_uncompressed(&mut point_bytes).unwrap();
    let point_size = point_bytes.len();
    
    // 5 points + 3 scalars (excluding C0)
    let pub_inputs_size = 5 * point_size + 3 * scalar_size;
    result.r2_bytes = 2 * scalar_size + proof_bytes.len() + pub_inputs_size;  // b + c + proof + pub_inputs
    
    // Round 3: Each signer sends partial sig s_i (scalar)
    result.r3_per_signer = scalar_size;
    result.r3_total = result.r3_per_signer * num_signers;
    
    // Final signature: R' point + s' scalar
    result.sig_bytes = point_size + scalar_size;
    
    // Compute total
    result.compute_total();
    
    // ========== TIMING ==========
    result.set_issuance_time(issuance_time);
    result.set_proof_gen_time(prove_time);
    result.set_proof_ver_time(proof_ver_time);
    
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_bjb_benchmark() {
        let result = run_benchmark(3).expect("Benchmark should succeed");
        assert!(result.proof_bytes > 0, "Proof should have non-zero size");
        assert!(result.total_bytes > 0, "Total should be computed");
        println!("{}", result.summary());
    }
}
