//! End-to-end test for BJB BMuSig2 with Groth16 on-chain verification
//!
//! This test:
//! 1. Runs the BJB_BMuSig2 protocol to generate a blind multi-signature  
//! 2. Measures comprehensive message sizes at each round
//! 3. Reports timing and size metrics
//!
//! Message Size Summary (BJB uses Baby Jubjub, 32-byte points):
//! - Init (User→Signers): C0 = 64 bytes (point: x,y each 32 bytes)
//! - Round1 (Signers→User): n × (R1 + R2) = n × 128 bytes (2 points per signer)
//! - Round2 (User→Signers): b + c + proof + public_inputs = 32 + 32 + 192 + 480 = 736 bytes
//! - Round3 (Signers→User): n × s_i = n × 32 bytes
//! - Signature: R' + s' = 64 + 32 = 96 bytes (uncompressed) or 64 bytes (R compressed)

use std::path::PathBuf;
use std::time::Instant;
use ark_std::test_rng;
use ark_ed_on_bn254::EdwardsProjective;

use bjb_bmusig2::protocol::{
    BJBFr, BN254Fr, bn254_to_bjb, circ_to_ark,
    BJBMuSig2Signer, BJBMuSig2User,
    aggregate_public_keys, aggregate_nonces,
    scalar_mul, point_add, to_affine,
};
use bjb_bmusig2::poseidon::PoseidonHasher;
use bjb_bmusig2::nizk::{self, BJBPoint, BJBPublicInputs, BJBWitness};

// ============================================================================
// Size Constants for BJB (Baby Jubjub on BN254)
// ============================================================================
// Baby Jubjub uses BN254's Fr (254-bit) for coordinates, fits in 32 bytes
const BJB_FIELD_ELEMENT_SIZE: usize = 32;           // BN254 Fr
const BJB_POINT_UNCOMPRESSED_SIZE: usize = 64;      // x + y coordinates
const BJB_SCALAR_SIZE: usize = 32;                  // BJB scalar field (251-bit)

// Groth16 proof size: 2×G1 + 1×G2 compressed = 2×32 + 64 = 128 bytes
const GROTH16_PROOF_SIZE: usize = 128;              // Actual ark-groth16 compressed size

// Suppress unused constant warnings (kept for documentation)
const _: usize = BJB_FIELD_ELEMENT_SIZE;
const _: usize = BJB_POINT_UNCOMPRESSED_SIZE;
const _: usize = BJB_SCALAR_SIZE;
const _: usize = GROTH16_PROOF_SIZE;

#[tokio::main]
async fn main() {
    println!("=== BMuSig2 (Scenario A: BJB + Groth16) Benchmark ===\n");

    // Parse arguments: [num_signers] [trials]
    let args: Vec<String> = std::env::args().collect();
    let num_signers = if args.len() > 1 {
        args[1].parse::<usize>().unwrap_or(10)
    } else {
        10
    };
    let trials = if args.len() > 2 {
        args[2].parse::<usize>().unwrap_or(1)
    } else {
        1
    };
    
    println!("Configuration: {} signers, {} trials", num_signers, trials);

    // Base path for circuit files - adjusted for eval crate location
    let base_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    
    let mut rng = test_rng();

    // 1. Setup - Initialize circuit
    println!("\n📋 Initializing Groth16 circuit...");
    if !nizk::is_initialized() {
        nizk::init_circuit(&base_path).expect("Failed to initialize circuit");
    }

    // ========================================================================
    // Message Size Computation (computed once, valid for all trials)
    // ========================================================================
    println!("\n📏 MESSAGE SIZE ANALYSIS (BJB + Groth16):");
    println!("   ----------------------------------------");
    
    // Init: User sends C0 (commitment point) to signers
    // In BJB, C0 = g^ρ is a Baby Jubjub point (64 bytes uncompressed)
    // This matches the paper: "User commits C = Enc(m, α, β)" at Init
    let init_c0_size = BJB_POINT_UNCOMPRESSED_SIZE;  // 64 bytes (x, y)
    println!("   Init (User→Signers):");
    println!("      C0 (commitment): {} bytes", init_c0_size);
    
    // Round 1: Each signer sends (R1_i, R2_i) nonces
    let round1_per_signer = 2 * BJB_POINT_UNCOMPRESSED_SIZE;  // 128 bytes
    let round1_total = num_signers * round1_per_signer;
    println!("   Round1 (Signers→User):");
    println!("      Per signer (R1, R2): {} bytes", round1_per_signer);
    println!("      Total (n={}): {} bytes", num_signers, round1_total);
    
    // Round 2: User sends (b, c, proof, public_inputs) to signers
    // C0 is already sent at Init, so public_inputs excludes C0
    // Public inputs WITHOUT C0: 13 elements (6 points - C0 + 3 scalars = 11 coords + 3 scalars - 2 for C0 = 13)
    let round2_b = BJB_SCALAR_SIZE;                            // 32 bytes
    let round2_c = BJB_SCALAR_SIZE;                            // 32 bytes
    let round2_proof = GROTH16_PROOF_SIZE;                     // 128 bytes
    let round2_pub_inputs_without_c0 = 13 * BJB_FIELD_ELEMENT_SIZE;  // 416 bytes (13 × 32)
    
    // C0 sent at Init, Round2 excludes C0
    let round2_size = round2_b + round2_c + round2_proof + round2_pub_inputs_without_c0;
    
    println!("   Round2 (User→Signers):");
    println!("      b (nonce coeff): {} bytes", round2_b);
    println!("      c (blinded challenge): {} bytes", round2_c);
    println!("      π (Groth16 proof): {} bytes", round2_proof);
    println!("      Public inputs (excl C0): {} bytes", round2_pub_inputs_without_c0);
    println!("      Total Round2: {} bytes", round2_size);
    
    // Round 3: Each signer sends partial signature s_i
    let round3_per_signer = BJB_SCALAR_SIZE;  // 32 bytes
    let round3_total = num_signers * round3_per_signer;
    println!("   Round3 (Signers→User):");
    println!("      Per signer (s_i): {} bytes", round3_per_signer);
    println!("      Total (n={}): {} bytes", num_signers, round3_total);
    
    // Final signature: (R', s')
    let signature_size = BJB_POINT_UNCOMPRESSED_SIZE + BJB_SCALAR_SIZE;  // 96 bytes
    println!("   Final Signature:");
    println!("      R' (point): {} bytes", BJB_POINT_UNCOMPRESSED_SIZE);
    println!("      s' (scalar): {} bytes", BJB_SCALAR_SIZE);
    println!("      Total: {} bytes", signature_size);
    
    // Total communication
    let total_communication = init_c0_size + round1_total + round2_size + round3_total;
    println!("   ----------------------------------------");
    println!("   TOTAL Communication: {} bytes", total_communication);
    println!("   ----------------------------------------\n");

    // ========================================================================
    // Protocol Execution (timing benchmarks)
    // ========================================================================
    let mut total_issuance = std::time::Duration::new(0, 0);
    let mut total_verify = std::time::Duration::new(0, 0);
    let mut total_proof_gen = std::time::Duration::new(0, 0);
    let mut total_proof_ver = std::time::Duration::new(0, 0);

    for i in 0..trials {
        if trials > 1 { println!("Trial {}/{}", i + 1, trials); }

        // 2. Key Generation
        let mut signers: Vec<BJBMuSig2Signer> = (0..num_signers)
            .map(|_| BJBMuSig2Signer::new(&mut rng))
            .collect();
        let public_keys: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
        let x_agg = aggregate_public_keys(&public_keys);
        let mut user = BJBMuSig2User::new(&mut rng);
        let ek = user.encryption_key();

        // 3. Issuance Phase
        let issuance_start = Instant::now();

        // Round 1: Signers generate nonces
        let nonces: Vec<_> = signers.iter_mut()
            .map(|s| s.generate_nonces(&mut rng))
            .collect();

        let r1s: Vec<_> = nonces.iter().map(|(r1, _)| *r1).collect();
        let r2s: Vec<_> = nonces.iter().map(|(_, r2)| *r2).collect();
        let r1_agg = aggregate_nonces(&r1s);
        let r2_agg = aggregate_nonces(&r2s);

        // Message & Witness
        let witness_data: Vec<BN254Fr> = vec![BN254Fr::from(12345u64)];
        let hasher = PoseidonHasher::new();
        let msg = hasher.hash(&witness_data);

        // User computations (Init: generates C0 internally)
        let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);
        let b = BJBMuSig2User::compute_nonce_coeff(&x_agg, &r1_agg, &r2_agg, &msg);
        
        // Effective R calculation for circuit input
        let b_bjb = bn254_to_bjb(&b);
        let r1_proj = EdwardsProjective::from(circ_to_ark(&r1_agg));
        let r2_proj = EdwardsProjective::from(circ_to_ark(&r2_agg));
        let b_r2 = scalar_mul(&b_bjb, &r2_proj);
        let r_eff = point_add(&r1_proj, &b_r2);
        let r_eff_affine = to_affine(&r_eff);
        
        let (c, k_hint) = user.compute_blinded_challenge_with_hint(&x_agg, &r_eff_affine, &msg);

        // Proof Generation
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
        let (proof, circuit_inputs) = nizk::prove(&base_path, &public_inputs, &witness).expect("Prove failed");
        let prove_time = prove_start.elapsed();
        total_proof_gen += prove_time;

        // Verify actual proof size on first trial
        if i == 0 {
            let proof_bytes = proof.to_bytes().unwrap();
            println!("📊 Actual Proof Size: {} bytes (expected: {})", proof_bytes.len(), GROTH16_PROOF_SIZE);
        }

        // Signer verification (part of issuance)
        let verify_start = Instant::now();
        let valid = nizk::verify(&circuit_inputs, &proof).expect("Verify failed");
        let verify_time = verify_start.elapsed();
        total_proof_ver += verify_time;
        assert!(valid);

        // Partial Signatures
        for signer in signers.iter_mut() {
            signer.set_key_agg_coeff(&public_keys);
        }
        let partial_sigs: Vec<BJBFr> = signers.iter().map(|s| s.partial_sign(&b, &c)).collect();
        
        // User Finalization
        let s_blinded = bjb_bmusig2::protocol::aggregate_signatures(&partial_sigs);
        let s = user.unblind_signature(&s_blinded);
        
        let issuance_time = issuance_start.elapsed();
        total_issuance += issuance_time;

        // 4. Verification Phase (The "Drop-in Replacement" part)
        let final_verify_start = Instant::now();
        
        // Reconstruct R'
        let alpha = user.get_alpha().unwrap();
        let beta = user.get_beta().unwrap();
        let alpha_bjb = bn254_to_bjb(&alpha);
        let beta_bjb = bn254_to_bjb(&beta);
        let alpha_g = scalar_mul(&alpha_bjb, &bjb_bmusig2::protocol::generator());
        let beta_x = scalar_mul(&beta_bjb, &EdwardsProjective::from(circ_to_ark(&x_agg)));
        let r_prime = point_add(&point_add(&r_eff, &alpha_g), &beta_x);
        let r_prime_affine = to_affine(&r_prime);

        let sig_valid = bjb_bmusig2::protocol::verify_signature(&x_agg, &r_prime_affine, &s, &msg);
        let final_verify_time = final_verify_start.elapsed();
        total_verify += final_verify_time;
        assert!(sig_valid);
    }

    // ========================================================================
    // Final Results Summary
    // ========================================================================
    println!("\n📊 TIMING RESULTS (BJB + Groth16) - Average over {} trials:", trials);
    println!("   ============================================");
    println!("   Issuance Time (Total): {:?}", total_issuance / trials as u32);
    println!("      └─ Proof Generation: {:?}", total_proof_gen / trials as u32);
    println!("      └─ Proof Verification: {:?}", total_proof_ver / trials as u32);
    println!("   Verification Time (off-chain): {:?}", total_verify / trials as u32);
    
    // Structured output for parsing
    println!("\n📈 STRUCTURED OUTPUT (for automated parsing):");
    println!("SIZE|bjb|{}|init|{}|r1_per|{}|r1_total|{}|r2|{}|r3_per|{}|r3_total|{}|sig|{}|total|{}",
             num_signers,
             init_c0_size,
             round1_per_signer,
             round1_total,
             round2_size,
             round3_per_signer,
             round3_total,
             signature_size,
             total_communication);
    println!("TIME|bjb|{}|issuance_ms|{}|proof_gen_ms|{}|proof_ver_ms|{}|verify_ms|{}",
             num_signers,
             (total_issuance / trials as u32).as_millis(),
             (total_proof_gen / trials as u32).as_millis(),
             (total_proof_ver / trials as u32).as_millis(),
             (total_verify / trials as u32).as_millis());
    
    println!("\n✅ BJB BMuSig2 benchmark complete!");
}
