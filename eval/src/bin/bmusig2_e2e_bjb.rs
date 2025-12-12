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
use bjb_bmusig2::nizk::{self, BJBPoint, BJBPublicInputs, BJBWitness, ProveMetrics, VerifyMetrics};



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
    // Protocol Execution (timing benchmarks)
    // ========================================================================
    let mut total_issuance = std::time::Duration::new(0, 0);
    let mut total_verify = std::time::Duration::new(0, 0);
    let mut total_proof_gen = std::time::Duration::new(0, 0);
    let mut total_proof_ver = std::time::Duration::new(0, 0);
    let mut last_prove_metrics: Option<ProveMetrics> = None;
    let mut last_verify_metrics: Option<VerifyMetrics> = None;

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
        let (proof, circuit_inputs, prove_metrics) = nizk::prove(&base_path, &public_inputs, &witness).expect("Prove failed");
        let _prove_time = prove_start.elapsed();
        total_proof_gen += prove_metrics.groth16_prove_time;
        last_prove_metrics = Some(prove_metrics);


        // Signer verification - each signer verifies independently (part of issuance)
        // This is correct protocol behavior: user sends proof to all signers, each verifies
        for signer in signers.iter_mut() {
            signer.set_key_agg_coeff(&public_keys);
            
            let (valid, verify_metrics) = nizk::verify(&circuit_inputs, &proof).expect("Verify failed");
            total_proof_ver += verify_metrics.groth16_verify_time;
            last_verify_metrics = Some(verify_metrics);
            assert!(valid, "Signer proof verification failed");
        }

        // Partial Signatures - signers sign after verifying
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
    println!("      └─ Proof Verification(by all signers): {:?}", total_proof_ver / trials as u32);
    println!("   Verification Time (off-chain): {:?}", total_verify / trials as u32);

    // Print detailed metrics from last trial
    if let Some(metrics) = last_prove_metrics {
        println!("\n📋 DETAILED PROVE METRICS (last trial):");
        println!("   Circuit Load Time:     {:?}", metrics.circuit_load_time);
        println!("   Input Build Time:      {:?}", metrics.input_build_time);
        println!("   Key Generation Time:   {:?}", metrics.key_gen_time);
        println!("   Witness Gen Time:      {:?}", metrics.witness_gen_time);
        println!("   Constraint Check Time: {:?}", metrics.constraint_check_time);
        println!("   Groth16 Prove (ONLY):  {:?}", metrics.groth16_prove_time);
        println!("   Post-Verify Time:      {:?}", metrics.verify_time);
        println!("   Num Constraints:       {}", metrics.num_constraints);
        println!("   Num Public Inputs:     {}", metrics.num_public_inputs);
    }

    if let Some(metrics) = last_verify_metrics {
        println!("\n📋 DETAILED VERIFY METRICS (last trial):");
        println!("   Groth16 Verify (ONLY): {:?}", metrics.groth16_verify_time);
    }



    println!("TIME|bjb|{}|issuance_ms|{}|proof_gen_ms|{}|proof_ver_ms|{}|verify_ms|{}",
             num_signers,
             (total_issuance / trials as u32).as_millis(),
             (total_proof_gen / trials as u32).as_millis(),
             (total_proof_ver / trials as u32).as_millis(),
             (total_verify / trials as u32).as_millis());
    
    println!("\n✅ BJB BMuSig2 benchmark complete!");
}
