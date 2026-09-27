//! End-to-end test for BJB BMuSig2 with Groth16 on-chain verification
//!
//! This test:
//! 1. Runs the BJB_BMuSig2 protocol to generate a blind multi-signature  
//! 2. Measures comprehensive message sizes at each round
//! 3. Reports timing and size metrics
//!
//! Message Size Summary (BJB uses Baby Jubjub, 32-byte points):
//! - Init (User→Signers): C = (C0, Cmsg) = 64 + 32 bytes
//! - Round1 (Signers→User): n × (R1 + R2) = n × 128 bytes (2 points per signer)
//! - Round2 (User→Signers): proof + public_inputs (b and c are part of the statement)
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
    let nonce_count: usize = if args.len() > 3 {
        args[3].parse().unwrap_or(2)
    } else {
        2
    };
    assert!(nonce_count == 2 || nonce_count == 4, "nonce_count must be 2 or 4");

    println!("Configuration: {} signers, {} trials, {} nonces", num_signers, trials, nonce_count);

    // Base path for circuit files - adjusted for eval crate location
    let base_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    
    let mut rng = test_rng();

    // 1. Setup - Initialize circuit
    println!("\n📋 Initializing Groth16 circuit ({}-nonce)...", nonce_count);
    if !nizk::is_initialized_for(nonce_count) {
        nizk::init_circuit_with_nonce_count(&base_path, nonce_count).expect("Failed to initialize circuit");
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
            .map(|_| BJBMuSig2Signer::new_with_nonce_count(&mut rng, nonce_count))
            .collect();
        let public_keys: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
        let x_agg = aggregate_public_keys(&public_keys);
        for signer in signers.iter_mut() {
            signer.set_key_agg_coeff(&public_keys);
        }
        let mut user = BJBMuSig2User::new(&mut rng);
        let ek = user.encryption_key();

        // Message & Witness
        let witness_data: Vec<BN254Fr> = vec![BN254Fr::from(12345u64)];
        let hasher = PoseidonHasher::new();
        let msg = hasher.hash(&witness_data);

        // 3. Issuance Phase
        let issuance_start = Instant::now();

        // Round 1: user commits C = (C0, Cmsg) BEFORE any signer reveals nonces
        let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);
        let all_nonces: Vec<Vec<_>> = signers.iter_mut()
            .map(|s| s.open_session(&mut rng, &c0, &cmsg))
            .collect();

        // Aggregate nonces per index
        let mut nonce_aggs: Vec<_> = Vec::with_capacity(nonce_count);
        for l in 0..nonce_count {
            let nonces_l: Vec<_> = all_nonces.iter().map(|n| n[l]).collect();
            nonce_aggs.push(aggregate_nonces(&nonces_l));
        }

        // Masked nonce coefficient b = H_non(X, R1..Rn, m) + gamma mod q
        let h_non = BJBMuSig2User::compute_nonce_coeff_generic(&x_agg, &nonce_aggs, &msg);
        let (b, kb_hint) = user.mask_nonce_coeff(&h_non);

        // Effective R calculation: R = Σ R_l * b^l
        let b_bjb = bn254_to_bjb(&b);
        let mut r_eff = EdwardsProjective::from(circ_to_ark(&nonce_aggs[0]));
        let mut b_pow = b_bjb;
        for l in 1..nonce_count {
            let r_proj = EdwardsProjective::from(circ_to_ark(&nonce_aggs[l]));
            let b_r = scalar_mul(&b_pow, &r_proj);
            r_eff = point_add(&r_eff, &b_r);
            b_pow *= b_bjb;
        }
        let r_eff_affine = to_affine(&r_eff);

        let (c, k_hint) = user.compute_blinded_challenge_with_hint(&x_agg, &r_eff_affine, &msg);

        // Proof Generation
        let nonce_agg_points: Vec<BJBPoint> = nonce_aggs.iter()
            .map(|r| BJBPoint::from_affine(r))
            .collect();

        let public_inputs = BJBPublicInputs {
            x: BJBPoint::from_affine(&x_agg),
            nonce_aggs: nonce_agg_points,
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
            kb_hint,
        };

        let prove_start = Instant::now();
        let (proof, _circuit_inputs, prove_metrics) = nizk::prove(&base_path, &public_inputs, &witness).expect("Prove failed");
        let _prove_time = prove_start.elapsed();
        total_proof_gen += prove_metrics.groth16_prove_time;
        last_prove_metrics = Some(prove_metrics);

        // Round 2: each signer checks the statement against its own view,
        // verifies the proof, and signs with (b, c) from the verified statement
        let mut partial_sigs: Vec<BJBFr> = Vec::with_capacity(num_signers);
        for signer in signers.iter_mut() {
            let verify_start = Instant::now();
            let s_i = signer.verify_and_sign(&public_inputs, &proof)
                .expect("Signer rejected the signing request");
            let verify_time = verify_start.elapsed();
            total_proof_ver += verify_time;
            last_verify_metrics = Some(VerifyMetrics { groth16_verify_time: verify_time });
            partial_sigs.push(s_i);
        }
        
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
