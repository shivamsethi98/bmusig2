//! End-to-end test for BJB BMuSig2 with Groth16 on-chain verification
//!
//! This test:
//! 1. Runs the BJB_BMuSig2 protocol to generate a blind multi-signature  
//! 2. Measures comprehensive message sizes at each round
//! 3. Reports timing and size metrics
//!
//! Message Size Summary (BJB uses Baby Jubjub, 32-byte points):
//! - Init (User→Signers): C = C0 + Cmsg = 64 + 32 = 96 bytes (sent before any nonce)
//! - Round1 (Signers→User): n × (R1..R_nu) = n × 64·nu bytes (nu points per signer)
//! - Round2 (User→Signers): b + c + R_1..R_nu + proof = 32 + 32 + 64·nu + proof bytes
//!   (no public inputs: every signer rebuilds the statement itself)
//! - Round3 (Signers→User): n × s_i = n × 32 bytes
//! - Signature: R' + s' = 64 + 32 = 96 bytes (uncompressed) or 64 bytes (R compressed)

use std::path::PathBuf;
use std::time::Instant;
use ark_std::test_rng;

use bjb_bmusig2::protocol::{
    BJBFr, BN254Fr,
    BJBMuSig2Signer, BJBMuSig2User,
    aggregate_public_keys, aggregate_nonces, setup_encryption_key,
};
use bjb_bmusig2::poseidon::PoseidonHasher;
use bjb_bmusig2::nizk::{self, ProveMetrics, VerifyMetrics};



#[tokio::main]
async fn main() {
    println!("=== BMuSig2 (Scenario A: BJB + Groth16) Benchmark ===\n");

    // Parse arguments: [num_signers] [trials] [nonces]   (nonces: 4 (default) or 2)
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
        args[3].parse().unwrap_or(4)
    } else {
        4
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
    let mut total_circuit_load = std::time::Duration::new(0, 0);
    let mut last_prove_metrics: Option<ProveMetrics> = None;
    let mut last_verify_metrics: Option<VerifyMetrics> = None;

    for i in 0..trials {
        if trials > 1 { println!("Trial {}/{}", i + 1, trials); }

        // 2. Setup and Key Generation
        // ek is a system parameter (hash-to-curve; nobody holds dk).
        let ek = setup_encryption_key();
        let mut signers: Vec<BJBMuSig2Signer> = (0..num_signers)
            .map(|_| BJBMuSig2Signer::new_with_nonce_count(&mut rng, nonce_count))
            .collect();
        let public_keys: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
        for signer in signers.iter_mut() {
            // every signer derives X from the key set itself and knows ek
            signer.set_key_agg_coeff(&public_keys);
            signer.set_encryption_key(&ek);
        }
        let x_agg = aggregate_public_keys(&public_keys);
        let mut user = BJBMuSig2User::new_with_nonce_count(&ek, nonce_count);

        // Message & Witness
        let witness_data: Vec<BN254Fr> = vec![BN254Fr::from(12345u64)];
        let hasher = PoseidonHasher::new();
        let msg = hasher.hash(&witness_data);

        // 3. Issuance Phase
        let issuance_start = Instant::now();

        // Round 1 (user -> signers): commitment C = (C0, Cmsg), sent BEFORE any
        // nonce exists.  C = Enc(m, alpha_1..alpha_nu, beta)  [KEM: the blinding
        // factors are derived from rho*ek]
        let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);

        // Round 1 (signers -> user): each signer stores C, then generates nonces
        let all_nonces: Vec<Vec<_>> = signers.iter_mut()
            .map(|s| s.sign1(&mut rng, &c0, &cmsg).expect("Sign_1 failed"))
            .collect();

        // Aggregate nonces per index
        let mut nonce_aggs: Vec<_> = Vec::with_capacity(nonce_count);
        for l in 0..nonce_count {
            let nonces_l: Vec<_> = all_nonces.iter().map(|n| n[l]).collect();
            nonce_aggs.push(aggregate_nonces(&nonces_l));
        }

        // Round 2 (user):
        //   R'_1 = R_1 + alpha_1 G + beta X,  R'_t = R_t + alpha_t G
        //   b = H_non(X, R'_1..R'_nu, m),  R = sum b^(t-1) R_t,  R' = sum b^(t-1) R'_t
        //   c = H_sig(R', X, m) + beta
        let round2 = user.compute_challenge(&x_agg, &nonce_aggs, &msg);
        let b = round2.b;
        let c = round2.c;

        // Proof Generation
        let (public_inputs, witness) = user.prepare_proof_inputs_generic(
            &x_agg, &nonce_aggs, &b, &c, &cmsg, &c0, &witness_data);

        let prove_start = Instant::now();
        let (proof, circuit_inputs, prove_metrics) = nizk::prove(&base_path, &public_inputs, &witness).expect("Prove failed");
        let _prove_time = prove_start.elapsed();
        // Proof generation = witness generation + Groth16 proving, the same
        // span the Spartan benchmark reports. The circuit load is part of
        // issuance but not of proof generation.
        let trial_proof_gen = prove_metrics.witness_gen_time
            + prove_metrics.constraint_check_time
            + prove_metrics.groth16_prove_time;
        total_proof_gen += trial_proof_gen;
        total_circuit_load += prove_metrics.circuit_load_time;
        let trial_circuit_load = prove_metrics.circuit_load_time;
        last_prove_metrics = Some(prove_metrics);
        // Rust public-input order must equal the circuit's public-signal order
        assert_eq!(circuit_inputs, public_inputs.to_vec(), "public input order mismatch");

        // Round 2 (signers): the user sends only (R_1..R_nu, b, c, proof). Each
        // signer rebuilds the statement from its own X, ek and the C it stored
        // in round 1, verifies the proof against THAT statement and only then
        // signs. The session (nonces) is consumed by this call.
        let mut partial_sigs: Vec<BJBFr> = Vec::with_capacity(num_signers);
        for signer in signers.iter_mut() {
            let s_i = signer.sign2(&nonce_aggs, &b, &c, |statement| {
                let (valid, verify_metrics) =
                    nizk::verify_with_nonce_count(&statement.to_vec(), &proof, nonce_count)
                        .map_err(|e| e.to_string())?;
                total_proof_ver += verify_metrics.groth16_verify_time;
                last_verify_metrics = Some(verify_metrics);
                Ok(valid)
            }).expect("Signer rejected the signing request");
            partial_sigs.push(s_i);
        }

        // User Finalization: check g^s = R * X^c, then unblind
        let s_blinded = bjb_bmusig2::protocol::aggregate_signatures(&partial_sigs);
        let s = user.check_and_unblind(&x_agg, &round2, &s_blinded)
            .expect("aggregate partial signature check failed");

        let issuance_time = issuance_start.elapsed();
        total_issuance += issuance_time;
        println!("TRIAL|bjb|{}|{}|issuance_ms|{}|circuit_load_ms|{}|proof_gen_ms|{}",
                 num_signers, i + 1, issuance_time.as_millis(),
                 trial_circuit_load.as_millis(), trial_proof_gen.as_millis());

        // 4. Verification Phase (The "Drop-in Replacement" part)
        let final_verify_start = Instant::now();
        
        // Final signature sigma = (R', s')
        let r_prime_affine = round2.r_prime;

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
    println!("      └─ Circuit Load (user): {:?}", total_circuit_load / trials as u32);
    println!("      └─ Proof Generation (witness + prove): {:?}", total_proof_gen / trials as u32);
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
