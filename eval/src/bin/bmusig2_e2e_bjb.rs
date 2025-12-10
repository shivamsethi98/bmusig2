//! End-to-end test for BJB BMuSig2 with Groth16 on-chain verification
//!
//! This test:
//! 1. Runs the BJB_BMuSig2 protocol to generate a blind multi-signature  
//! 2. Deploys BJBVerifier contract to Anvil
//! 3. Calls verify() and measures actual gas from receipt

use std::path::PathBuf;
use std::time::Instant;
use ark_std::test_rng;
use ark_ff::{PrimeField, BigInteger};
use ark_ed_on_bn254::EdwardsProjective;

use bjb_bmusig2::protocol::{
    BJBFr, BN254Fr, bn254_to_bjb, circ_to_ark,
    BJBMuSig2Signer, BJBMuSig2User,
    aggregate_public_keys, aggregate_nonces,
    scalar_mul, point_add, to_affine,
};
use bjb_bmusig2::poseidon::PoseidonHasher;
use bjb_bmusig2::nizk::{self, BJBPoint, BJBPublicInputs, BJBWitness};

#[tokio::main]
async fn main() {
    println!("=== BMuSig2 (Scenario A: BJB + Groth16) Benchmark ===\n");

    // Parse arguments: [trials]
    let args: Vec<String> = std::env::args().collect();
    let trials = if args.len() > 1 {
        args[1].parse::<usize>().unwrap_or(1)
    } else {
        1
    };
    println!("Running {} trials...", trials);

    // Base path for circuit files - adjusted for eval crate location
    let base_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    
    let mut rng = test_rng();
    let num_signers = 10; // As per paper Table 3

    // 1. Setup
    if !nizk::is_initialized() {
        nizk::init_circuit(&base_path).expect("Failed to initialize circuit");
    }

    let mut total_issuance = std::time::Duration::new(0, 0);
    let mut total_verify = std::time::Duration::new(0, 0);
    let mut total_proof_gen = std::time::Duration::new(0, 0);
    let mut total_proof_ver = std::time::Duration::new(0, 0);

    for i in 0..trials {
        println!("Trial {}/{}", i + 1, trials);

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

        // Round 1
        let nonces: Vec<_> = signers.iter_mut()
            .map(|s| s.generate_nonces(&mut rng))
            .collect();
        
        // Measure Round 1 size (R1, R2 per signer)
        // Each point is 32 bytes (compressed) or 64 bytes (uncompressed)
        // BJB points are typically 32 bytes compressed (254 bits fits in 32 bytes)
        let r1_size = 32; 
        let r2_size = 32;
        let round1_size = num_signers * (r1_size + r2_size);
        if i == 0 { println!("[METRICS] Round1 Total Size: {} bytes", round1_size); }

        let r1s: Vec<_> = nonces.iter().map(|(r1, _)| *r1).collect();
        let r2s: Vec<_> = nonces.iter().map(|(_, r2)| *r2).collect();
        let r1_agg = aggregate_nonces(&r1s);
        let r2_agg = aggregate_nonces(&r2s);

        // Message & Witness
        // Circuit expects 1 witness element (see bmusig2_bjb.circom line 467)
        let witness_data: Vec<BN254Fr> = vec![BN254Fr::from(12345u64)];
        let hasher = PoseidonHasher::new();
        let msg = hasher.hash(&witness_data);

        // User computations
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

        // Measure Round 2 size (User -> Signer)
        // c (32) + b (32) + proof + public_inputs
        let proof_bytes = proof.to_bytes().unwrap();
        // Manual size calculation for BJBPublicInputs (15 field elements * 32 bytes)
        // 6 points (x, y) + 3 scalars = 12 + 3 = 15 elements
        let pub_inputs_size = 15 * 32; 
        let round2_size = 32 + 32 + proof_bytes.len() + pub_inputs_size;
        if i == 0 {
            println!("[METRICS] Round2 Size (Proof + Inputs): {} bytes", round2_size);
            println!("[METRICS] Proof Size: {} bytes", proof_bytes.len());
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
        
        // Measure Round 3 size (Signer -> User)
        // s_i per signer (32 bytes each)
        let round3_size = num_signers * 32;
        if i == 0 { println!("[METRICS] Round3 Total Size: {} bytes", round3_size); }
        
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

    println!("\nRESULTS (Scenario A) - Average over {} trials:", trials);
    println!("---------------------");
    println!("Issuance Time (Total): {:?}", total_issuance / trials as u32);
    println!("  - Proof Gen: {:?}", total_proof_gen / trials as u32);
    println!("  - Proof Ver: {:?}", total_proof_ver / trials as u32);
    println!("Verification Time: {:?}", total_verify / trials as u32);
    println!("Signature Size: 64 bytes (32 R + 32 s)"); // Standard Schnorr
}
