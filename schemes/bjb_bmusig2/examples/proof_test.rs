//! Full end-to-end test with Groth16 proof generation
//!
//! Tests the complete BMuSig2 flow including NIZK proof.

use std::path::PathBuf;
use std::time::Instant;
use ark_std::test_rng;
use ark_ff::{PrimeField, BigInteger};
use ark_ed_on_bn254::EdwardsProjective;

use bjb_bmusig2::protocol::{
    BJBFr, BN254Fr, bn254_to_bjb, circ_to_ark, compute_k_hint,
    BJBMuSig2Signer, BJBMuSig2User,
    aggregate_public_keys, aggregate_nonces,
    scalar_mul, point_add, to_affine,
};
use bjb_bmusig2::poseidon::{PoseidonHasher, PoseidonEx};
use bjb_bmusig2::nizk::{self, BJBPoint, BJBPublicInputs, BJBWitness};

#[tokio::main]
async fn main() {
    println!("=== BJB MuSig2 Full Proof Test ===\n");

    // Base path for circuit files
    let base_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf();
    println!("Base path: {:?}", base_path);

    let mut rng = test_rng();
    let num_signers = 3;

    // ========================================================================
    // Phase 1: Setup (one-time)
    // ========================================================================
    println!("\n--- Phase 1: Circuit Setup ---");
    let setup_start = Instant::now();
    
    if !nizk::is_initialized() {
        nizk::init_circuit(&base_path).expect("Failed to initialize circuit");
    }
    
    let setup_time = setup_start.elapsed();
    println!("Setup time: {:?}", setup_time);

    // ========================================================================
    // Phase 2: Key Generation
    // ========================================================================
    println!("\n--- Phase 2: Key Generation ---");
    
    // Create signers
    let mut signers: Vec<BJBMuSig2Signer> = (0..num_signers)
        .map(|_| BJBMuSig2Signer::new(&mut rng))
        .collect();

    let public_keys: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
    let x_agg = aggregate_public_keys(&public_keys);
    println!("Aggregated public key ready");

    // Create user
    let mut user = BJBMuSig2User::new(&mut rng);
    let ek = user.encryption_key();
    println!("User encryption key ready");

    // ========================================================================
    // Phase 3: Signing Protocol
    // ========================================================================
    println!("\n--- Phase 3: Signing Protocol ---");
    
    // Round 1: Nonce generation
    let nonces: Vec<_> = signers.iter_mut()
        .map(|s| s.generate_nonces(&mut rng))
        .collect();

    let r1s: Vec<_> = nonces.iter().map(|(r1, _)| *r1).collect();
    let r2s: Vec<_> = nonces.iter().map(|(_, r2)| *r2).collect();
    let r1_agg = aggregate_nonces(&r1s);
    let r2_agg = aggregate_nonces(&r2s);
    println!("Nonces aggregated");

    // Prepare message (8 witness elements)
    let witness_data: Vec<BN254Fr> = (0..8)
        .map(|i| BN254Fr::from(i as u64 + 100))
        .collect();
    let hasher = PoseidonHasher::new();
    let msg = hasher.hash(&witness_data);
    println!("Message hash computed: {}", msg);

    // User encrypts and computes challenge
    let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);
    let b = BJBMuSig2User::compute_nonce_coeff(&x_agg, &r1_agg, &r2_agg, &msg);
    
    println!("DEBUG: b = {}", b);
    println!("DEBUG: x_agg = ({}, {})", x_agg.x, x_agg.y);
    println!("DEBUG: r1_agg = ({}, {})", r1_agg.x, r1_agg.y);
    println!("DEBUG: r2_agg = ({}, {})", r2_agg.x, r2_agg.y);
    
    // Compute effective R = R1 + b*R2
    // IMPORTANT: r1_agg and r2_agg are in circomlib form, must convert to arkworks for arithmetic
    let b_bjb = bn254_to_bjb(&b);
    let r1_proj = EdwardsProjective::from(circ_to_ark(&r1_agg));
    let r2_proj = EdwardsProjective::from(circ_to_ark(&r2_agg));
    let b_r2 = scalar_mul(&b_bjb, &r2_proj);
    let r_eff = point_add(&r1_proj, &b_r2);
    let _r_eff_affine = to_affine(&r_eff);
    
    let (c, k_hint) = user.compute_blinded_challenge_with_hint(&x_agg, &_r_eff_affine, &msg);
    println!("Blinded challenge computed");
    println!("DEBUG: k_hint = {}", k_hint);

    // ========================================================================
    // Phase 4: NIZK Proof Generation
    // ========================================================================
    println!("\n--- Phase 4: NIZK Proof Generation ---");
    
    // Prepare public inputs
    let public_inputs = BJBPublicInputs {
        x: BJBPoint::from_affine(&x_agg),
        r1: BJBPoint::from_affine(&r1_agg),
        r2: BJBPoint::from_affine(&r2_agg),
        r: BJBPoint::from_affine(&_r_eff_affine),
        b,
        c,
        cmsg,
        c0: BJBPoint::from_affine(&c0),
        ek: BJBPoint::from_affine(&ek),
    };

    // Get rho from user (need to expose it)
    // For now, we'll use the witness directly
    let rho = user.get_rho().expect("rho should be set");
    let rho_bn254 = bjb_bmusig2::protocol::bjb_to_bn254(&rho);
    
    let witness = BJBWitness {
        rho: rho_bn254,
        witness: witness_data.clone(),
        k_hint,
    };

    // Generate proof
    let prove_start = Instant::now();
    let (proof, circuit_inputs) = nizk::prove(&base_path, &public_inputs, &witness)
        .expect("Proof generation failed");
    let prove_time = prove_start.elapsed();
    
    println!("✓ Proof generated in {:?}", prove_time);
    
    // Proof size
    let proof_bytes = proof.to_bytes().expect("Serialization failed");
    println!("  Proof size: {} bytes", proof_bytes.len());

    // ========================================================================
    // Phase 5: Verification
    // ========================================================================
    println!("\n--- Phase 5: Verification ---");
    
    let verify_start = Instant::now();
    let valid = nizk::verify(&circuit_inputs, &proof).expect("Verification error");
    let verify_time = verify_start.elapsed();
    
    if valid {
        println!("✓ Proof verified in {:?}", verify_time);
    } else {
        println!("✗ Proof verification FAILED");
        std::process::exit(1);
    }

    // ========================================================================
    // Phase 6: Partial Signatures
    // ========================================================================
    println!("\n--- Phase 6: Partial Signatures ---");
    
    // IMPORTANT: Set key aggregation coefficients before signing
    // Each signer computes a_i = H_agg(K, X_i) and uses it in partial signature
    for signer in signers.iter_mut() {
        signer.set_key_agg_coeff(&public_keys);
    }
    
    let partial_sigs: Vec<BJBFr> = signers.iter()
        .map(|s| s.partial_sign(&b, &c))
        .collect();
    
    let s_blinded = bjb_bmusig2::protocol::aggregate_signatures(&partial_sigs);
    let s = user.unblind_signature(&s_blinded);
    
    println!("✓ Final signature computed");
    
    // ========================================================================
    // Phase 7: Verify Final Schnorr Signature
    // ========================================================================
    println!("\n--- Phase 7: Final Schnorr Verification ---");
    
    // The final signature (R', s') should verify as: g^s' = R' * X^c'
    // where R' is the blinded nonce and c' = H(R', X, msg)
    // Note: The user's R' includes blinding factors, so we need the user's R'
    // Actually, for verification we use the UNBLINDED signature with the standard R
    // Let's verify using verify_signature which computes c = H(R.x, X.x, msg)
    
    // For the blinded protocol, the final signature is (R', s') where:
    // - R' = g^α * X^β * R (user's blinded R)
    // - s' = s + α (unblinded s)
    // Verification: g^s' = R' * X^c' where c' = H(R', X, msg)
    
    // We need to compute R' = alpha*G + beta*X + R
    let alpha = user.get_alpha().expect("alpha should be set");
    let beta = user.get_beta().expect("beta should be set");
    let alpha_bjb = bn254_to_bjb(&alpha);
    let beta_bjb = bn254_to_bjb(&beta);
    
    let alpha_g = scalar_mul(&alpha_bjb, &bjb_bmusig2::protocol::generator());
    let beta_x = scalar_mul(&beta_bjb, &EdwardsProjective::from(circ_to_ark(&x_agg)));
    let r_prime = point_add(&point_add(&r_eff, &alpha_g), &beta_x);
    let r_prime_affine = to_affine(&r_prime);
    
    // Debug: print key values
    println!("DEBUG: alpha = {:?}", alpha);
    println!("DEBUG: beta = {:?}", beta);
    println!("DEBUG: s (final) = {:?}", s);
    println!("DEBUG: r_eff = ({:?}, {:?})", to_affine(&r_eff).x, to_affine(&r_eff).y);
    println!("DEBUG: r_prime = ({:?}, {:?})", r_prime_affine.x, r_prime_affine.y);
    
    // Manual verification
    let hasher = PoseidonHasher::new();
    let c_prime = hasher.hash3(&r_prime_affine.x, &x_agg.x, &msg);
    println!("DEBUG: c' (recomputed) = {:?}", c_prime);
    
    let c_prime_bjb = bn254_to_bjb(&c_prime);
    let s_g = scalar_mul(&s, &bjb_bmusig2::protocol::generator());
    let c_x = scalar_mul(&c_prime_bjb, &EdwardsProjective::from(circ_to_ark(&x_agg)));
    let rhs = point_add(&EdwardsProjective::from(circ_to_ark(&r_prime_affine)), &c_x);
    
    println!("DEBUG: s*G = ({:?}, {:?})", to_affine(&s_g).x, to_affine(&s_g).y);
    println!("DEBUG: R' + c'*X = ({:?}, {:?})", to_affine(&rhs).x, to_affine(&rhs).y);
    println!("DEBUG: Equal = {}", s_g == rhs);
    
    // Verify using our verify_signature function
    let sig_valid = bjb_bmusig2::protocol::verify_signature(&x_agg, &r_prime_affine, &s, &msg);
    
    if sig_valid {
        println!("✓ Final Schnorr signature VERIFIED");
    } else {
        println!("✗ Final Schnorr signature verification FAILED");
        std::process::exit(1);
    }
    
    // Sanity check
    use ark_std::Zero;
    assert!(!s.is_zero(), "Signature should be non-zero");
    let s_bits = s.into_bigint().num_bits();
    println!("  Signature bit length: {} bits", s_bits);

    // ========================================================================
    // Summary
    // ========================================================================
    println!("\n=== Performance Summary ===");
    println!("  Setup time:  {:?} (one-time)", setup_time);
    println!("  Prove time:  {:?}", prove_time);
    println!("  Verify time: {:?}", verify_time);
    println!("  Proof size:  {} bytes", proof_bytes.len());
    println!("\n=== Test Complete ===");
}
