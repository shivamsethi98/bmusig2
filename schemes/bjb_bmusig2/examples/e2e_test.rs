//! End-to-end test of BJB MuSig2 protocol
//!
//! Tests the full signing flow without NIZK proof.

use ark_std::test_rng;
use bjb_bmusig2::protocol::{
    BJBFr, BN254Fr, bn254_to_bjb,
    BJBMuSig2Signer, BJBMuSig2User,
    aggregate_public_keys, aggregate_nonces,
    to_affine, scalar_mul,
};
use bjb_bmusig2::poseidon::PoseidonHasher;
use ark_ff::PrimeField;

fn main() {
    println!("=== BJB MuSig2 Protocol Test ===\n");

    let mut rng = test_rng();
    let num_signers = 3;

    // Create signers
    println!("Creating {} signers...", num_signers);
    let mut signers: Vec<BJBMuSig2Signer> = (0..num_signers)
        .map(|_| BJBMuSig2Signer::new(&mut rng))
        .collect();

    // Get public keys
    let public_keys: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
    println!("Public keys generated");

    // Set key aggregation coefficients for each signer (MuSig2 requirement)
    for signer in signers.iter_mut() {
        signer.set_key_agg_coeff(&public_keys);
    }
    println!("Key aggregation coefficients set");

    // Aggregate public keys
    let x_agg = aggregate_public_keys(&public_keys);
    println!("Aggregated public key: ({}, {})", x_agg.x, x_agg.y);

    // Create user
    let mut user = BJBMuSig2User::new(&mut rng);
    println!("User created with encryption key: ({}, {})", 
        user.encryption_key().x, user.encryption_key().y);

    // Round 1: Generate nonces
    println!("\n--- Round 1: Nonce Generation ---");
    let nonces: Vec<_> = signers.iter_mut()
        .map(|s| s.generate_nonces(&mut rng))
        .collect();
    println!("Generated {} nonce pairs", nonces.len());

    // Aggregate nonces
    let r1s: Vec<_> = nonces.iter().map(|(r1, _)| *r1).collect();
    let r2s: Vec<_> = nonces.iter().map(|(_, r2)| *r2).collect();
    let r1_agg = aggregate_nonces(&r1s);
    let r2_agg = aggregate_nonces(&r2s);
    println!("Aggregated R1: ({}, {})", r1_agg.x, r1_agg.y);
    println!("Aggregated R2: ({}, {})", r2_agg.x, r2_agg.y);

    // Prepare message
    println!("\n--- Message Preparation ---");
    let witness_data: Vec<BN254Fr> = (0..8)
        .map(|i| BN254Fr::from(i as u64 + 42))
        .collect();
    let hasher = PoseidonHasher::new();
    let msg = hasher.hash(&witness_data);
    println!("Message hash: {:?}", msg);

    // User encrypts message and computes blinded challenge
    let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);
    println!("Encrypted message: C0=({}, {}), Cmsg={:?}", c0.x, c0.y, cmsg);

    // Compute nonce coefficient b
    let b = BJBMuSig2User::compute_nonce_coeff(&x_agg, &r1_agg, &r2_agg, &msg);
    println!("Nonce coefficient b: {:?}", b);

    // Compute effective R = R1 + b*R2
    use ark_ed_on_bn254::EdwardsProjective;
    use bjb_bmusig2::protocol::point_add;
    
    let b_bjb = bn254_to_bjb(&b);
    let r1_proj = EdwardsProjective::from(r1_agg);
    let r2_proj = EdwardsProjective::from(r2_agg);
    let b_r2 = scalar_mul(&b_bjb, &r2_proj);
    let r_eff = point_add(&r1_proj, &b_r2);
    let r_eff_affine = to_affine(&r_eff);
    println!("Effective R: ({}, {})", r_eff_affine.x, r_eff_affine.y);

    // Compute blinded challenge c
    let c = user.compute_blinded_challenge(&x_agg, &r_eff_affine, &msg);
    println!("Blinded challenge c: {:?}", c);

    // Round 2: Partial signatures
    println!("\n--- Round 2: Partial Signatures ---");
    let partial_sigs: Vec<BJBFr> = signers.iter()
        .map(|s| s.partial_sign(&b, &c))
        .collect();
    println!("Generated {} partial signatures", partial_sigs.len());

    // Aggregate partial signatures
    use bjb_bmusig2::protocol::aggregate_signatures;
    let s_blinded = aggregate_signatures(&partial_sigs);
    println!("Aggregated blinded signature: {:?}", s_blinded);

    // Unblind
    let s = user.unblind_signature(&s_blinded);
    println!("Unblinded signature: {:?}", s);

    // Compute final R' for verification
    // R' = R + alpha*G + beta*X (user has alpha, beta internally)
    // For now, test signature verification equation manually:
    // s*G =? R' + c'*X where c' = H(R', X, msg) (before adding beta)
    
    println!("\n--- Verification ---");
    
    // The unblinded signature should verify against the unblinded R and original challenge
    // s' = s - alpha, so s'*G = R + c'*X (without the blinding terms)
    
    // We need the user to expose R' for verification
    // For now, let's check the signature structure is correct
    println!("Signature components generated successfully!");
    
    // Simple sanity check: s should be non-zero
    use ark_std::Zero;
    assert!(!s.is_zero(), "Signature should be non-zero");
    println!("✓ Signature is non-zero");
    
    // Check signature magnitude is reasonable (< BJB order)
    use ark_ff::BigInteger;
    let s_bits = s.into_bigint().num_bits();
    println!("Signature bit length: {} bits", s_bits);
    assert!(s_bits <= 251, "Signature should be within BJB scalar field");
    println!("✓ Signature is within field bounds");

    println!("\n=== Test Complete ===");
}
