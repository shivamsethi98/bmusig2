//! Debug proof test - prints computed values

use std::path::PathBuf;
use ark_std::test_rng;
use ark_ff::{PrimeField, BigInteger};
use ark_ed_on_bn254::EdwardsProjective;

use bjb_bmusig2::protocol::{
    BJBFr, BN254Fr, bn254_to_bjb,
    BJBMuSig2Signer, BJBMuSig2User,
    aggregate_public_keys, aggregate_nonces,
    scalar_mul, point_add, to_affine,
};
use bjb_bmusig2::poseidon::PoseidonHasher;

fn main() {
    println!("=== Debug Proof Values ===\n");

    let mut rng = test_rng();
    let num_signers = 3;

    // Create signers
    let mut signers: Vec<BJBMuSig2Signer> = (0..num_signers)
        .map(|_| BJBMuSig2Signer::new(&mut rng))
        .collect();

    let public_keys: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
    let x_agg = aggregate_public_keys(&public_keys);
    println!("X.x = {}", x_agg.x);
    println!("X.y = {}", x_agg.y);

    // Create user
    let mut user = BJBMuSig2User::new(&mut rng);
    let ek = user.encryption_key();
    println!("\nek.x = {}", ek.x);
    println!("ek.y = {}", ek.y);

    // Round 1: Nonce generation
    let nonces: Vec<_> = signers.iter_mut()
        .map(|s| s.generate_nonces(&mut rng))
        .collect();

    let r1s: Vec<_> = nonces.iter().map(|(r1, _)| *r1).collect();
    let r2s: Vec<_> = nonces.iter().map(|(_, r2)| *r2).collect();
    let r1_agg = aggregate_nonces(&r1s);
    let r2_agg = aggregate_nonces(&r2s);
    
    println!("\nR1.x = {}", r1_agg.x);
    println!("R1.y = {}", r1_agg.y);
    println!("\nR2.x = {}", r2_agg.x);
    println!("R2.y = {}", r2_agg.y);

    // Prepare message (8 witness elements)
    let witness_data: Vec<BN254Fr> = (0..8)
        .map(|i| BN254Fr::from(i as u64 + 100))
        .collect();
    let hasher = PoseidonHasher::new();
    let msg = hasher.hash(&witness_data);
    println!("\nmsg (hash of witness) = {}", msg);

    // User encrypts and computes challenge
    let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);
    println!("\nC0.x = {}", c0.x);
    println!("C0.y = {}", c0.y);
    println!("Cmsg = {}", cmsg);
    
    // Compute b = PoseidonSponge7(X, R1, R2, msg)
    let b = BJBMuSig2User::compute_nonce_coeff(&x_agg, &r1_agg, &r2_agg, &msg);
    println!("\nb (nonce coeff) = {}", b);
    
    // Compute effective R
    let b_bjb = bn254_to_bjb(&b);
    let r1_proj = EdwardsProjective::from(r1_agg);
    let r2_proj = EdwardsProjective::from(r2_agg);
    let b_r2 = scalar_mul(&b_bjb, &r2_proj);
    let r_eff = point_add(&r1_proj, &b_r2);
    let r_eff_affine = to_affine(&r_eff);
    println!("\nR_eff.x = {}", r_eff_affine.x);
    println!("R_eff.y = {}", r_eff_affine.y);
    
    let c = user.compute_blinded_challenge(&x_agg, &r_eff_affine, &msg);
    println!("\nc (blinded challenge) = {}", c);

    // Get rho
    let rho = user.get_rho().expect("rho should be set");
    let rho_bn254 = bjb_bmusig2::protocol::bjb_to_bn254(&rho);
    println!("\nrho (BN254) = {}", rho_bn254);
    
    println!("\n=== Values to feed to JS test ===");
    println!("X: [\"{}\", \"{}\"]", x_agg.x, x_agg.y);
    println!("R1: [\"{}\", \"{}\"]", r1_agg.x, r1_agg.y);
    println!("R2: [\"{}\", \"{}\"]", r2_agg.x, r2_agg.y);
    println!("b: \"{}\"", b);
    println!("c: \"{}\"", c);
    println!("Cmsg: \"{}\"", cmsg);
    println!("C0: [\"{}\", \"{}\"]", c0.x, c0.y);
    println!("ek: [\"{}\", \"{}\"]", ek.x, ek.y);
    println!("rho: \"{}\"", rho_bn254);
    print!("witness: [");
    for (i, w) in witness_data.iter().enumerate() {
        if i > 0 { print!(", "); }
        print!("\"{}\"", w);
    }
    println!("]");
}
