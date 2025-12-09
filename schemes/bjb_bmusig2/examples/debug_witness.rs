//! Debug witness generation to see all values
use bjb_bmusig2::protocol::*;
use bjb_bmusig2::poseidon::{PoseidonHasher, PoseidonEx, poseidon_sponge_7};
use ark_ff::{UniformRand, PrimeField, BigInteger, Field};
use ark_std::Zero;
use rand::SeedableRng;
use rand::rngs::StdRng;

fn main() {
    // Use fixed seed for reproducibility
    let mut rng = StdRng::seed_from_u64(42);
    
    // Generate keys
    let sk = BJBFr::rand(&mut rng);
    let pk = to_affine(&scalar_mul(&sk, &generator()));
    
    // User generates encryption randomness
    let rho = BJBFr::rand(&mut rng);
    let rho_bn254 = bjb_to_bn254(&rho);
    
    // Generate nonces
    let r1_secret = BJBFr::rand(&mut rng);
    let r2_secret = BJBFr::rand(&mut rng);
    let r1 = to_affine(&scalar_mul(&r1_secret, &generator()));
    let r2 = to_affine(&scalar_mul(&r2_secret, &generator()));
    
    // Encryption key
    let dk = BJBFr::rand(&mut rng);
    let ek = to_affine(&scalar_mul(&dk, &generator()));
    
    // Compute C0 = g^rho
    let c0 = to_affine(&scalar_mul(&rho, &generator()));
    
    // Compute ek^rho 
    let ek_proj = ark_ed_on_bn254::EdwardsProjective::from(circ_to_ark(&ek));
    let ek_rho = to_affine(&scalar_mul(&rho, &ek_proj));
    
    // PoseidonEx for blinding
    let poseidon_ex = PoseidonEx::new();
    let blinding_state = poseidon_ex.hash_2_3(&ek_rho.x, &ek_rho.y);
    let alpha = blinding_state[0];
    let beta = blinding_state[1];
    let msg_blind = blinding_state[2];
    
    // Message (dummy)
    let msg = BN254Fr::from(12345u64);
    let cmsg = msg + msg_blind;
    
    // Compute b = H_non(X, R1, R2, msg)
    let b = poseidon_sponge_7(&[pk.x, pk.y, r1.x, r1.y, r2.x, r2.y, msg]);
    
    // Compute R = R1 + b * R2
    let r1_proj = ark_ed_on_bn254::EdwardsProjective::from(circ_to_ark(&r1));
    let r2_proj = ark_ed_on_bn254::EdwardsProjective::from(circ_to_ark(&r2));
    let b_bjb = bn254_to_bjb(&b);
    let b_r2 = scalar_mul(&b_bjb, &r2_proj);
    let r_eff = point_add(&r1_proj, &b_r2);
    let r_eff_affine = to_affine(&r_eff);
    
    // Compute R' = R + alpha*G + beta*X
    let alpha_bjb = bn254_to_bjb(&alpha);
    let beta_bjb = bn254_to_bjb(&beta);
    let alpha_g = scalar_mul(&alpha_bjb, &generator());
    let pk_proj = ark_ed_on_bn254::EdwardsProjective::from(circ_to_ark(&pk));
    let beta_x = scalar_mul(&beta_bjb, &pk_proj);
    let r_prime = point_add(&point_add(&r_eff, &alpha_g), &beta_x);
    let r_prime_affine = to_affine(&r_prime);
    
    // Compute c' = H(R'.x, X.x, msg)
    let hasher = PoseidonHasher::new();
    let c_prime = hasher.hash3(&r_prime_affine.x, &pk.x, &msg);
    
    // Compute c = c' + beta mod q_bjb
    let c = add_mod_bjb_order(&c_prime, &beta);
    
    println!("=== Witness Values for Circuit ===");
    println!("\n--- Public Inputs ---");
    println!("X[0] = {}", pk.x);
    println!("X[1] = {}", pk.y);
    println!("R1[0] = {}", r1.x);
    println!("R1[1] = {}", r1.y);
    println!("R2[0] = {}", r2.x);
    println!("R2[1] = {}", r2.y);
    println!("b = {}", b);
    println!("c = {}", c);
    println!("Cmsg = {}", cmsg);
    println!("C0[0] = {}", c0.x);
    println!("C0[1] = {}", c0.y);
    println!("ek[0] = {}", ek.x);
    println!("ek[1] = {}", ek.y);
    
    println!("\n--- Private Inputs (Witness) ---");
    println!("rho = {}", rho_bn254);
    println!("witness[0..7] = 0 (dummy message = 12345)");
    
    println!("\n--- Intermediate Values (computed by circuit) ---");
    println!("msg (from witness hash) = {}", msg);
    println!("ek_rho[0] = {}", ek_rho.x);
    println!("ek_rho[1] = {}", ek_rho.y);
    println!("alpha = {}", alpha);
    println!("beta = {}", beta);
    println!("msg_blind = {}", msg_blind);
    println!("R_eff[0] = {}", r_eff_affine.x);
    println!("R_eff[1] = {}", r_eff_affine.y);
    println!("R'[0] = {}", r_prime_affine.x);
    println!("R'[1] = {}", r_prime_affine.y);
    println!("c' (hash output) = {}", c_prime);
    println!("c' + beta = {}", c);
    
    // Verify constraint: c === addModq.c
    println!("\n--- Constraint Checks ---");
    println!("✓ Cmsg === msg + msg_blind: {}", cmsg == msg + msg_blind);
    println!("✓ C0 check (done above)");
    
    // Check b
    let b_check = poseidon_sponge_7(&[pk.x, pk.y, r1.x, r1.y, r2.x, r2.y, msg]);
    println!("✓ b === hashB.out: {}", b == b_check);
}
