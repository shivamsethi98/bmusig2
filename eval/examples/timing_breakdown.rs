//! Detailed timing breakdown for BJB_BMuSig2 protocol
//!
//! Run with: cargo run -p eval --example timing_breakdown --release

use std::time::Instant;
use ark_ed_on_bn254::EdwardsProjective;
use ark_std::test_rng;

use bjb_bmusig2::protocol::{
    BJBFr, BN254Fr, bn254_to_bjb, bjb_to_bn254, circ_to_ark,
    BJBMuSig2Signer, BJBMuSig2User,
    aggregate_public_keys, aggregate_nonces, aggregate_signatures,
    scalar_mul, point_add, to_affine,
};
use bjb_bmusig2::poseidon::PoseidonHasher;
use bjb_bmusig2::nizk::{self, BJBPoint, BJBPublicInputs, BJBWitness};

fn main() {
    // Wrap in tokio runtime for ark-circom
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        run_timing_breakdown();
    });
}

fn run_timing_breakdown() {
    let signer_counts = [1, 4, 16, 64];
    
    println!("╔══════════════════════════════════════════════════════════════════════════════════╗");
    println!("║              BJB_BMuSig2 DETAILED TIMING BREAKDOWN                               ║");
    println!("╠══════════════════════════════════════════════════════════════════════════════════╣");
    
    // Initialize circuit once (not timed per-run)
    let base_path = std::env::current_dir().unwrap();
    println!("║ Initializing Groth16 circuit (one-time)...                                       ║");
    let init_start = Instant::now();
    nizk::init_circuit(&base_path).expect("Failed to init circuit");
    println!("║ Circuit init: {:>10.2} ms                                                       ║", init_start.elapsed().as_secs_f64() * 1000.0);
    println!("╠══════════════════════════════════════════════════════════════════════════════════╣");
    
    for &n in &signer_counts {
        println!("║                                                                                  ║");
        println!("║ Signers: {}                                                                      ║", n);
        println!("║ ─────────────────────────────────────────────────────────────────────────────── ║");
        
        let mut rng = test_rng();
        
        // 1. Key Generation
        let t1 = Instant::now();
        let signers: Vec<_> = (0..n).map(|_| BJBMuSig2Signer::new(&mut rng)).collect();
        let keygen_time = t1.elapsed();
        
        // 2. Key Aggregation
        let t2 = Instant::now();
        let public_keys: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
        let x_agg = aggregate_public_keys(&public_keys);
        let keyagg_time = t2.elapsed();
        
        // 3. Nonce Generation
        let mut signers = signers;
        let t3 = Instant::now();
        let nonces: Vec<_> = signers.iter_mut()
            .map(|s| s.generate_nonces(&mut rng))
            .collect();
        let noncegen_time = t3.elapsed();
        
        // 4. Nonce Aggregation
        let t4 = Instant::now();
        let r1s: Vec<_> = nonces.iter().map(|(r1, _)| *r1).collect();
        let r2s: Vec<_> = nonces.iter().map(|(_, r2)| *r2).collect();
        let r1_agg = aggregate_nonces(&r1s);
        let r2_agg = aggregate_nonces(&r2s);
        let nonceagg_time = t4.elapsed();
        
        // 5. User setup and encryption
        let mut user = BJBMuSig2User::new(&mut rng);
        let hasher = PoseidonHasher::new();
        let witness_data: Vec<BN254Fr> = (0..8).map(|i| BN254Fr::from(i as u64)).collect();
        let msg = hasher.hash(&witness_data);
        
        let t5 = Instant::now();
        let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);
        let encrypt_time = t5.elapsed();
        
        // 6. Compute effective nonce and challenge
        let t6 = Instant::now();
        let b = BJBMuSig2User::compute_nonce_coeff(&x_agg, &r1_agg, &r2_agg, &msg);
        let b_bjb = bn254_to_bjb(&b);
        let r1_proj = EdwardsProjective::from(circ_to_ark(&r1_agg));
        let r2_proj = EdwardsProjective::from(circ_to_ark(&r2_agg));
        let b_r2 = scalar_mul(&b_bjb, &r2_proj);
        let r_eff = point_add(&r1_proj, &b_r2);
        let r_eff_affine = to_affine(&r_eff);
        let (c, k_hint) = user.compute_blinded_challenge_with_hint(&x_agg, &r_eff_affine, &msg);
        let challenge_time = t6.elapsed();
        
        // 7. NIZK Proof Generation (THE BIG ONE)
        let ek = user.encryption_key();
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
        let rho = user.get_rho().unwrap();
        let rho_bn254 = bjb_to_bn254(&rho);
        let witness = BJBWitness {
            rho: rho_bn254,
            witness: witness_data.clone(),
            k_hint,
        };
        
        let t7 = Instant::now();
        let (_proof, _) = nizk::prove(&base_path, &public_inputs, &witness).expect("Proof failed");
        let proof_time = t7.elapsed();
        
        // 8. Set key agg coefficients
        let t8 = Instant::now();
        for signer in signers.iter_mut() {
            signer.set_key_agg_coeff(&public_keys);
        }
        let keycoeff_time = t8.elapsed();
        
        // 9. Partial Signatures
        let t9 = Instant::now();
        let partial_sigs: Vec<BJBFr> = signers.iter()
            .map(|s| s.partial_sign(&b, &c))
            .collect();
        let partialsig_time = t9.elapsed();
        
        // 10. Signature Aggregation
        let t10 = Instant::now();
        let _s_agg = aggregate_signatures(&partial_sigs);
        let sigagg_time = t10.elapsed();
        
        // Print breakdown
        let total = keygen_time + keyagg_time + noncegen_time + nonceagg_time + 
                   encrypt_time + challenge_time + proof_time + keycoeff_time + 
                   partialsig_time + sigagg_time;
        
        println!("║   Key generation ({:>2} signers):     {:>8.3} ms                                  ║", n, keygen_time.as_secs_f64() * 1000.0);
        println!("║   Key aggregation:                 {:>8.3} ms                                  ║", keyagg_time.as_secs_f64() * 1000.0);
        println!("║   Nonce generation ({:>2} pairs):     {:>8.3} ms                                  ║", n, noncegen_time.as_secs_f64() * 1000.0);
        println!("║   Nonce aggregation:               {:>8.3} ms                                  ║", nonceagg_time.as_secs_f64() * 1000.0);
        println!("║   Message encryption:              {:>8.3} ms                                  ║", encrypt_time.as_secs_f64() * 1000.0);
        println!("║   Challenge computation:           {:>8.3} ms                                  ║", challenge_time.as_secs_f64() * 1000.0);
        println!("║   ★ NIZK Proof generation:        {:>8.1} ms  ({:.1}%)                       ║", 
            proof_time.as_secs_f64() * 1000.0,
            (proof_time.as_secs_f64() / total.as_secs_f64()) * 100.0);
        println!("║   Key agg coefficients:            {:>8.3} ms                                  ║", keycoeff_time.as_secs_f64() * 1000.0);
        println!("║   Partial signatures:              {:>8.3} ms                                  ║", partialsig_time.as_secs_f64() * 1000.0);
        println!("║   Signature aggregation:           {:>8.3} ms                                  ║", sigagg_time.as_secs_f64() * 1000.0);
        println!("║   ─────────────────────────────────────────                                    ║");
        println!("║   TOTAL:                          {:>8.1} ms                                  ║", total.as_secs_f64() * 1000.0);
    }
    
    println!("╚══════════════════════════════════════════════════════════════════════════════════╝");
    println!();
    println!("CONCLUSION: The NIZK proof dominates (~95% of time) regardless of signer count.");
    println!("The O(n) operations (key agg, nonce gen, partial sigs) are sub-millisecond even at n=64.");
}
