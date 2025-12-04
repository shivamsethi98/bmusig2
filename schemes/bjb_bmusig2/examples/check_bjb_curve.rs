use ark_ed_on_bn254::{EdwardsConfig, EdwardsAffine, EdwardsProjective, Fr as BJBFr};
use ark_bn254::Fr as BN254Fr;
use ark_ec::twisted_edwards::TECurveConfig;
use ark_ec::CurveGroup;
use std::str::FromStr;

fn main() {
    println!("=== Arkworks Baby JubJub (ed_on_bn254) parameters ===");
    println!("COEFF_A = {}", EdwardsConfig::COEFF_A);
    println!("COEFF_D = {}", EdwardsConfig::COEFF_D);
    
    // Circomlib Baby JubJub parameters
    println!("\n=== Circomlib Baby JubJub parameters ===");
    println!("A = 168700");
    println!("D = 168696");
    
    // Check if circomlib base point is on arkworks curve: ax² + y² = 1 + dx²y²
    let base_x = BN254Fr::from_str("5299619240641551281634865583518297030282874472190772894086521144482721001553").unwrap();
    let base_y = BN254Fr::from_str("16950150798460657717958625567821834550301663161624707787222815936182638968203").unwrap();
    
    let a = EdwardsConfig::COEFF_A;
    let d = EdwardsConfig::COEFF_D;
    
    let x2 = base_x * base_x;
    let y2 = base_y * base_y;
    let lhs = a * x2 + y2;
    let rhs = BN254Fr::from(1u64) + d * x2 * y2;
    
    println!("\n=== Circomlib Base8 on ARKWORKS curve check ===");
    println!("a*x² + y² = {}", lhs);
    println!("1 + d*x²y² = {}", rhs);
    println!("Point on arkworks curve: {}", lhs == rhs);
    
    // Now check with circomlib's actual A and D values
    let circ_a = BN254Fr::from(168700u64);
    let circ_d = BN254Fr::from(168696u64);
    let lhs_circ = circ_a * x2 + y2;
    let rhs_circ = BN254Fr::from(1u64) + circ_d * x2 * y2;
    
    println!("\n=== Circomlib Base8 on CIRCOMLIB curve check ===");
    println!("168700*x² + y² = {}", lhs_circ);
    println!("1 + 168696*x²y² = {}", rhs_circ);
    println!("Point on circomlib curve: {}", lhs_circ == rhs_circ);
    
    // Test scalar multiplication vs point addition with arkworks point
    // First, check if arkworks generator is on curve
    let ark_gen_x = EdwardsConfig::GENERATOR.x;
    let ark_gen_y = EdwardsConfig::GENERATOR.y;
    println!("\n=== Arkworks Generator ===");
    println!("x = {}", ark_gen_x);
    println!("y = {}", ark_gen_y);
    
    let g = EdwardsProjective::from(EdwardsConfig::GENERATOR);
    let scalar_2 = BJBFr::from(2u64);
    let g2_mul = g * scalar_2;
    let g2_add = g + g;
    
    let g2_mul_affine = g2_mul.into_affine();
    let g2_add_affine = g2_add.into_affine();
    
    println!("\n=== Arkworks generator: scalar mul vs point addition ===");
    println!("arkworks_gen * 2:");
    println!("  x = {}", g2_mul_affine.x);
    println!("  y = {}", g2_mul_affine.y);
    println!("arkworks_gen + arkworks_gen:");
    println!("  x = {}", g2_add_affine.x);
    println!("  y = {}", g2_add_affine.y);
    println!("g*2 == g+g: {}", g2_mul_affine == g2_add_affine);
    
    // Now try with circomlib base point (but it's NOT on arkworks curve!)
    println!("\n=== Circomlib Base8 (WRONG CURVE): scalar mul vs point addition ===");
    let circ_base = EdwardsProjective::from(EdwardsAffine::new_unchecked(base_x, base_y));
    let circ_g2_mul = circ_base * scalar_2;
    let circ_g2_add = circ_base + circ_base;
    
    let circ_g2_mul_affine = circ_g2_mul.into_affine();
    let circ_g2_add_affine = circ_g2_add.into_affine();
    
    println!("circomlib_base * 2:");
    println!("  x = {}", circ_g2_mul_affine.x);
    println!("  y = {}", circ_g2_mul_affine.y);
    println!("circomlib_base + circomlib_base:");
    println!("  x = {}", circ_g2_add_affine.x);
    println!("  y = {}", circ_g2_add_affine.y);
    println!("g*2 == g+g: {}", circ_g2_mul_affine == circ_g2_add_affine);
}
