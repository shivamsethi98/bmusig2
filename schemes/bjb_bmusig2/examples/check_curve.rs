use ark_ed_on_bn254::{EdwardsConfig, EdwardsAffine, EdwardsProjective};
use ark_ec::twisted_edwards::TECurveConfig;
use ark_ff::Field;

fn main() {
    // Check the curve parameters
    println!("ark_ed_on_bn254 parameters:");
    println!("COEFF_A = {:?}", EdwardsConfig::COEFF_A);
    println!("COEFF_D = {:?}", EdwardsConfig::COEFF_D);
    
    // Baby Jubjub from iden3/circomlibjs uses:
    // a = 168700
    // d = 168696
    // But in Montgomery form: A = 168698, B = 1
    // And the equation is: x² + y² = 1 + d·x²·y²
    // where d = 168696/168700
    
    println!("\nBaby Jubjub (circomlib) uses:");
    println!("a = 1 (standard Edwards form ax² + y² = 1 + dx²y²)");
    println!("d = 168696/168700 ≈ 0.99976...");
}
