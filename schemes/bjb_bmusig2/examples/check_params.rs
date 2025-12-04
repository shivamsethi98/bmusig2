use ark_ed_on_bn254::{EdwardsConfig, EdwardsAffine};
use ark_bn254::Fr as BN254Fr;
use ark_ec::twisted_edwards::TECurveConfig;
use std::str::FromStr;

fn main() {
    println!("Arkworks Baby JubJub parameters:");
    println!("COEFF_A = {}", EdwardsConfig::COEFF_A);
    println!("COEFF_D = {}", EdwardsConfig::COEFF_D);
    
    // Circomlib parameters (from babyjub.circom)
    println!("\nCircomlib Baby JubJub parameters:");
    println!("A = 168700 (should be 1 in Montgomery form)");
    println!("D = 168696");
    
    // Check if circomlib base point satisfies arkworks curve equation
    let base_x = BN254Fr::from_str("5299619240641551281634865583518297030282874472190772894086521144482721001553").unwrap();
    let base_y = BN254Fr::from_str("16950150798460657717958625567821834550301663161624707787222815936182638968203").unwrap();
    
    let a = EdwardsConfig::COEFF_A;
    let d = EdwardsConfig::COEFF_D;
    
    // Twisted Edwards: ax² + y² = 1 + dx²y²
    let x2 = base_x * base_x;
    let y2 = base_y * base_y;
    let lhs = a * x2 + y2;
    let rhs = BN254Fr::from(1u64) + d * x2 * y2;
    
    println!("\nVerifying circomlib base point on arkworks curve:");
    println!("a*x² + y² = {}", lhs);
    println!("1 + d*x²y² = {}", rhs);
    println!("Point on curve: {}", lhs == rhs);
    
    // Try manual twisted Edwards addition
    // (x1, y1) + (x2, y2) = ((x1*y2 + y1*x2)/(1 + d*x1*x2*y1*y2), (y1*y2 - a*x1*x2)/(1 - d*x1*x2*y1*y2))
    let x1 = base_x;
    let y1 = base_y;
    let x2_pt = base_x;
    let y2_pt = base_y;
    
    let x1x2 = x1 * x2_pt;
    let y1y2 = y1 * y2_pt;
    let x1y2 = x1 * y2_pt;
    let y1x2 = y1 * x2_pt;
    
    let denom_add = BN254Fr::from(1u64) + d * x1x2 * y1y2;
    let denom_sub = BN254Fr::from(1u64) - d * x1x2 * y1y2;
    
    let x3 = (x1y2 + y1x2) / denom_add;
    let y3 = (y1y2 - a * x1x2) / denom_sub;
    
    println!("\nManual twisted Edwards doubling (P + P):");
    println!("x = {}", x3);
    println!("y = {}", y3);
}
