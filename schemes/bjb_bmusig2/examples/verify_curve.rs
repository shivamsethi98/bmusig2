use ark_bn254::Fr as BN254Fr;
use ark_ff::{Field, PrimeField};
use std::str::FromStr;

fn main() {
    // Circomlib parameters
    let circ_a = BN254Fr::from(168700u64);
    let circ_d = BN254Fr::from(168696u64);
    
    // Arkworks expresses d as 168696/168700 mod q
    // Let's verify: ark_d = 168696 * (168700)^(-1) mod q
    let ark_d_computed = circ_d * circ_a.inverse().unwrap();
    
    println!("=== Curve parameter d ===");
    println!("Circomlib d = 168696");
    println!("Arkworks d = 168696/168700 mod q = {}", ark_d_computed);
    
    // Expected from arkworks docs
    let ark_d_expected = BN254Fr::from_str("9706598848417545097372247223557719406784115219466060233080913168975159366771").unwrap();
    println!("Expected d = {}", ark_d_expected);
    println!("Matches: {}", ark_d_computed == ark_d_expected);
    
    // Now the KEY insight: circomlib uses MONTGOMERY form, arkworks uses TWISTED EDWARDS
    // The relationship between them involves a coordinate transformation!
    // 
    // Montgomery: B*v^2 = u^3 + A*u^2 + u
    // Twisted Edwards: a*x^2 + y^2 = 1 + d*x^2*y^2
    //
    // For Baby JubJub:
    // Montgomery: A = 168698, B = 1
    // Twisted Edwards: a = 168700, d = 168696 (circomlib) OR a = 1, d = 168696/168700 (arkworks)
    //
    // The conversion from (a,d) to (1, d/a) is just a rescaling: x_new = sqrt(a) * x_old
    
    println!("\n=== Circomlib vs Arkworks form ===");
    println!("Circomlib:  a*x² + y² = 1 + d*x²y²  with a=168700, d=168696");
    println!("Arkworks:   1*x² + y² = 1 + d'*x²y² with d'=168696/168700");
    println!("These are ISOMORPHIC via x_ark = sqrt(168700) * x_circ");
    
    // Verify Base8 is on circomlib curve (a=168700, d=168696)
    let base_x = BN254Fr::from_str("5299619240641551281634865583518297030282874472190772894086521144482721001553").unwrap();
    let base_y = BN254Fr::from_str("16950150798460657717958625567821834550301663161624707787222815936182638968203").unwrap();
    
    let x2 = base_x * base_x;
    let y2 = base_y * base_y;
    
    // Check circomlib form: 168700*x² + y² = 1 + 168696*x²y²
    let lhs_circ = circ_a * x2 + y2;
    let rhs_circ = BN254Fr::from(1u64) + circ_d * x2 * y2;
    println!("\n=== Base8 on circomlib curve (a=168700, d=168696) ===");
    println!("168700*x² + y² = {}", lhs_circ);
    println!("1 + 168696*x²y² = {}", rhs_circ);
    println!("On curve: {}", lhs_circ == rhs_circ);
    
    // Check arkworks form: 1*x² + y² = 1 + (168696/168700)*x²y²
    // To convert point: x_ark = sqrt(168700) * x_circ, y_ark = y_circ
    let sqrt_a = circ_a.sqrt().expect("168700 should be a quadratic residue");
    println!("\n=== Converting Base8 to arkworks form ===");
    println!("sqrt(168700) = {}", sqrt_a);
    
    let base_x_ark = sqrt_a * base_x;
    let base_y_ark = base_y; // y unchanged
    
    println!("Arkworks Base8 x = {}", base_x_ark);
    println!("Arkworks Base8 y = {}", base_y_ark);
    
    // Verify on arkworks curve: x² + y² = 1 + d'*x²y²
    let x2_ark = base_x_ark * base_x_ark;
    let y2_ark = base_y_ark * base_y_ark;
    let lhs_ark = x2_ark + y2_ark;
    let rhs_ark = BN254Fr::from(1u64) + ark_d_computed * x2_ark * y2_ark;
    println!("\n=== Transformed Base8 on arkworks curve (a=1, d=d') ===");
    println!("x² + y² = {}", lhs_ark);
    println!("1 + d'*x²y² = {}", rhs_ark);
    println!("On curve: {}", lhs_ark == rhs_ark);
}
