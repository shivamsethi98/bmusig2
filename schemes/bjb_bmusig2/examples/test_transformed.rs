use ark_ed_on_bn254::{EdwardsAffine, EdwardsProjective, Fr as BJBFr};
use ark_bn254::Fr as BN254Fr;
use ark_ec::CurveGroup;
use ark_ff::Field;
use std::str::FromStr;

fn main() {
    // Circomlib Base8 coordinates
    let circ_base_x = BN254Fr::from_str("5299619240641551281634865583518297030282874472190772894086521144482721001553").unwrap();
    let circ_base_y = BN254Fr::from_str("16950150798460657717958625567821834550301663161624707787222815936182638968203").unwrap();
    
    // Transform to arkworks form: x_ark = sqrt(168700) * x_circ
    let sqrt_a = BN254Fr::from(168700u64).sqrt().unwrap();
    let ark_base_x = sqrt_a * circ_base_x;
    let ark_base_y = circ_base_y; // y unchanged
    
    println!("=== Transformed Base8 for arkworks ===");
    println!("x = {}", ark_base_x);
    println!("y = {}", ark_base_y);
    
    // Create arkworks point
    let ark_base = EdwardsAffine::new_unchecked(ark_base_x, ark_base_y);
    let ark_base_proj = EdwardsProjective::from(ark_base);
    
    // Test scalar multiplication consistency
    let scalar_2 = BJBFr::from(2u64);
    let g2_mul = ark_base_proj * scalar_2;
    let g2_add = ark_base_proj + ark_base_proj;
    
    let g2_mul_affine = g2_mul.into_affine();
    let g2_add_affine = g2_add.into_affine();
    
    println!("\n=== Scalar mul vs point addition ===");
    println!("transformed_base * 2:");
    println!("  x = {}", g2_mul_affine.x);
    println!("  y = {}", g2_mul_affine.y);
    println!("transformed_base + transformed_base:");
    println!("  x = {}", g2_add_affine.x);
    println!("  y = {}", g2_add_affine.y);
    println!("g*2 == g+g: {}", g2_mul_affine == g2_add_affine);
    
    // Now we need to convert back to circomlib form for circuit verification
    // x_circ = x_ark / sqrt(168700)
    let inv_sqrt_a = sqrt_a.inverse().unwrap();
    let g2_x_circ = inv_sqrt_a * g2_mul_affine.x;
    let g2_y_circ = g2_mul_affine.y;
    
    println!("\n=== Converted back to circomlib form ===");
    println!("base*2 (circomlib form):");
    println!("  x = {}", g2_x_circ);
    println!("  y = {}", g2_y_circ);
    
    // Expected from circomlibjs: base * 2
    println!("\nExpected from circomlibjs:");
    println!("  x = 10031262171927540148667355526369034398030886437092045105752248699557385197826");
    println!("  y = 633281375905621697187330766174974863687049529291089048651929454608812697683");
}
