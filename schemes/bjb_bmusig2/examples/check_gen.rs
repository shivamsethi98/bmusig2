use ark_ed_on_bn254::{EdwardsProjective, EdwardsAffine};
use ark_bn254::Fr as BN254Fr;
use ark_ec::{CurveGroup, AffineRepr};
use ark_ff::PrimeField;
use std::str::FromStr;

fn main() {
    // circomlib base point coordinates
    let x = BN254Fr::from_str("5299619240641551281634865583518297030282874472190772894086521144482721001553").unwrap();
    let y = BN254Fr::from_str("16950150798460657717958625567821834550301663161624707787222815936182638968203").unwrap();
    
    println!("circomlib Base8:");
    println!("  x = {}", x);
    println!("  y = {}", y);
    
    // Check if this point is on the curve
    let point = EdwardsAffine::new_unchecked(x, y);
    println!("\nPoint created (unchecked): ({}, {})", point.x, point.y);
    
    // Verify it's on the curve by checking the curve equation
    // Baby Jubjub: a*x^2 + y^2 = 1 + d*x^2*y^2
    // where a = 168700/168696 and d = 168696/168700 (approximately)
    
    // Actually let's just try scalar mul and see what happens
    let g = EdwardsProjective::from(point);
    
    // Multiply by 1
    let scalar_one = ark_ed_on_bn254::Fr::from(1u64);
    let g_times_1 = g * scalar_one;
    let g_times_1_affine = g_times_1.into_affine();
    println!("\nBase * 1:");
    println!("  x = {}", g_times_1_affine.x);
    println!("  y = {}", g_times_1_affine.y);
    
    // Check if same
    println!("\nSame as input? {}", g_times_1_affine.x == x && g_times_1_affine.y == y);
    
    // Multiply by 2
    let scalar_two = ark_ed_on_bn254::Fr::from(2u64);
    let g_times_2 = g * scalar_two;
    let g_times_2_affine = g_times_2.into_affine();
    println!("\nBase * 2:");
    println!("  x = {}", g_times_2_affine.x);
    println!("  y = {}", g_times_2_affine.y);
    
    // Also check g + g
    let g_plus_g = g + g;
    let g_plus_g_affine = g_plus_g.into_affine();
    println!("\nBase + Base:");
    println!("  x = {}", g_plus_g_affine.x);
    println!("  y = {}", g_plus_g_affine.y);
    
    // Check if on curve using the curve equation
    // a*x^2 + y^2 = 1 + d*x^2*y^2
    // For BJB: a = -1 (mod p), d = 168696/168700 (mod p)
    // Actually arkworks uses a different form. Let's check is_on_curve
    println!("\nIs original point on curve? {}", point.is_on_curve());
    println!("Is g*1 on curve? {}", g_times_1_affine.is_on_curve());
    println!("Is g*2 on curve? {}", g_times_2_affine.is_on_curve());
}
