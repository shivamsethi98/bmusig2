use ark_secp256k1::{Config, Affine, Projective, Fq, Fr};
use ark_ec::short_weierstrass::SWCurveConfig;
use ark_ec::CurveGroup;
use std::str::FromStr;

fn main() {
    println!("=== Arkworks secp256k1 parameters ===");
    println!("COEFF_A = {}", Config::COEFF_A);
    println!("COEFF_B = {}", Config::COEFF_B);
    
    // Standard secp256k1 parameters
    println!("\n=== Standard secp256k1 parameters ===");
    println!("a = 0");
    println!("b = 7");
    
    // Check if circuit generator is on curve: y² = x³ + ax + b
    let gx = Fq::from_str("65485170049033141755572552932091555440395722142984193594072873483228125624049").unwrap();
    let gy = Fq::from_str("73163377763031141032501259779738441094247887834941211187427503803434828368457").unwrap();
    
    let x3 = gx * gx * gx;
    let ax = Config::COEFF_A * gx;
    let rhs = x3 + ax + Config::COEFF_B;
    let lhs = gy * gy;
    
    println!("\n=== Circuit generator point verification ===");
    println!("y² = {}", lhs);
    println!("x³ + ax + b = {}", rhs);
    println!("Point on curve: {}", lhs == rhs);
    
    // Test scalar multiplication with small scalar
    let g = Affine::new(gx, gy);
    let g_proj = Projective::from(g);
    
    let scalar_2 = Fr::from(2u64);
    let g2_mul = g_proj * scalar_2;
    let g2_add = g_proj + g_proj;
    
    let g2_mul_affine = g2_mul.into_affine();
    let g2_add_affine = g2_add.into_affine();
    
    println!("\n=== Scalar mul vs point addition ===");
    println!("g * 2:");
    println!("  x = {}", g2_mul_affine.x);
    println!("  y = {}", g2_mul_affine.y);
    println!("g + g:");
    println!("  x = {}", g2_add_affine.x);
    println!("  y = {}", g2_add_affine.y);
    println!("g*2 == g+g: {}", g2_mul_affine == g2_add_affine);
}
