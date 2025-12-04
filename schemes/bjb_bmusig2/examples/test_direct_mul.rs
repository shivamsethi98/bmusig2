use ark_ed_on_bn254::{EdwardsProjective, EdwardsAffine, Fr as BJBFr};
use ark_bn254::Fr as BN254Fr;
use ark_ec::CurveGroup;
use std::str::FromStr;

fn main() {
    // circomlib base point (same approach as secp256k1 version)
    let base_x = BN254Fr::from_str("5299619240641551281634865583518297030282874472190772894086521144482721001553").unwrap();
    let base_y = BN254Fr::from_str("16950150798460657717958625567821834550301663161624707787222815936182638968203").unwrap();
    let g = EdwardsProjective::from(EdwardsAffine::new_unchecked(base_x, base_y));
    
    // Test with scalar = 2 (like secp256k1: let c0 = g * rho)
    let scalar_2 = BJBFr::from(2u64);
    let result = g * scalar_2;  // Direct multiplication like secp256k1
    let result_affine = result.into_affine();
    
    println!("Rust g * 2 (direct mul):");
    println!("x = {}", result_affine.x);
    println!("y = {}", result_affine.y);
    
    println!("\nExpected from circomlibjs base * 2:");
    println!("x = 10031262171927540148667355526369034398030886437092045105752248699557385197826");
    println!("y = 633281375905621697187330766174974863687049529291089048651929454608812697683");
    
    // Also try point doubling
    let doubled = g + g;
    let doubled_affine = doubled.into_affine();
    println!("\nRust g + g (point addition):");
    println!("x = {}", doubled_affine.x);
    println!("y = {}", doubled_affine.y);
}
