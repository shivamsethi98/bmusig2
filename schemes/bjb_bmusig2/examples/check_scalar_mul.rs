use ark_ed_on_bn254::{EdwardsProjective, EdwardsAffine, Fr as BJBFr};
use ark_bn254::Fr as BN254Fr;
use ark_ec::CurveGroup;
use ark_ff::PrimeField;
use std::str::FromStr;

fn main() {
    // circomlib base point
    let base_x = BN254Fr::from_str("5299619240641551281634865583518297030282874472190772894086521144482721001553").unwrap();
    let base_y = BN254Fr::from_str("16950150798460657717958625567821834550301663161624707787222815936182638968203").unwrap();
    let base = EdwardsProjective::from(EdwardsAffine::new_unchecked(base_x, base_y));
    
    // rho as BJB scalar
    let rho = BJBFr::from_str("179929036359408306661086139557385773631896944766174085163460043860554401879").unwrap();
    
    // Compute base * rho
    let c0 = base * rho;
    let c0_affine = c0.into_affine();
    
    println!("Rust C0.x = {}", c0_affine.x);
    println!("Rust C0.y = {}", c0_affine.y);
    
    println!("\nExpected from circomlibjs:");
    println!("C0.x: 21050676075858470469466141309692946468289290449716458036570560819184648294573");
    println!("C0.y: 10911598342316250395576659459629845710009336249978439994790176210977034378249");
    
    // Try with small scalar to see if mul is working
    let scalar_1 = BJBFr::from(1u64);
    let base_times_1 = base * scalar_1;
    let bt1_affine = base_times_1.into_affine();
    println!("\nBase * 1:");
    println!("x = {}", bt1_affine.x);
    println!("y = {}", bt1_affine.y);
    
    let scalar_2 = BJBFr::from(2u64);
    let base_times_2 = base * scalar_2;
    let bt2_affine = base_times_2.into_affine();
    println!("\nBase * 2:");
    println!("x = {}", bt2_affine.x);
    println!("y = {}", bt2_affine.y);
}
