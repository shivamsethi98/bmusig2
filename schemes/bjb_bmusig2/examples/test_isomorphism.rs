use bjb_bmusig2::protocol::{generator, scalar_mul, to_affine, BJBFr};
use ark_ec::CurveGroup;
use std::str::FromStr;

fn main() {
    // Get generator in arkworks form
    let g = generator();
    
    // Scalar multiply by 2
    let scalar_2 = BJBFr::from(2u64);
    let g2 = scalar_mul(&scalar_2, &g);
    
    // Convert to circomlib affine for circuit
    let g2_circ = to_affine(&g2);
    
    println!("=== Testing isomorphism fix ===");
    println!("g * 2 (circomlib form for circuit):");
    println!("  x = {}", g2_circ.x);
    println!("  y = {}", g2_circ.y);
    
    println!("\nExpected from circomlibjs:");
    println!("  x = 10031262171927540148667355526369034398030886437092045105752248699557385197826");
    println!("  y = 633281375905621697187330766174974863687049529291089048651929454608812697683");
    
    // Verify
    let expected_x = "10031262171927540148667355526369034398030886437092045105752248699557385197826";
    let expected_y = "633281375905621697187330766174974863687049529291089048651929454608812697683";
    
    let matches = g2_circ.x.to_string() == expected_x && g2_circ.y.to_string() == expected_y;
    println!("\n✅ Matches circomlibjs: {}", matches);
    
    // Test with a larger scalar (the rho from our failing test)
    let rho = BJBFr::from_str("179929036359408306661086139557385773631896944766174085163460043860554401879").unwrap();
    let c0 = scalar_mul(&rho, &g);
    let c0_circ = to_affine(&c0);
    
    println!("\n=== Testing C0 = g * rho ===");
    println!("C0 (circomlib form):");
    println!("  x = {}", c0_circ.x);
    println!("  y = {}", c0_circ.y);
    
    println!("\nExpected from circomlibjs:");
    println!("  x = 21050676075858470469466141309692946468289290449716458036570560819184648294573");
    println!("  y = 10911598342316250395576659459629845710009336249978439994790176210977034378249");
}
