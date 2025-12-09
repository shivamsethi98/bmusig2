use ark_ed_on_bn254::{EdwardsProjective, EdwardsAffine};
use ark_ec::{CurveGroup, PrimeGroup};

fn main() {
    let g = EdwardsProjective::generator();
    let g_affine: EdwardsAffine = g.into_affine();
    println!("ark Generator.x = {}", g_affine.x);
    println!("ark Generator.y = {}", g_affine.y);
    
    // Circuit uses these base coordinates for EscalarMulFix:
    println!("\nCircuit base[0] = 5299619240641551281634865583518297030282874472190772894086521144482721001553");
    println!("Circuit base[1] = 16950150798460657717958625567821834550301663161624707787222815936182638968203");
}
