use bjb_bmusig2::poseidon::PoseidonHasher;
use ark_bn254::Fr;

fn main() {
    let hasher = PoseidonHasher::new();
    let inputs: Vec<Fr> = (100u64..108).map(Fr::from).collect();
    let hash = hasher.hash(&inputs);
    println!("Poseidon8 hash of [100,101,102,103,104,105,106,107]:");
    println!("{}", hash);
}
