use ark_secp256k1::{Fr, Projective};
use ark_ec::Group;
use ark_std::UniformRand;
use rand::rngs::OsRng;

pub struct SignerState {
    pub secret_key: Fr,
    pub r1: Fr, // Nonce 1 secret
    pub r2: Fr, // Nonce 2 secret
}

pub struct Signer {
    state: SignerState,
}

impl Signer {
    pub fn new(secret: Fr) -> Self {
        // Pre-generate nonces (In real life, do this per session)
        let mut rng = OsRng;
        Signer {
            state: SignerState {
                secret_key: secret,
                r1: Fr::rand(&mut rng),
                r2: Fr::rand(&mut rng),
            }
        }
    }

    // Round 1 Output: Public Nonces
    pub fn get_public_nonces(&self) -> (Projective, Projective) {
        let g = crate::protocol::circuit_generator();
        (g * self.state.r1, g * self.state.r2)
    }

    // Round 2: Sign
    // Input: 
    // - b: The nonce coefficient (calculated from all public nonces)
    // - c: The blinded challenge (from the user)
    // - a_i: My key aggregation coefficient (from Setup)
    pub fn sign(&self, b: Fr, c: Fr, a_i: Fr) -> Fr {
        // s = r1 + b*r2 + c*a_i*x
        let term1 = self.state.r1;
        let term2 = self.state.r2 * b;
        let term3 = c * a_i * self.state.secret_key;
        
        term1 + term2 + term3
    }
}