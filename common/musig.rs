use ark_ff::PrimeField;
use ark_secp256k1::{Affine, Fr, Projective};
use ark_serialize::CanonicalSerialize;
use ark_std::Zero;
use sha2::{Digest, Sha256};
use std::ops::Mul;

// 1. Key Aggregation Logic
pub struct KeyAggregator;

impl KeyAggregator {
    // Computes the "Key Aggregation Coefficient" a_i = H(L, X_i)
    // L: List of all public keys
    // X_i: The specific key we are weighting
    fn compute_coefficient(all_keys: &[Affine], key_i: &Affine) -> Fr {
        let mut hasher = Sha256::new();
        // Hash the entire list L to bind context
        for key in all_keys {
            hasher.update(b"KeyList"); 
            // Serialize using ark_serialize
            let mut bytes = Vec::new();
            key.serialize_compressed(&mut bytes).unwrap();
            hasher.update(&bytes);
        }
        // Hash the specific key
        hasher.update(b"KeyInstance");
        let mut bytes_i = Vec::new();
        key_i.serialize_compressed(&mut bytes_i).unwrap();
        hasher.update(&bytes_i);
        
        let result = hasher.finalize();
        // Convert hash bytes to Scalar Field (Fr)
        Fr::from_be_bytes_mod_order(&result)
    }

    // Computes X_agg = Sum( a_i * X_i )
    pub fn aggregate_keys(keys: &[Affine]) -> Projective {
        let mut agg_key = Projective::zero(); // Identity point
        
        for key in keys {
            let a_i = Self::compute_coefficient(keys, key);
            // Convert Affine key to Projective for math, multiply by coeff
            let weighted_key = key.mul(a_i); 
            agg_key += weighted_key;
        }
        agg_key
    }
}