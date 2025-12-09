use ark_secp256k1::{Affine, Fr, Projective};
use ark_ec::{CurveGroup, PrimeGroup};
use ark_serialize::CanonicalSerialize;
use sha2::{Digest, Sha256};
use std::ops::Mul;

// Simple DHIES-like Encryption
pub struct Encryption;

#[derive(Clone, Debug)]
pub struct Ciphertext {
    pub ephemeral_pub: Affine, // g^rho
    pub payload: Vec<u8>,      // XORed data
}

impl Encryption {
    pub fn encrypt(
        recipient_pub: &Affine, 
        message: &[u8], // serialized (m, alpha, beta)
        rho: Fr // randomness (provided so we can prove it later!)
    ) -> Ciphertext {
        // 1. Compute Ephemeral Public Key: C0 = rho * G
        let g = Projective::generator();
        let c0 = g.mul(rho).into_affine();

        // 2. Compute Shared Secret: S = rho * P_signer
        let shared_secret = recipient_pub.mul(rho); // Result is Projective
        
        // 3. Derive Key from Shared Secret (KDF)
        // In the circuit, this is done via Poseidon. Here we simulate or use SHA.
        // *CRITICAL*: This logic MUST match the Circom circuit exactly.
        let mut hasher = Sha256::new();
        // Serialize x-coordinate of shared secret using ark_serialize
        let mut bytes = Vec::new();
        shared_secret.into_affine().serialize_compressed(&mut bytes).unwrap();
        hasher.update(&bytes);
        let key_stream = hasher.finalize(); // 32 bytes

        // 4. Encrypt Payload (XOR)
        // Note: For simplicity, assume msg len <= 32 bytes. 
        // Real implementation needs a stream cipher (ChaCha20) or larger hash output.
        let mut encrypted_payload = message.to_vec();
        for i in 0..message.len() {
            if i < key_stream.len() {
                encrypted_payload[i] ^= key_stream[i];
            }
        }

        Ciphertext {
            ephemeral_pub: c0,
            payload: encrypted_payload,
        }
    }
}