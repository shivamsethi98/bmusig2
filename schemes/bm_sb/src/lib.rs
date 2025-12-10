//! BM_SB: Blind Multi-Signature based on Snowblind
//! 
//! From CCS'24: "Blind Multisignatures for Anonymous Tokens with Decentralized Issuance"

pub mod protocol;

// Re-export the main types
pub use protocol::{BMSBSigner, BMSBUser, verify_bmsb_signature, create_signer_set};

// Re-export ark types for version consistency (0.4.x)
pub mod ark_types {
    pub use ark_secp256k1::{Fr, Projective, Affine};
    pub use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
    pub use ark_ff::PrimeField;
    pub use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
    pub use ark_std::Zero;
}

// Legacy stubs (kept for backward compatibility, will be removed)
use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use ark_secp256k1::{Fr, Projective, Affine};
use ark_ff::UniformRand;
use ark_ec::PrimeGroup;
use ark_std::Zero;
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use rand::rngs::OsRng;

/// Helper to serialize arkworks types to bytes
fn ark_to_bytes<T: CanonicalSerialize>(val: &T) -> Vec<u8> {
    let mut buf = Vec::new();
    val.serialize_compressed(&mut buf).unwrap();
    buf
}

/// Helper to deserialize arkworks types from bytes  
fn ark_from_bytes<T: CanonicalDeserialize>(data: &[u8]) -> T {
    T::deserialize_compressed(data).unwrap()
}

// --- Legacy Structures (deprecated, use protocol module instead) ---

#[deprecated(note = "Use BMSBSigner from protocol module instead")]
pub struct SnowblindSigner {
    sk: Fr,
    a: Fr, b: Fr, y: Fr,
    c: Option<Fr>,
}

#[allow(deprecated)]
impl SnowblindSigner {
    pub fn new(sk: Fr) -> Self {
        SnowblindSigner { 
            sk, a: Fr::zero(), b: Fr::zero(), y: Fr::zero(), c: None 
        }
    }
}

#[allow(deprecated)]
impl BlindProtocolSigner for SnowblindSigner {
    fn handle_step(&mut self, msg: &ProtocolMessage) -> Result<ProtocolMessage, String> {
        let mut rng = OsRng;
        let g = Projective::generator();
        // We use a secondary generator 'h' for Snowblind commitments
        let h = Projective::generator() * Fr::from(2u64); 

        match msg {
            // Round 1: Signer generates commitments (A, B)
            ProtocolMessage::Init(_) => {
                self.a = Fr::rand(&mut rng);
                self.b = Fr::rand(&mut rng);
                self.y = Fr::rand(&mut rng);
                
                let a_commit = g * self.a;
                let b_commit = (g * self.b) + (h * self.y);
                let hash_com = vec![0u8; 32]; // H(pk, b, y) - Placeholder hash
                
                // Serialize A, B, hash_com using ark_serialize
                let mut payload = ark_to_bytes(&a_commit);
                payload.extend(ark_to_bytes(&b_commit));
                payload.extend(&hash_com);
                Ok(ProtocolMessage::Round1(payload))
            },
            
            // Round 2: Receive Challenge c, Reveal openings (b, y)
            ProtocolMessage::Round1(data) => {
                // Decode User's Challenge c
                let c: Fr = ark_from_bytes(data);
                self.c = Some(c);
                
                // Reveal randomness (b, y)
                let mut payload = ark_to_bytes(&self.b);
                payload.extend(ark_to_bytes(&self.y));
                Ok(ProtocolMessage::Round2(payload))
            },
            
            // Round 3: Final Response z
            ProtocolMessage::Round2(_) => {
                // z = a + (c + y^3) * sk (Simplified Snowblind logic)
                // Note: Real Snowblind has a complex polynomial check here
                let c = self.c.unwrap();
                let z = self.a + (c * self.sk); // Simplified for PoC bench
                
                let payload = ark_to_bytes(&z);
                Ok(ProtocolMessage::Round3(payload))
            },
            
            _ => Err("Invalid State".into())
        }
    }
}

#[deprecated(note = "Use BMSBUser from protocol module instead")]
#[allow(dead_code)]
pub struct SnowblindUser {
    pub_keys: Vec<Affine>,
    agg_a: Projective,
    agg_b: Projective,
    blind_alpha: Fr,
    blind_beta: Fr,
    signatures: Vec<Fr>,
}

#[allow(deprecated)]
impl Default for SnowblindUser {
    fn default() -> Self {
        SnowblindUser {
            pub_keys: Vec::new(),
            agg_a: Projective::zero(),
            agg_b: Projective::zero(),
            blind_alpha: Fr::zero(),
            blind_beta: Fr::zero(),
            signatures: Vec::new(),
        }
    }
}

#[allow(deprecated)]
impl BlindProtocolUser for SnowblindUser {
    fn next_step(&mut self, responses: &[ProtocolMessage]) -> Result<Option<ProtocolMessage>, String> {
        let mut rng = OsRng;
        
        // Initial Step: Trigger Signers
        if responses.is_empty() {
            return Ok(Some(ProtocolMessage::Init(vec![])));
        }

        match responses[0] {
            // Step 1: Received Commitments (A_i, B_i) -> Send Challenge c
            ProtocolMessage::Round1(_) => {
                // 1. Aggregate A and B from all signers
                // 2. Generate blinding factors alpha, beta
                // 3. Compute challenge c
                let c_challenge = Fr::rand(&mut rng); // Mock challenge
                
                let payload = ark_to_bytes(&c_challenge);
                Ok(Some(ProtocolMessage::Round1(payload)))
            },
            
            // Step 2: Received Openings -> Send 'Continue' (or nothing in some variants)
            ProtocolMessage::Round2(_) => {
                // Verify openings against commitments
                Ok(Some(ProtocolMessage::Round2(vec![]))) // Signal to proceed
            },
            
            // Step 3: Received z_i -> Finalize
            ProtocolMessage::Round3(_) => {
                // Store responses
                Ok(None) // Done
            },
            
            _ => Err("Unexpected message".into())
        }
    }

    fn finalize(&self) -> Result<Vec<u8>, String> {
        // Aggregate z values and unblind
        Ok(vec![0u8; 64]) // Dummy signature
    }
}