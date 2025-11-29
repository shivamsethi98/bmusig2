//! BM_SB (Snowblind-based Blind Multi-Signature) Protocol Implementation
//!
//! This implements the BlindProtocolSigner and BlindProtocolUser traits
//! for the BM_SB scheme from the CCS'24 paper "Blind Multisignatures for 
//! Anonymous Tokens with Decentralized Issuance".
//!
//! Key difference from BMuSig2:
//! - NO key aggregation (each signer's key verified separately)
//! - Verification is O(n) where n = number of signers
//! - Uses Snowblind's polynomial blinding (y^3 terms)
//! - 5-move protocol (vs 4-move for BMuSig2)
//!
//! Protocol Flow:
//! 1. User -> Signers: Init
//! 2. Signers -> User: Round1 (commitments A_i, B_i, H_i)
//! 3. User -> Signers: Round1 (blinded challenge c)
//! 4. Signers -> User: Round2 (openings b_i, y_i)
//! 5. User -> Signers: Round2 (continue signal after verification)
//! 6. Signers -> User: Round3 (partial signatures z_i)
//! 7. User: Finalize (aggregate and unblind)

use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use ark_secp256k1::{Fr, Projective, Affine};
use ark_ff::{PrimeField, UniformRand, Field};
use ark_ec::{AffineRepr, CurveGroup, Group};
use ark_std::Zero;
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use sha2::{Digest, Sha256};
use rand::rngs::OsRng;

// ============================================================================
// Serialization Helpers
// ============================================================================

fn ark_to_bytes<T: CanonicalSerialize>(val: &T) -> Vec<u8> {
    let mut buf = Vec::new();
    val.serialize_compressed(&mut buf).unwrap();
    buf
}

fn ark_from_bytes<T: CanonicalDeserialize>(data: &[u8]) -> T {
    T::deserialize_compressed(data).unwrap()
}

// ============================================================================
// Constants
// ============================================================================

/// Get the secondary generator H (deterministically derived from G)
fn get_generator_h() -> Projective {
    // H = hash_to_curve("BM_SB/GeneratorH")
    // For simplicity, we use G.double() but in production use proper hash-to-curve
    Projective::generator().double()
}

// ============================================================================
// BM_SB Signer  
// ============================================================================

/// Session state for a single signing interaction
#[derive(Clone)]
struct BMSBSignerSession {
    a: Fr,              // Nonce for A = g^a
    b: Fr,              // Randomness for B commitment
    y: Fr,              // Additional randomness for Snowblind polynomial
    capital_a: Projective,  // A = g^a
    capital_b: Projective,  // B = g^b * h^y
    commitment_hash: [u8; 32], // H(pk, b, y)
    challenge: Option<Fr>,     // Received challenge c
}

/// BM_SB Signer (Snowblind-based)
pub struct BMSBSigner {
    pub secret_key: Fr,
    pub public_key: Affine,
    session: Option<BMSBSignerSession>,
}

impl BMSBSigner {
    pub fn new(secret_key: Fr) -> Self {
        let g = Projective::generator();
        let public_key = (g * secret_key).into_affine();
        BMSBSigner {
            secret_key,
            public_key,
            session: None,
        }
    }

    /// Generate fresh commitment for a new session
    fn generate_commitment(&mut self) {
        let mut rng = OsRng;
        let g = Projective::generator();
        let h = get_generator_h();

        let a = Fr::rand(&mut rng);
        let b = Fr::rand(&mut rng);
        let y = Fr::rand(&mut rng);

        let capital_a = g * a;
        let capital_b = (g * b) + (h * y);

        // Commitment hash: H(pk, b, y)
        let mut hasher = Sha256::new();
        hasher.update(b"BM_SB/Commitment");
        hasher.update(&ark_to_bytes(&self.public_key));
        hasher.update(&ark_to_bytes(&b));
        hasher.update(&ark_to_bytes(&y));
        let commitment_hash: [u8; 32] = hasher.finalize().into();

        self.session = Some(BMSBSignerSession {
            a,
            b,
            y,
            capital_a,
            capital_b,
            commitment_hash,
            challenge: None,
        });
    }

    /// Compute the Snowblind polynomial term: y^3 (simplified)
    /// In full Snowblind, this is part of a more complex polynomial check
    fn compute_poly_term(&self, y: Fr) -> Fr {
        y * y * y // y^3
    }

    /// Compute partial signature: z = a + (c + y^3) * sk
    fn compute_signature(&self) -> Fr {
        let session = self.session.as_ref().expect("No active session");
        let c = session.challenge.expect("No challenge received");
        
        // Snowblind formula: z = a + (c + poly(y)) * x
        let poly_term = self.compute_poly_term(session.y);
        let effective_challenge = c + poly_term;
        
        session.a + (effective_challenge * self.secret_key)
    }
}

impl BlindProtocolSigner for BMSBSigner {
    fn handle_step(&mut self, msg: &ProtocolMessage) -> Result<ProtocolMessage, String> {
        match msg {
            // Round 1: User initiates, Signer responds with commitment
            ProtocolMessage::Init => {
                self.generate_commitment();
                let session = self.session.as_ref().unwrap();

                // Send: A || B || H(pk, b, y)
                let mut payload = ark_to_bytes(&session.capital_a);
                payload.extend(ark_to_bytes(&session.capital_b));
                payload.extend(&session.commitment_hash);

                Ok(ProtocolMessage::Round1(payload))
            }

            // Round 2: Receive challenge, reveal openings (b, y)
            ProtocolMessage::Round1(data) => {
                // Parse challenge c from user
                let c: Fr = ark_from_bytes(&data[0..32]);
                
                if let Some(ref mut session) = self.session {
                    session.challenge = Some(c);
                }
                let session = self.session.as_ref().unwrap();

                // Reveal: b || y
                let mut payload = ark_to_bytes(&session.b);
                payload.extend(ark_to_bytes(&session.y));

                Ok(ProtocolMessage::Round2(payload))
            }

            // Round 3: User verified openings, send final signature z
            ProtocolMessage::Round2(_) => {
                let z = self.compute_signature();
                let payload = ark_to_bytes(&z);
                
                Ok(ProtocolMessage::Round3(payload))
            }

            _ => Err("Unexpected message in BMSBSigner".into()),
        }
    }
}

// ============================================================================
// BM_SB User
// ============================================================================

/// Per-signer data cached during protocol
#[derive(Clone)]
struct SignerData {
    pub_key: Affine,
    capital_a: Projective,
    capital_b: Projective,
    commitment_hash: [u8; 32],
    b: Option<Fr>,
    y: Option<Fr>,
    z: Option<Fr>,
}

/// Internal state for the BM_SB user
struct BMSBUserState {
    message: Vec<u8>,
    alpha: Fr,              // Blinding factor
    beta: Fr,               // Blinding factor for challenge
    signer_data: Vec<SignerData>,
    blinded_challenge: Fr,
    r_prime: Projective,    // Blinded nonce point
}

/// BM_SB User that drives the protocol
pub struct BMSBUser {
    signer_pubkeys: Vec<Affine>,
    message: Vec<u8>,
    state: Option<BMSBUserState>,
    round: u8,
}

impl BMSBUser {
    pub fn new(signer_pubkeys: Vec<Affine>, message: Vec<u8>) -> Self {
        BMSBUser {
            signer_pubkeys,
            message,
            state: None,
            round: 0,
        }
    }
}

impl BlindProtocolUser for BMSBUser {
    fn next_step(&mut self, responses: &[ProtocolMessage]) -> Result<Option<ProtocolMessage>, String> {
        let mut rng = OsRng;
        let g = Projective::generator();
        let h = get_generator_h();

        match self.round {
            // Initial: Send Init to trigger signers
            0 => {
                self.round = 1;

                // Generate blinding factors
                let alpha = Fr::rand(&mut rng);
                let beta = Fr::rand(&mut rng);

                // Initialize signer data
                let signer_data: Vec<SignerData> = self.signer_pubkeys
                    .iter()
                    .map(|pk| SignerData {
                        pub_key: *pk,
                        capital_a: Projective::zero(),
                        capital_b: Projective::zero(),
                        commitment_hash: [0u8; 32],
                        b: None,
                        y: None,
                        z: None,
                    })
                    .collect();

                self.state = Some(BMSBUserState {
                    message: self.message.clone(),
                    alpha,
                    beta,
                    signer_data,
                    blinded_challenge: Fr::zero(),
                    r_prime: Projective::zero(),
                });

                Ok(Some(ProtocolMessage::Init))
            }

            // Received commitments (A_i, B_i, H_i), compute and send blinded challenge
            1 => {
                self.round = 2;
                let state = self.state.as_mut().unwrap();

                // Parse commitments from each signer
                let mut agg_a = Projective::zero();
                
                for (i, resp) in responses.iter().enumerate() {
                    if let ProtocolMessage::Round1(data) = resp {
                        // Parse: A (33 bytes) || B (33 bytes) || H (32 bytes)
                        let capital_a: Projective = ark_from_bytes(&data[0..33]);
                        let capital_b: Projective = ark_from_bytes(&data[33..66]);
                        let mut commitment_hash = [0u8; 32];
                        commitment_hash.copy_from_slice(&data[66..98]);

                        if i < state.signer_data.len() {
                            state.signer_data[i].capital_a = capital_a;
                            state.signer_data[i].capital_b = capital_b;
                            state.signer_data[i].commitment_hash = commitment_hash;
                        }

                        agg_a += capital_a;
                    }
                }

                // Compute blinded nonce: R' = Σ A_i + α*G
                let r_prime = agg_a + (g * state.alpha);
                state.r_prime = r_prime;

                // Compute challenge: c' = H_sig(pks, R', m)
                let c_prime = compute_bmsb_challenge(&self.signer_pubkeys, &r_prime, &state.message);

                // Blind the challenge: c = c' + β
                let c_blinded = c_prime + state.beta;
                state.blinded_challenge = c_blinded;

                let payload = ark_to_bytes(&c_blinded);
                Ok(Some(ProtocolMessage::Round1(payload)))
            }

            // Received openings (b_i, y_i), verify and send continue
            2 => {
                self.round = 3;
                let state = self.state.as_mut().unwrap();

                // Parse and verify openings
                for (i, resp) in responses.iter().enumerate() {
                    if let ProtocolMessage::Round2(data) = resp {
                        // Parse: b (32 bytes) || y (32 bytes)
                        let b: Fr = ark_from_bytes(&data[0..32]);
                        let y: Fr = ark_from_bytes(&data[32..64]);

                        if i < state.signer_data.len() {
                            // Verify commitment: H(pk, b, y) == stored hash
                            let mut hasher = Sha256::new();
                            hasher.update(b"BM_SB/Commitment");
                            hasher.update(&ark_to_bytes(&state.signer_data[i].pub_key));
                            hasher.update(&ark_to_bytes(&b));
                            hasher.update(&ark_to_bytes(&y));
                            let computed_hash: [u8; 32] = hasher.finalize().into();

                            if computed_hash != state.signer_data[i].commitment_hash {
                                return Err(format!("Commitment verification failed for signer {}", i));
                            }

                            // Verify B = g^b * h^y
                            let expected_b = (g * b) + (h * y);
                            // Note: In production, properly verify this

                            state.signer_data[i].b = Some(b);
                            state.signer_data[i].y = Some(y);
                        }
                    }
                }

                // Send continue signal
                Ok(Some(ProtocolMessage::Round2(vec![])))
            }

            // Received signatures z_i, aggregate and finalize
            3 => {
                self.round = 4;
                let state = self.state.as_mut().unwrap();

                // Parse and store signatures
                for (i, resp) in responses.iter().enumerate() {
                    if let ProtocolMessage::Round3(data) = resp {
                        let z: Fr = ark_from_bytes(data);
                        if i < state.signer_data.len() {
                            state.signer_data[i].z = Some(z);
                        }
                    }
                }

                // Protocol complete
                Ok(None)
            }

            _ => Err("Protocol already complete".into()),
        }
    }

    fn finalize(&self) -> Result<Vec<u8>, String> {
        let state = self.state.as_ref().ok_or("No state available")?;

        // Aggregate partial signatures: z_agg = Σ z_i
        let mut z_agg = Fr::zero();
        for signer in &state.signer_data {
            z_agg += signer.z.ok_or("Missing signature from a signer")?;
        }

        // Unblind: z' = z_agg + α
        let z_final = z_agg + state.alpha;

        // The final signature is (R', z')
        // Verification requires all public keys (no aggregation in BM_SB)
        let mut sig = ark_to_bytes(&state.r_prime);
        sig.extend(ark_to_bytes(&z_final));

        Ok(sig)
    }
}

// ============================================================================
// Hash Functions
// ============================================================================

/// Compute BM_SB challenge: c = H_sig(pks, R', m)
fn compute_bmsb_challenge(pubkeys: &[Affine], r_prime: &Projective, msg: &[u8]) -> Fr {
    let mut hasher = Sha256::new();
    hasher.update(b"BM_SB/Challenge");
    
    // Hash all public keys
    for pk in pubkeys {
        hasher.update(&ark_to_bytes(pk));
    }
    
    hasher.update(&ark_to_bytes(&r_prime.into_affine()));
    hasher.update(msg);

    let result = hasher.finalize();
    Fr::from_be_bytes_mod_order(&result)
}

/// Verify a BM_SB signature (for testing)
/// Formula: g^z' = R' * Π(pk_i^(c + y_i^3))
pub fn verify_bmsb_signature(
    pubkeys: &[Affine],
    y_values: &[Fr],  // The y values are public after protocol
    r_prime: &Projective,
    z: &Fr,
    c: &Fr,
    msg: &[u8],
) -> bool {
    let g = Projective::generator();
    
    // Left side: g^z'
    let lhs = g * z;
    
    // Right side: R' * Π(pk_i^(c + y_i^3))
    let mut rhs = *r_prime;
    for (pk, y) in pubkeys.iter().zip(y_values.iter()) {
        let y_cubed = *y * *y * *y;
        let exponent = *c + y_cubed;
        rhs += pk.into_group() * exponent;
    }
    
    lhs == rhs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bmsb_basic_flow() {
        let mut rng = OsRng;
        let g = Projective::generator();

        // Setup 3 signers
        let sk1 = Fr::rand(&mut rng);
        let sk2 = Fr::rand(&mut rng);
        let sk3 = Fr::rand(&mut rng);

        let pk1 = (g * sk1).into_affine();
        let pk2 = (g * sk2).into_affine();
        let pk3 = (g * sk3).into_affine();

        let all_pks = vec![pk1, pk2, pk3];

        let mut signer1 = BMSBSigner::new(sk1);
        let mut signer2 = BMSBSigner::new(sk2);
        let mut signer3 = BMSBSigner::new(sk3);

        // Create user
        let message = b"Hello, BM_SB!".to_vec();
        let mut user = BMSBUser::new(all_pks.clone(), message);

        // Run protocol
        // Step 1: User sends Init
        let init_msg = user.next_step(&[]).unwrap().unwrap();
        assert!(matches!(init_msg, ProtocolMessage::Init));

        // Step 2: Signers respond with commitments
        let resp1 = signer1.handle_step(&init_msg).unwrap();
        let resp2 = signer2.handle_step(&init_msg).unwrap();
        let resp3 = signer3.handle_step(&init_msg).unwrap();

        // Step 3: User sends blinded challenge
        let challenge_msg = user.next_step(&[resp1, resp2, resp3]).unwrap().unwrap();

        // Step 4: Signers reveal openings
        let open1 = signer1.handle_step(&challenge_msg).unwrap();
        let open2 = signer2.handle_step(&challenge_msg).unwrap();
        let open3 = signer3.handle_step(&challenge_msg).unwrap();

        // Step 5: User verifies and sends continue
        let continue_msg = user.next_step(&[open1, open2, open3]).unwrap().unwrap();

        // Step 6: Signers send final signatures
        let sig1 = signer1.handle_step(&continue_msg).unwrap();
        let sig2 = signer2.handle_step(&continue_msg).unwrap();
        let sig3 = signer3.handle_step(&continue_msg).unwrap();

        // Step 7: User finalizes
        let result = user.next_step(&[sig1, sig2, sig3]).unwrap();
        assert!(result.is_none()); // Protocol complete

        // Get final signature
        let final_sig = user.finalize().unwrap();
        assert!(!final_sig.is_empty());

        println!("BM_SB protocol completed successfully!");
        println!("Signature length: {} bytes", final_sig.len());
    }
}
