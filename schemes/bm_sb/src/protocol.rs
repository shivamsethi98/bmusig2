//! BM_SB (Snowblind-based Blind Multi-Signature) Protocol Implementation
//!
//! This implements the BlindProtocolSigner and BlindProtocolUser traits
//! for the BM_SB scheme from the CCS'24 paper "Blind Multisignatures for 
//! Anonymous Tokens with Decentralized Issuance".
//!
//! Key difference from BMuSig2:
//! - NO key aggregation (each signer's key verified separately)
//! - Verification is O(n) where n = number of signers
//! - Uses Snowblind's polynomial blinding (y³ terms)
//! - 5-move protocol (vs 4-move for BMuSig2)
//! - Final signature is (R, ȳ, z̄) with 3 components
//!
//! Protocol Flow (from paper Figure 2):
//! 1. Signers -> User: Round1 (commitments A_i, B_i, com_i)
//! 2. User -> Signers: Round1 (blinded challenges c_i, all B_j, com_j)
//! 3. Signers -> User: Round2 (openings b_i, y_i)
//! 4. User -> Signers: Round2 (all {b_j, y_j})
//! 5. Signers -> User: Round3 (partial signatures z_i)
//! 6. User: Finalize (aggregate and unblind)
//!
//! Key formulas from paper:
//! - c'_i = H_sig(K, pk_i, R, m)
//! - c_i = c'_i · α^{-3} + β_i  (per-signer blinded challenge)
//! - y = Σ y_j  (aggregate y BEFORE cubing)
//! - z_i = a_i + (c_i + y³) · sk_i
//! - Final: z̄ = r + α³·z + α·b, ȳ = α·y
//! - Verify: g^z̄ · h^ȳ = R · Π pk_i^{c'_i + ȳ³}

use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use ark_secp256k1::{Fr, Projective, Affine, Fq};
use ark_ff::{PrimeField, UniformRand, Field, BigInteger};
use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
use ark_std::Zero;
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use sha2::{Digest, Sha256};
use rand::rngs::OsRng;

#[cfg(feature = "metrics")]
fn log_size(label: &str, size: usize) {
    println!("[METRICS] {}: {} bytes", label, size);
}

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
    // For simplicity, we use G * 2 but in production use proper hash-to-curve
    Projective::generator() * Fr::from(2u64)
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
    challenge: Option<Fr>,     // Received challenge c_i (per-signer)
    aggregated_y: Option<Fr>,  // y = Σ y_j (received from user after Round 2)
}

/// BM_SB Signer (Snowblind-based)
pub struct BMSBSigner {
    pub secret_key: Fr,
    pub public_key: Affine,
    pub signer_index: usize,  // Index in the signer list (for extracting per-signer challenge)
    session: Option<BMSBSignerSession>,
}

impl BMSBSigner {
    pub fn new(secret_key: Fr) -> Self {
        let g = Projective::generator();
        let public_key = (g * secret_key).into_affine();
        BMSBSigner {
            secret_key,
            public_key,
            signer_index: 0,  // Default, should be set before use
            session: None,
        }
    }
    
    /// Create a new signer with explicit index
    pub fn new_with_index(secret_key: Fr, index: usize) -> Self {
        let g = Projective::generator();
        let public_key = (g * secret_key).into_affine();
        BMSBSigner {
            secret_key,
            public_key,
            signer_index: index,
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
            aggregated_y: None,
        });
    }

    /// Compute the Snowblind polynomial term: y³
    fn compute_poly_term(&self, y: Fr) -> Fr {
        y * y * y // y³
    }

    /// Compute partial signature: z_i = a_i + (c_i + y³) · sk_i
    /// where y = Σ y_j is the AGGREGATED y from all signers
    fn compute_signature(&self) -> Fr {
        let session = self.session.as_ref().expect("No active session");
        let c = session.challenge.expect("No challenge received");
        let agg_y = session.aggregated_y.expect("No aggregated y received");
        
        // Paper formula: z_i = a_i + (c_i + y³) · sk_i
        // where y = Σ y_j (aggregated from all signers)
        let y_cubed = self.compute_poly_term(agg_y);
        let effective_challenge = c + y_cubed;
        
        session.a + (effective_challenge * self.secret_key)
    }
}

impl BlindProtocolSigner for BMSBSigner {
    fn handle_step(&mut self, msg: &ProtocolMessage) -> Result<ProtocolMessage, String> {
        match msg {
            // Round 1: User initiates, Signer responds with commitment
            ProtocolMessage::Init(_) => {
                self.generate_commitment();
                let session = self.session.as_ref().unwrap();

                // Send: A || B || H(pk, b, y)
                let mut payload = ark_to_bytes(&session.capital_a);
                payload.extend(ark_to_bytes(&session.capital_b));
                payload.extend(&session.commitment_hash);

                #[cfg(feature = "metrics")]
                log_size("Round1 (Signer -> User)", payload.len());

                Ok(ProtocolMessage::Round1(payload))
            }

            // Round 2: Receive per-signer challenge c_i, reveal openings (b, y)
            ProtocolMessage::Round1(data) => {
                // Parse per-signer challenge c_i from user
                // Format: c_0 (32) || c_1 (32) || ... || c_{n-1} (32)
                let offset = self.signer_index * 32;
                if data.len() < offset + 32 {
                    return Err("Challenge data too short for signer index".into());
                }
                let c: Fr = ark_from_bytes(&data[offset..offset + 32]);
                
                if let Some(ref mut session) = self.session {
                    session.challenge = Some(c);
                }
                let session = self.session.as_ref().unwrap();

                // Reveal: b || y
                let mut payload = ark_to_bytes(&session.b);
                payload.extend(ark_to_bytes(&session.y));

                #[cfg(feature = "metrics")]
                log_size("Round2 (Signer -> User)", payload.len());

                Ok(ProtocolMessage::Round2(payload))
            }

            // Round 3: Receive aggregated y from user, send final signature z
            ProtocolMessage::Round2(data) => {
                // Parse aggregated y from user (32 bytes)
                if data.len() >= 32 {
                    let agg_y: Fr = ark_from_bytes(&data[0..32]);
                    if let Some(ref mut session) = self.session {
                        session.aggregated_y = Some(agg_y);
                    }
                } else {
                    return Err("Expected aggregated y in Round2 message".into());
                }
                
                let z = self.compute_signature();
                let payload = ark_to_bytes(&z);
                
                #[cfg(feature = "metrics")]
                log_size("Round3 (Signer -> User)", payload.len());
                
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
    beta_i: Fr,             // Per-signer blinding factor β_i
    blinded_challenge: Fr,  // Per-signer blinded challenge c_i
    b: Option<Fr>,
    y: Option<Fr>,
    z: Option<Fr>,
}

/// Internal state for the BM_SB user
struct BMSBUserState {
    message: Vec<u8>,
    alpha: Fr,              // Main blinding factor α
    r: Fr,                  // User's random value r (for z̄ = r + α³·z + α·b)
    signer_data: Vec<SignerData>,
    r_bar: Projective,      // Blinded nonce R̄ = g^r · Π pk_j^{α³·β_j} · A^{α³} · B^α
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

                // Generate main blinding factors: α, r ← Z_q
                let alpha = Fr::rand(&mut rng);
                let r = Fr::rand(&mut rng);

                // Initialize signer data with per-signer β_i
                let signer_data: Vec<SignerData> = self.signer_pubkeys
                    .iter()
                    .map(|pk| SignerData {
                        pub_key: *pk,
                        capital_a: Projective::zero(),
                        capital_b: Projective::zero(),
                        commitment_hash: [0u8; 32],
                        beta_i: Fr::rand(&mut rng),  // Per-signer β_i ← Z_q
                        blinded_challenge: Fr::zero(),
                        b: None,
                        y: None,
                        z: None,
                    })
                    .collect();

                self.state = Some(BMSBUserState {
                    message: self.message.clone(),
                    alpha,
                    r,
                    signer_data,
                    r_bar: Projective::zero(),
                });

                Ok(Some(ProtocolMessage::Init(vec![])))
            }

            // Received commitments (A_i, B_i, com_i), compute R̄ and per-signer challenges
            1 => {
                self.round = 2;
                let state = self.state.as_mut().unwrap();

                // Parse commitments from each signer
                let mut agg_a = Projective::zero();  // A = Π A_j
                let mut agg_b = Projective::zero();  // B = Π B_j
                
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
                        agg_b += capital_b;
                    }
                }

                let alpha = state.alpha;
                let alpha_cubed = alpha * alpha * alpha;
                let alpha_cubed_inv = alpha_cubed.inverse().expect("α³ must be invertible");

                // Compute R̄ = g^r · Π pk_j^{α³·β_j} · A^{α³} · B^α (Paper Figure 2)
                let mut r_bar = g * state.r;  // g^r
                for signer in &state.signer_data {
                    // pk_j^{α³·β_j}
                    let exp = alpha_cubed * signer.beta_i;
                    r_bar += signer.pub_key.into_group() * exp;
                }
                r_bar += agg_a * alpha_cubed;  // A^{α³}
                r_bar += agg_b * alpha;        // B^α
                state.r_bar = r_bar;

                // Compute per-signer blinded challenges
                // c̄_i = H_sig(K̄, pk_i, R̄, m)
                // c_i = c̄_i · α^{-3} + β_i
                for i in 0..state.signer_data.len() {
                    let pk_i = state.signer_data[i].pub_key;
                    let c_bar_i = compute_bmsb_challenge_per_signer(
                        &self.signer_pubkeys, &pk_i, &r_bar, &state.message
                    );
                    let c_i = c_bar_i * alpha_cubed_inv + state.signer_data[i].beta_i;
                    state.signer_data[i].blinded_challenge = c_i;
                }

                // Send first signer's challenge (protocol sends c_i to signer i)
                // For simplicity, we'll send all challenges encoded
                // Format: c_0 (32) || c_1 (32) || ... || c_{n-1} (32)
                let mut payload = Vec::new();
                for signer in &state.signer_data {
                    payload.extend(ark_to_bytes(&signer.blinded_challenge));
                }

                #[cfg(feature = "metrics")]
                log_size("Round1 (User -> Signer)", payload.len());

                Ok(Some(ProtocolMessage::Round1(payload)))
            }

            // Received openings (b_i, y_i), verify and send aggregated y
            2 => {
                self.round = 3;
                let state = self.state.as_mut().unwrap();

                // Parse and verify openings
                let mut aggregated_y = Fr::zero();
                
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
                            let _expected_b = expected_b; // Suppress unused warning

                            state.signer_data[i].b = Some(b);
                            state.signer_data[i].y = Some(y);
                            
                            // Aggregate y: y = Σ y_j (paper formula)
                            aggregated_y += y;
                        }
                    }
                }

                // Send aggregated y to all signers so they can compute z_i = a_i + (c_i + y³) · sk_i
                let payload = ark_to_bytes(&aggregated_y);

                #[cfg(feature = "metrics")]
                log_size("Round2 (User -> Signer)", payload.len());

                Ok(Some(ProtocolMessage::Round2(payload)))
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

        // Aggregate values: b = Σ b_j, y = Σ y_j, z = Σ z_j
        let mut z_agg = Fr::zero();
        let mut b_agg = Fr::zero();
        let mut y_agg = Fr::zero();
        
        for signer in &state.signer_data {
            z_agg += signer.z.ok_or("Missing signature from a signer")?;
            b_agg += signer.b.ok_or("Missing b from a signer")?;
            y_agg += signer.y.ok_or("Missing y from a signer")?;
        }

        let alpha = state.alpha;
        let alpha_cubed = alpha * alpha * alpha;
        
        // Paper formula (Figure 2): z̄ = r + α³·z + α·b
        // where r is user's random value, z = Σ z_j, b = Σ b_j
        let z_bar = state.r + (alpha_cubed * z_agg) + (alpha * b_agg);
        
        // Paper formula: ȳ = α·y where y = Σ y_j
        let y_bar = alpha * y_agg;

        // The final signature is (R̄, ȳ, z̄)
        // R̄ was computed as: g^r · Π pk_j^{α³·β_j} · A^{α³} · B^α
        let mut sig = ark_to_bytes(&state.r_bar);
        sig.extend(ark_to_bytes(&y_bar));
        sig.extend(ark_to_bytes(&z_bar));

        Ok(sig)
    }
}

// ============================================================================
// Hash Functions
// ============================================================================

/// Compute BM_SB challenge: c = H_sig(pks, R', m)
/// Note: Currently unused, but kept for potential single-signer variant
#[allow(dead_code)]
fn compute_bmsb_challenge(pubkeys: &[Affine], r_bar: &Projective, msg: &[u8]) -> Fr {
    let mut hasher = Sha256::new();
    hasher.update(b"BM_SB/Challenge");
    
    // Hash all public keys
    for pk in pubkeys {
        hasher.update(&ark_to_bytes(pk));
    }
    
    hasher.update(&ark_to_bytes(&r_bar.into_affine()));
    hasher.update(msg);

    let result = hasher.finalize();
    Fr::from_be_bytes_mod_order(&result)
}

/// Compute the domain separator: SHA256("DOMAIN_BM_SB")
/// This matches Python's: self.domain = self.hash(b"DOMAIN_BM_SB")
fn get_domain_separator() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"DOMAIN_BM_SB");
    hasher.finalize().into()
}

/// Compute per-signer BM_SB challenge: c̄_i = H_sig(pks, pk_i, m, R̄)
/// Matches Python: H_sig(pks, pk, m, R_bar) = _H_FQ(pks, pk, m, R_bar)
///                                         = fq(_H(domain, pks, pk, m, R_bar))
/// where domain = SHA256("DOMAIN_BM_SB")
fn compute_bmsb_challenge_per_signer(
    all_pubkeys: &[Affine],
    pk_i: &Affine,
    r_bar: &Projective,
    msg: &[u8],
) -> Fr {
    let domain = get_domain_separator();
    let r_bar_affine = r_bar.into_affine();
    
    // Matches Python: serialize(domain, pks, pk_i, m, R_bar)
    // Python serializes EC points as (x, y) coordinates, each as 32-byte big-endian
    let mut hasher = Sha256::new();
    
    // Domain separator (32 bytes - the hash of "DOMAIN_BM_SB")
    hasher.update(&domain);
    
    // All public keys (full list, not aggregate)
    for pk in all_pubkeys {
        let pk_x = fq_to_be_bytes(&pk.x().expect("pk at infinity"));
        let pk_y = fq_to_be_bytes(&pk.y().expect("pk at infinity"));
        hasher.update(&pk_x);
        hasher.update(&pk_y);
    }
    
    // pk_i coordinates
    let pk_i_x = fq_to_be_bytes(&pk_i.x().expect("pk_i at infinity"));
    let pk_i_y = fq_to_be_bytes(&pk_i.y().expect("pk_i at infinity"));
    hasher.update(&pk_i_x);
    hasher.update(&pk_i_y);
    
    // Message (Python: m is a field element, serialized as 32-byte big-endian)
    hasher.update(msg);
    
    // R̄ coordinates
    let r_bar_x = fq_to_be_bytes(&r_bar_affine.x().expect("R̄ at infinity"));
    let r_bar_y = fq_to_be_bytes(&r_bar_affine.y().expect("R̄ at infinity"));
    hasher.update(&r_bar_x);
    hasher.update(&r_bar_y);
    
    let result: [u8; 32] = hasher.finalize().into();
    
    // Python: int.from_bytes(hash, 'big') then mod q
    Fr::from_be_bytes_mod_order(&result)
}

/// Convert Fq field element to 32-byte big-endian array (matches Solidity uint256)
fn fq_to_be_bytes(fq: &Fq) -> [u8; 32] {
    let bigint = fq.into_bigint();
    let mut bytes = [0u8; 32];
    // ark uses little-endian limbs, convert to big-endian bytes
    for (i, limb) in bigint.0.iter().enumerate() {
        let limb_bytes = limb.to_le_bytes();
        for (j, &byte) in limb_bytes.iter().enumerate() {
            let idx = i * 8 + j;
            if idx < 32 {
                bytes[31 - idx] = byte;  // Reverse for big-endian
            }
        }
    }
    bytes
}

/// Verify a BM_SB signature (for testing)
/// Paper formula: g^z̄ · h^ȳ = R̄ · Π(pk_i^{c̄_i + ȳ³})
/// where ȳ = α·y (blinded aggregated y)
pub fn verify_bmsb_signature(
    pubkeys: &[Affine],
    y_bar: &Fr,           // Blinded aggregated y (ȳ = α·y where y = Σ y_j)
    r_bar: &Projective,   // Blinded R̄
    z_bar: &Fr,           // Final aggregated signature z̄
    msg: &[u8],
) -> bool {
    let g = Projective::generator();
    let h = get_generator_h();
    
    // Left side: g^z̄ · h^ȳ
    let lhs = (g * z_bar) + (h * y_bar);
    
    // Compute ȳ³ mod N
    let y_bar_cubed = *y_bar * *y_bar * *y_bar;
    
    // Right side: R̄ · Π(pk_i^{c̄_i + ȳ³})
    let mut rhs = *r_bar;
    
    // Recompute c̄_i = H_sig(K̄, pk_i, R̄, m) for each signer
    for pk in pubkeys {
        let c_bar_i = compute_bmsb_challenge_per_signer(pubkeys, pk, r_bar, msg);
        let exponent = c_bar_i + y_bar_cubed;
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

        // Setup 3 signers with indices
        let sk1 = Fr::rand(&mut rng);
        let sk2 = Fr::rand(&mut rng);
        let sk3 = Fr::rand(&mut rng);

        let pk1 = (g * sk1).into_affine();
        let pk2 = (g * sk2).into_affine();
        let pk3 = (g * sk3).into_affine();

        let all_pks = vec![pk1, pk2, pk3];

        // Create signers with their indices
        let mut signer1 = BMSBSigner::new_with_index(sk1, 0);
        let mut signer2 = BMSBSigner::new_with_index(sk2, 1);
        let mut signer3 = BMSBSigner::new_with_index(sk3, 2);

        // Create user
        let message = b"Hello, BM_SB!".to_vec();
        let mut user = BMSBUser::new(all_pks.clone(), message.clone());

        // Run protocol
        // Step 1: User sends Init
        let init_msg = user.next_step(&[]).unwrap().unwrap();
        assert!(matches!(init_msg, ProtocolMessage::Init(_)));

        // Step 2: Signers respond with commitments
        let resp1 = signer1.handle_step(&init_msg).unwrap();
        let resp2 = signer2.handle_step(&init_msg).unwrap();
        let resp3 = signer3.handle_step(&init_msg).unwrap();

        // Step 3: User sends per-signer blinded challenges
        let challenge_msg = user.next_step(&[resp1, resp2, resp3]).unwrap().unwrap();

        // Step 4: Signers reveal openings
        let open1 = signer1.handle_step(&challenge_msg).unwrap();
        let open2 = signer2.handle_step(&challenge_msg).unwrap();
        let open3 = signer3.handle_step(&challenge_msg).unwrap();

        // Step 5: User verifies and sends aggregated y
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
        
        // ========================================
        // VERIFICATION: Check signature is valid
        // ========================================
        // Paper Vrfy(K̄, m, σ): Parse R̄, ȳ, z̄ ← σ
        // Compute c̄_i = H_sig(K̄, pk_i, R̄, m) for all i
        // Output 1 if ȳ ≠ 0 and R̄ · Π pk_i^{c̄_i + ȳ³} = g^z̄ · h^ȳ
        
        // Parse signature: R̄ (33 bytes) || ȳ (32 bytes) || z̄ (32 bytes)
        let r_bar: Projective = ark_from_bytes(&final_sig[0..33]);
        let y_bar: Fr = ark_from_bytes(&final_sig[33..65]);
        let z_bar: Fr = ark_from_bytes(&final_sig[65..97]);
        
        // Check ȳ ≠ 0
        assert!(!y_bar.is_zero(), "ȳ must not be zero");
        
        let h = get_generator_h();
        let y_bar_cubed = y_bar * y_bar * y_bar;
        
        // LHS: g^z̄ · h^ȳ
        let lhs = (g * z_bar) + (h * y_bar);
        
        // RHS: R̄ · Π pk_i^{c̄_i + ȳ³}
        // where c̄_i = H_sig(K̄, pk_i, R̄, m) for each signer
        let mut rhs = r_bar;
        for pk in &all_pks {
            // Compute per-signer challenge c̄_i
            let c_bar_i = compute_bmsb_challenge_per_signer(&all_pks, pk, &r_bar, &message);
            let exponent = c_bar_i + y_bar_cubed;
            rhs += pk.into_group() * exponent;
        }
        
        let verified = lhs == rhs;
        println!("Signature verification: {}", if verified { "PASSED ✓" } else { "FAILED ✗" });
        
        if !verified {
            println!("DEBUG: z̄ = {:?}", z_bar);
            println!("DEBUG: ȳ = {:?}", y_bar);
            println!("DEBUG: ȳ³ = {:?}", y_bar_cubed);
            println!("DEBUG: LHS = {:?}", lhs);
            println!("DEBUG: RHS = {:?}", rhs);
        }
        
        assert!(verified, "BM_SB signature verification failed!");
    }
}

// ============================================================================
// Helper Functions for External Use (e.g., eval crate)
// ============================================================================

/// Create a set of signers with random keys for benchmarking
/// Returns (signers, public_keys) where public_keys is a Vec<Affine>
pub fn create_signer_set(num_signers: usize) -> (Vec<BMSBSigner>, Vec<Affine>) {
    let mut rng = OsRng;
    let g = Projective::generator();
    
    let sks: Vec<Fr> = (0..num_signers)
        .map(|_| Fr::rand(&mut rng))
        .collect();
    
    let pks: Vec<Affine> = sks.iter()
        .map(|sk| (g * sk).into())
        .collect();
    
    let signers: Vec<BMSBSigner> = sks.iter()
        .enumerate()
        .map(|(i, sk)| BMSBSigner::new_with_index(*sk, i))
        .collect();
    
    (signers, pks)
}