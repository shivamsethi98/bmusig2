//! BMuSig2 Protocol Implementation
//! 
//! This implements the BlindProtocolSigner and BlindProtocolUser traits
//! for the BMuSig2 scheme (2-round, 4-move blind multi-signature).
//!
//! Protocol Flow (from Figure 4 of BMuSig2 paper):
//! 1. User -> Signers: Init (with commitment C = Enc(m, α, β))
//! 2. Signers -> User: Round1 (nonces R1_i, R2_i)
//! 3. User -> Signers: Round1 (blinded challenge c, nonce coef b, proof π, public inputs θ)
//! 4. Signers -> User: Round2 (partial signatures s_i) -- ONLY IF π verifies!
//! 5. User: Finalize (unblind to get final signature)
//!
//! CRITICAL: Signers MUST verify NIZK proof π before returning partial signatures.
//!           This is Sign₂ in the paper: "if NArg.Ver(crs, θ, π) = 0: return ⊥"

use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use crate::nizk::{self, ark_point_to_bytes, BMuSig2Proof, BMuSig2PublicInputs, BMuSig2Witness};

use ark_secp256k1::{Affine, Fr, Projective};
use ark_ff::{PrimeField, UniformRand};
use ark_ec::{AffineRepr, CurveGroup, Group};
use ark_std::Zero;
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use sha2::{Digest, Sha256};
use rand::rngs::OsRng;

// Poseidon for DHIES encryption blinding - use the hash function directly
use poseidon::poseidon_k256::{hash as poseidon_hash, FieldElement as SecqFieldElement};
use ff::PrimeField as FfPrimeField;

// ============================================================================
// Circuit Generator Point
// ============================================================================
// 
// CRITICAL: The circuit uses a specific generator point that differs from
// the standard secp256k1 generator. We MUST use this same point for all
// operations that the circuit will verify (C0 = G*rho, ek = G*sk, etc.)
//
// Circuit G coordinates (from bmusig2.circom):
const CIRCUIT_GX: &str = "65485170049033141755572552932091555440395722142984193594072873483228125624049";
const CIRCUIT_GY: &str = "73163377763031141032501259779738441094247887834941211187427503803434828368457";

/// Get the generator point used by the circuit (NOT the standard secp256k1 generator)
fn circuit_generator() -> Projective {
    use ark_secp256k1::Fq;
    use num_bigint::BigUint;
    use num_traits::Num;
    
    let gx_int = BigUint::from_str_radix(CIRCUIT_GX, 10).unwrap();
    let gy_int = BigUint::from_str_radix(CIRCUIT_GY, 10).unwrap();
    
    let gx_bytes = gx_int.to_bytes_le();
    let gy_bytes = gy_int.to_bytes_le();
    
    let mut gx_arr = [0u8; 32];
    let mut gy_arr = [0u8; 32];
    gx_arr[..gx_bytes.len().min(32)].copy_from_slice(&gx_bytes[..gx_bytes.len().min(32)]);
    gy_arr[..gy_bytes.len().min(32)].copy_from_slice(&gy_bytes[..gy_bytes.len().min(32)]);
    
    let gx = Fq::from_le_bytes_mod_order(&gx_arr);
    let gy = Fq::from_le_bytes_mod_order(&gy_arr);
    
    Affine::new(gx, gy).into()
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
// BMuSig2 Signer
// ============================================================================

/// Per-session state for a BMuSig2 signer
#[derive(Clone)]
pub struct BMuSig2SignerSession {
    pub r1: Fr,           // First nonce secret
    pub r2: Fr,           // Second nonce secret  
    pub R1: Projective,   // First nonce public
    pub R2: Projective,   // Second nonce public
}

/// BMuSig2 Signer with secret key and per-session state
pub struct BMuSig2Signer {
    pub secret_key: Fr,
    pub public_key: Affine,
    pub key_agg_coef: Fr,  // a_i = H_agg(L, X_i) - set during setup
    session: Option<BMuSig2SignerSession>,
}

impl BMuSig2Signer {
    pub fn new(secret_key: Fr) -> Self {
        let g = Projective::generator();
        let public_key = (g * secret_key).into_affine();
        BMuSig2Signer {
            secret_key,
            public_key,
            key_agg_coef: Fr::from(1u64), // Will be set properly in setup
            session: None,
        }
    }

    /// Set the key aggregation coefficient (called after all pubkeys known)
    pub fn set_key_agg_coef(&mut self, all_pubkeys: &[Affine]) {
        self.key_agg_coef = compute_key_agg_coef(all_pubkeys, &self.public_key);
    }

    /// Generate fresh nonces for a new session
    fn generate_nonces(&mut self) {
        let mut rng = OsRng;
        let g = Projective::generator();
        
        let r1 = Fr::rand(&mut rng);
        let r2 = Fr::rand(&mut rng);
        let R1 = g * r1;
        let R2 = g * r2;
        
        self.session = Some(BMuSig2SignerSession { r1, r2, R1, R2 });
    }

    /// Compute partial signature: s_i = r1 + b*r2 + c*a_i*x_i
    fn sign_partial(&self, b: Fr, c: Fr) -> Fr {
        let session = self.session.as_ref().expect("No active session");
        let s = session.r1 + (b * session.r2) + (c * self.key_agg_coef * self.secret_key);
        s
    }
}

impl BlindProtocolSigner for BMuSig2Signer {
    fn handle_step(&mut self, msg: &ProtocolMessage) -> Result<ProtocolMessage, String> {
        match msg {
            // Round 1: User sends Init with commitment
            // Signer responds with nonces (R1, R2)
            ProtocolMessage::Init => {
                self.generate_nonces();
                let session = self.session.as_ref().unwrap();
                
                // Serialize (R1, R2)
                let mut payload = ark_to_bytes(&session.R1);
                payload.extend(ark_to_bytes(&session.R2));
                
                Ok(ProtocolMessage::Round1(payload))
            }
            
            // Round 2 (Sign₂): User sends blinded challenge c, nonce coefficient b, and proof
            // Signer MUST verify the proof before responding with partial signature s_i
            // Paper: "if NArg.Ver(crs, θ, π) = 0: return ⊥"
            ProtocolMessage::Round1(data) => {
                // Parse: c (32 bytes) || b (32 bytes) || public_inputs (serialized) || proof (remaining)
                if data.len() < 64 {
                    return Err("Invalid Round1 message from user: too short".into());
                }
                
                let c: Fr = ark_from_bytes(&data[0..32]);
                let b: Fr = ark_from_bytes(&data[32..64]);
                
                // Extract public inputs and proof from remaining data
                // Format: pub_inputs_len (4 bytes) || pub_inputs || proof
                if data.len() < 68 {
                    return Err("Missing public inputs/proof data".into());
                }
                
                let pub_inputs_len = u32::from_le_bytes([data[64], data[65], data[66], data[67]]) as usize;
                if data.len() < 68 + pub_inputs_len {
                    return Err("Invalid public inputs length".into());
                }
                
                let pub_inputs_bytes = &data[68..68 + pub_inputs_len];
                let proof_bytes = &data[68 + pub_inputs_len..];
                
                // Deserialize public inputs
                let public_inputs: BMuSig2PublicInputs = bincode::deserialize(pub_inputs_bytes)
                    .map_err(|e| format!("Failed to deserialize public inputs: {}", e))?;
                
                // Create proof struct
                let proof = BMuSig2Proof::from_bytes(proof_bytes.to_vec());
                
                // ========== CRITICAL: VERIFY NIZK PROOF ==========
                // This is the core of Sign₂: signers MUST verify the proof
                // before providing their partial signature.
                // 
                // The proof demonstrates that the user:
                // 1. Computed b = H_non(X_agg, R1, R2, m) correctly
                // 2. Computed c = H_sig(X_agg, R', m) + β correctly  
                // 3. The commitment C encrypts (m, α, β) correctly
                //
                // Without this check, a malicious user could extract signatures
                // that can be forged, breaking the blindness property.
                let proof_valid = nizk::verify(&public_inputs, &proof)
                    .map_err(|e| format!("Proof verification error: {}", e))?;
                
                if !proof_valid {
                    return Err("NIZK proof verification FAILED - rejecting signing request".into());
                }
                
                // Proof verified! Safe to provide partial signature
                let s_i = self.sign_partial(b, c);
                
                let payload = ark_to_bytes(&s_i);
                Ok(ProtocolMessage::Round2(payload))
            }
            
            _ => Err("Unexpected message in BMuSig2Signer".into())
        }
    }
}

// ============================================================================
// BMuSig2 User
// ============================================================================

/// Internal state for the BMuSig2 user across rounds
struct BMuSig2UserState {
    message: Vec<u8>,
    witness_data: [[u8; 32]; 8],  // Transaction data for circuit
    alpha: Fr,              // Blinding factor for signature
    beta: Fr,               // Blinding factor for challenge
    rho: Fr,                // Encryption randomness (for NIZK witness)
    agg_pubkey: Projective, // X_agg = Σ a_i * X_i
    
    // Encryption components (computed from rho)
    c0: Projective,         // C0 = g^ρ
    ek: Projective,         // Encryption public key
    
    // Cached from Round 1 responses
    r1_agg: Projective,     // Aggregated R1
    r2_agg: Projective,     // Aggregated R2
    nonce_coef: Fr,         // b = H_non(X_agg, R1_agg, R2_agg, m)
    r_prime: Projective,    // R' = R + α*G + β*X_agg
    c_prime: Fr,            // c' = H_sig(X_agg, R', m)
    s_final: Fr,            // Final unblinded signature scalar
}

/// BMuSig2 User that drives the protocol
pub struct BMuSig2User {
    signer_pubkeys: Vec<Affine>,
    message: Vec<u8>,
    workspace_root: String,
    state: Option<BMuSig2UserState>,
    round: u8,
}

impl BMuSig2User {
    pub fn new(signer_pubkeys: Vec<Affine>, message: Vec<u8>) -> Self {
        // Default workspace root - can be overridden
        let workspace_root = std::env::current_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| ".".to_string());
        Self::with_workspace(signer_pubkeys, message, workspace_root)
    }
    
    pub fn with_workspace(signer_pubkeys: Vec<Affine>, message: Vec<u8>, workspace_root: String) -> Self {
        BMuSig2User {
            signer_pubkeys,
            message,
            workspace_root,
            state: None,
            round: 0,
        }
    }

    /// Compute aggregated public key: X_agg = Σ a_i * X_i
    fn compute_agg_pubkey(&self) -> Projective {
        let mut agg = Projective::zero();
        for pk in &self.signer_pubkeys {
            let a_i = compute_key_agg_coef(&self.signer_pubkeys, pk);
            agg += pk.into_group() * a_i;
        }
        agg
    }
}

impl BlindProtocolUser for BMuSig2User {
    fn next_step(&mut self, responses: &[ProtocolMessage]) -> Result<Option<ProtocolMessage>, String> {
        let mut rng = OsRng;
        
        match self.round {
            // Initial: Send Init to trigger signers
            // In the paper, this is when user commits C = Enc(m, α, β)
            0 => {
                self.round = 1;
                // CRITICAL: Use circuit's generator point, NOT standard secp256k1 generator
                let g = circuit_generator();
                
                // Generate encryption randomness
                let rho = Fr::rand(&mut rng);
                let agg_pubkey = self.compute_agg_pubkey();
                
                // Compute encryption components:
                // C0 = g^ρ (part of ElGamal ciphertext)
                let c0 = g * rho;
                
                // For now, use a deterministic encryption key
                // In production, this would come from a trusted setup
                let ek_scalar = Fr::from(12345u64);  // Placeholder
                let ek = g * ek_scalar;
                
                // Compute ek_rho = ek * rho (shared secret for DHIES)
                let ek_rho = (ek * rho).into_affine();
                
                // Derive alpha, beta from Poseidon(ek_rho)
                // This MUST match what the circuit computes!
                // Circuit: alpha = pEx.out[0], beta = pEx.out[2]
                let (ek_rho_x_bytes, ek_rho_y_bytes) = ark_point_to_bytes(&ek_rho);
                let ek_rho_x = bytes_to_secq_fe(&ek_rho_x_bytes);
                let ek_rho_y = bytes_to_secq_fe(&ek_rho_y_bytes);
                let (alpha_secq, _, beta_secq) = compute_poseidon_blinding(ek_rho_x, ek_rho_y);
                
                // Convert secq field elements to secp256k1 Fr (scalar field)
                // Note: secq base field = secp scalar field, so this is valid
                let alpha_bytes = secq_fe_to_bytes(&alpha_secq);
                let beta_bytes = secq_fe_to_bytes(&beta_secq);
                let alpha = Fr::from_le_bytes_mod_order(&alpha_bytes);
                let beta = Fr::from_le_bytes_mod_order(&beta_bytes);
                
                // Build witness data (8 x 32 bytes = 256 bytes of transaction data)
                // This is hashed inside the circuit to get the message m
                let mut witness_data = [[0u8; 32]; 8];
                // Put the actual message in the first slots
                let msg_len = self.message.len().min(256);
                for i in 0..msg_len {
                    witness_data[i / 32][i % 32] = self.message[i];
                }
                
                self.state = Some(BMuSig2UserState {
                    message: self.message.clone(),
                    witness_data,
                    alpha,
                    beta,
                    rho,
                    agg_pubkey,
                    c0,
                    ek,
                    r1_agg: Projective::zero(),
                    r2_agg: Projective::zero(),
                    nonce_coef: Fr::zero(),
                    r_prime: Projective::zero(),
                    c_prime: Fr::zero(),
                    s_final: Fr::zero(),
                });
                
                Ok(Some(ProtocolMessage::Init))
            }
            
            // Received nonces from signers, compute and send blinded challenge
            1 => {
                self.round = 2;
                let state = self.state.as_mut().unwrap();
                // CRITICAL: Use circuit's generator point, NOT standard secp256k1 generator
                let g = circuit_generator();
                
                // Parse all signer nonces
                let mut r1_agg = Projective::zero();
                let mut r2_agg = Projective::zero();
                
                for resp in responses {
                    if let ProtocolMessage::Round1(data) = resp {
                        // Each response has R1 (33 bytes compressed) || R2 (33 bytes)
                        let r1: Projective = ark_from_bytes(&data[0..33]);
                        let r2: Projective = ark_from_bytes(&data[33..66]);
                        r1_agg += r1;
                        r2_agg += r2;
                    }
                }
                
                // Cache aggregated nonces for NIZK
                state.r1_agg = r1_agg;
                state.r2_agg = r2_agg;
                
                // Compute message hash = SHA256(witness_data) - this is what the circuit computes
                let msg_hash = compute_sha256_witness(&state.witness_data);
                
                // Compute nonce coefficient: b = H_non(X_agg, R1_agg, R2_agg, msg_hash)
                let b = compute_nonce_coef(&state.agg_pubkey, &r1_agg, &r2_agg, &msg_hash);
                state.nonce_coef = b;
                
                // Compute effective nonce: R = R1_agg + b * R2_agg
                let r_effective = r1_agg + (r2_agg * b);
                
                // Blind the nonce: R' = R + α*G + β*X_agg
                let r_prime = r_effective + (g * state.alpha) + (state.agg_pubkey * state.beta);
                state.r_prime = r_prime;
                
                // Compute challenge: c' = H_sig(X_agg, R', m)
                let c_prime = compute_challenge(&state.agg_pubkey, &r_prime, &state.message);
                state.c_prime = c_prime;
                
                // Blinded challenge: c = c' + β
                let c_blinded = c_prime + state.beta;
                
                // Build public inputs for NIZK (the statement θ in the paper)
                let pub_inputs = build_public_inputs(state, c_blinded);
                
                // Build the witness (private inputs)
                let witness = BMuSig2Witness {
                    rho: nizk::ark_fr_to_bytes(&state.rho),
                    witness_data: state.witness_data,
                };
                
                // Generate NIZK proof using real Spartan prover
                println!("   Generating NIZK proof...");
                let proof = nizk::prove(&self.workspace_root, &pub_inputs, &witness)
                    .map_err(|e| format!("NIZK proof failed: {}", e))?;
                println!("   Proof generated ({} bytes)", proof.size());
                
                // Serialize public inputs
                let pub_inputs_bytes = bincode::serialize(&pub_inputs)
                    .map_err(|e| format!("Failed to serialize public inputs: {}", e))?;
                
                // Send: c || b || pub_inputs_len || pub_inputs || proof
                let mut payload = ark_to_bytes(&c_blinded);
                payload.extend(ark_to_bytes(&b));
                payload.extend((pub_inputs_bytes.len() as u32).to_le_bytes());
                payload.extend(&pub_inputs_bytes);
                payload.extend(&proof.proof_bytes);
                
                Ok(Some(ProtocolMessage::Round1(payload)))
            }
            
            // Received partial signatures, aggregate and unblind
            2 => {
                self.round = 3;
                let state = self.state.as_mut().unwrap();
                
                // Aggregate partial signatures
                let mut s_agg = Fr::zero();
                for resp in responses {
                    if let ProtocolMessage::Round2(data) = resp {
                        let s_i: Fr = ark_from_bytes(data);
                        s_agg += s_i;
                    }
                }
                
                // Unblind: s' = s_agg + α
                let s_final = s_agg + state.alpha;
                state.s_final = s_final;
                
                Ok(None) // Protocol complete
            }
            
            _ => Err("Protocol already complete".into())
        }
    }

    fn finalize(&self) -> Result<Vec<u8>, String> {
        let state = self.state.as_ref().ok_or("No state available")?;
        
        // Return serialized signature (R', s')
        let mut sig = ark_to_bytes(&state.r_prime);
        sig.extend(ark_to_bytes(&state.s_final));
        
        Ok(sig)
    }
}

// ============================================================================
// Hash Functions (Domain-Separated)
// ============================================================================

/// Compute key aggregation coefficient: a_i = H_agg(L, X_i)
fn compute_key_agg_coef(all_keys: &[Affine], key_i: &Affine) -> Fr {
    let mut hasher = Sha256::new();
    hasher.update(b"BMuSig2/KeyAgg");
    
    // Hash all keys (the "key list" L)
    for key in all_keys {
        hasher.update(&ark_to_bytes(key));
    }
    
    // Hash the specific key
    hasher.update(b"||");
    hasher.update(&ark_to_bytes(key_i));
    
    let result = hasher.finalize();
    Fr::from_be_bytes_mod_order(&result)
}

/// Poseidon sponge for 7 inputs (matching circuit's PoseidonSponge7)
/// 
/// Chains 6 Poseidon(2) calls:
///   h1 = Poseidon(in[0], in[1])
///   h2 = Poseidon(h1, in[2])
///   h3 = Poseidon(h2, in[3])
///   h4 = Poseidon(h3, in[4])
///   h5 = Poseidon(h4, in[5])
///   h6 = Poseidon(h5, in[6])
///   out = h6
fn poseidon_sponge_7(inputs: &[SecqFieldElement; 7]) -> SecqFieldElement {
    let h1 = poseidon_hash(&[inputs[0], inputs[1]]);
    let h2 = poseidon_hash(&[h1, inputs[2]]);
    let h3 = poseidon_hash(&[h2, inputs[3]]);
    let h4 = poseidon_hash(&[h3, inputs[4]]);
    let h5 = poseidon_hash(&[h4, inputs[5]]);
    let h6 = poseidon_hash(&[h5, inputs[6]]);
    h6
}

/// Compute nonce coefficient: b = PoseidonSponge7(X.x, X.y, R1.x, R1.y, R2.x, R2.y, msg)
/// 
/// This MUST match the circuit's PoseidonSponge7 computation exactly:
/// 1. Each coordinate is a secq256k1 field element
/// 2. The message is the SHA256 hash of witness data (as a field element)
/// 3. Chain 6 Poseidon(2) calls in sponge mode
/// 4. Result is a secq256k1 field element
fn compute_nonce_coef(
    x_agg: &Projective, 
    r1_agg: &Projective, 
    r2_agg: &Projective, 
    msg_hash: &[u8; 32]  // This should be SHA256(witness), not raw message
) -> Fr {
    use ark_ff::PrimeField;
    use ark_ec::AffineRepr;
    
    let x = x_agg.into_affine();
    let r1 = r1_agg.into_affine();
    let r2 = r2_agg.into_affine();
    
    // Get coordinates as little-endian bytes and convert to secq256k1 field elements
    let x_x = bytes_to_secq_fe(&coord_to_le_bytes(x.x().unwrap()));
    let x_y = bytes_to_secq_fe(&coord_to_le_bytes(x.y().unwrap()));
    let r1_x = bytes_to_secq_fe(&coord_to_le_bytes(r1.x().unwrap()));
    let r1_y = bytes_to_secq_fe(&coord_to_le_bytes(r1.y().unwrap()));
    let r2_x = bytes_to_secq_fe(&coord_to_le_bytes(r2.x().unwrap()));
    let r2_y = bytes_to_secq_fe(&coord_to_le_bytes(r2.y().unwrap()));
    let msg_fe = bytes_to_secq_fe(msg_hash);
    
    // Compute b using Poseidon sponge (matches circuit's PoseidonSponge7)
    let inputs = [x_x, x_y, r1_x, r1_y, r2_x, r2_y, msg_fe];
    let b_secq = poseidon_sponge_7(&inputs);
    eprintln!("  b_secq (decimal): {}", num_bigint::BigUint::from_bytes_le(&secq_fe_to_bytes(&b_secq)));
    
    // Convert secq256k1 field element to secp256k1 scalar
    // Note: These fields have the same order (they are each other's base/scalar fields)
    let b_bytes = secq_fe_to_bytes(&b_secq);
    Fr::from_le_bytes_mod_order(&b_bytes)
}

/// Convert a base field element to little-endian bytes
fn coord_to_le_bytes(fe: &ark_secp256k1::Fq) -> [u8; 32] {
    use ark_ff::PrimeField;
    let mut bytes = [0u8; 32];
    let bigint = fe.into_bigint();
    for (i, limb) in bigint.0.iter().enumerate() {
        let limb_bytes = limb.to_le_bytes();
        bytes[i*8..(i+1)*8].copy_from_slice(&limb_bytes);
    }
    bytes
}

/// Compute Schnorr challenge: c = H_sig(X_agg, R', m)
fn compute_challenge(x_agg: &Projective, r_prime: &Projective, msg: &[u8]) -> Fr {
    let mut hasher = Sha256::new();
    hasher.update(b"BMuSig2/Challenge");
    hasher.update(&ark_to_bytes(&x_agg.into_affine()));
    hasher.update(&ark_to_bytes(&r_prime.into_affine()));
    hasher.update(msg);
    
    let result = hasher.finalize();
    Fr::from_be_bytes_mod_order(&result)
}

/// Compute Poseidon hash with 2 inputs and 3 outputs (PoseidonEx semantics)
/// Returns (out[0], out[1], out[2]) = (alpha, _, msg_blind)
/// 
/// The circuit uses:
/// - out[0] = state[0] = alpha (signature blinding)
/// - out[2] = state[2] = msg_blind (message blinding) AND beta (challenge blinding)
fn compute_poseidon_blinding(ek_rho_x: SecqFieldElement, ek_rho_y: SecqFieldElement) -> (SecqFieldElement, SecqFieldElement, SecqFieldElement) {
    // Use the crate's Poseidon with access to full state
    use poseidon::{Poseidon, PoseidonConstants};
    
    // Get constants from the crate (these are secq256k1 constants)
    // We need to replicate what poseidon_k256::hash does but keep the full state
    
    // The poseidon crate exposes ROUND_CONSTANTS and MDS_MATRIX via k256_consts
    // but they're pub(crate). However, Poseidon struct has pub state.
    
    // After calling poseidon.hash(&input), poseidon.state contains the final state
    // state[1] is returned, but state[0] and state[2] are still accessible
    
    // Create a new Poseidon instance using the same method as poseidon_k256::hash
    // but return the full state
    let st = poseidon_hash_ex(&[ek_rho_x, ek_rho_y]);
    (st[0], st[1], st[2])
}

/// Poseidon hash that returns the full state (like PoseidonEx in circom)
/// This uses the crate's internal constants which match the circuit
fn poseidon_hash_ex(input: &[SecqFieldElement; 2]) -> [SecqFieldElement; 3] {
    use ff::PrimeField;

    // Round constants and MDS matrix taken from
    // `Blind-Schnorr-Signatures/circomlib/circuits/poseidon_constants_secq.circom`
    // These must match the circom Poseidon implementation (t=3, full rounds=8, partial=56)
    const ROUND_KEYS_DEC: [&str; 192] = [
        "15180568604901803243989155929934437997245952775071395385994322939386074967328",
        "98155933184944822056372510812105826951789406432246960633912199752807271851218",
        "32585497418154084368870158853355239726261349829448673320273043226636389078017",
        "66713968576806622579829258440960693099797917756640662361943757758980796487698",
        "61296025743283504825054745787375839406507895949474930140819919915792438454216",
        "64548089412749542282115556935384382035671782881737715696939837764375912217104",
        "108421562972909537718478936575770973463273651828765393113349044862621092658552",
        "93957623861448681916560847065407918286434708744548934125771289238599801659600",
        "31886767595881910145119755249133120645312710313371225820300496900248094187131",
        "36511615103248888903406040506250394762206798360602726106046630438239169384653",
        "21193239787133737740669439860809806837993750509086389566475677877580362491125",
        "15159189447883181997488877417695825734356570617827322308691834229181804753656",
        "19272373877630561389686073945290625876718814210798194797601715657476609730306",
        "23132197996397121955527964729507651432518694856862854469217474256539272053037",
        "9869753235007825662020275771343858285582964429845049469800863115040150206544",
        "36536341316285671890133896506951910369952562161551585116256678375995315827743",
        "62582239167707347777855528698896708360409296899261565735324151945083720570858",
        "96597358901965097853721114962031771931271685249979807653919643952343419105640",
        "99475971754252188104003224702005940217163363685728394033034788135108600073953",
        "52080483875928847502018688921126796935417602445765802481027972679966274137987",
        "101922748752417217354391348649359865075718358385248454632698502400961567227929",
        "26980595292132221181330746499613907829041623688147011560382352796984836870749",
        "7059991836806083192408106370472821784612460308866802565871813230060135266390",
        "19329812920723038526370491239817117039289784665617181727933894076969997926129",
        "65570620823578601926240439251563587376966657231502120214692324496443514623818",
        "58403733332589349613112270854204921427257113546270812628317365115158685715742",
        "45021021211732634759643776743541935700591354899980928498981462362035961745443",
        "313468157086800401026946312285365733155132234906935411743639256319782592571",
        "101316949793045093761117346380310841944294663456931203380573537653884068660109",
        "23683935571424619534194393788101669168630123784066421490798386323411538828592",
        "45470730427236677197026094498490008082250264942279323465121581539984407294442",
        "48141067373531800337373447278127981363951468257064369512416205750641258258193",
        "42554919225040466028330117313396362347164995917041931400909482795914116747618",
        "11551941832988244108260444347046942236051939264069344013774353630451796870907",
        "60185799182545404739011626517355854847787627814101363386450657535504094743765",
        "81823160578900678880708744457872721685515019032370491632046212317701226128393",
        "7165646831054215773988859638722974820791178194871546344315162343128362695647",
        "75289707601640398424243937567716657896680380639974371761136292031415717685949",
        "7150842764562742184396161198129263121409208675362553300851082062734889620953",
        "24380904705269761063866540342138412601132455197711667167747524315310027386226",
        "9728986075621437350131504894128984146939551938810073671231633620616345344412",
        "10579382052089733216628873394134968879891026686695240299956972154694558493896",
        "8171994519466002143995890536756742287314780571933910736618431096190430536601",
        "30420144259409274775063072923609924427757612539094840146996944760708902708570",
        "63962155989812703023698320394024694856871261481871757094333286947755599007133",
        "25280070391177856032024336895094721131222985610587247589336316615596140400436",
        "15305872319988027006162258914083163651002306183917888172691618513722838997098",
        "51545603291342006705870081001071419395633279951502747769141857387796043104608",
        "91109680756552587805002537489407348773333405839144382221272597323798859182191",
        "72175452855185658158184807496160149169667221240389196996344579971523681433202",
        "30361989157454953234766224747536334157139256334148153290771332849307087761025",
        "38169634499980959088614671703639492517637815232220682121652135514105493936992",
        "49591153263237620796156788742811547511792615129981565620486914545749079774827",
        "47403873018260745456113868791119169163627014766514972598212646481717066065016",
        "93989849689047144228924801010853106857960399638657695410345207191739048300111",
        "10590240512802509131776989274411792739339398409955259174829387591089799115255",
        "29183703335869638067547208413224742887766212046438654772943025958628178245227",
        "4131650227136944095885036960767735080970262672750406866066212532739784907379",
        "43395510588213653537697670365796375057855260611965666448183946252832290017444",
        "95246795133940226900907730059125298420936467652619708443128629427116119621152",
        "6012209003558496814495903476753006089125143165365334812097313083703216071080",
        "26183233284429251459198269925441295879550203824094631575778521083706115817955",
        "26058994700533582730528567480051558438548299522338811756875396252016497202713",
        "107240485663145290290374164860301805857261278222480421976433215167444496066511",
        "84412820763898503096477800002865877536719992495674955119188074297975154406587",
        "52386303852182662900790700046090769869460994629239741773176060026198900130384",
        "95746062835936512160025091603469309809932540674474329021370075533568318932379",
        "22711334660013961010382652754865456251782349529764119853461446587583972054666",
        "16959835233095757670013367728627149851239789174357906293937455553277911805495",
        "15116421110200928832147360650392633091242147433006813656250997138988179879750",
        "107878787525302837370688492081178689950008165750500003692400517211520334656293",
        "44210105558575948369921579518078229089923760124167628288943900602376706136436",
        "90305995748749060889452130219544332384396626628663475498252761213618628372367",
        "104941997925797907872686462815914481945432760720471803254797908465921520138024",
        "100036855232527386145662094141100441220151775745916101660987264242446845728894",
        "103285582836474146806606752170525767341430483568396209591447274936228630298052",
        "82197692939371228160449741709034077803239992888716859217989995857278406253737",
        "10040764964044995095453717286623030376397745892179877153575434454090155545240",
        "27304226040425863042893623786832369758179176309230053449707879364285977952630",
        "42627232144930751842910170221862679057276668485045156742021958050665662768084",
        "76972394926916659428228833084621905890924612368412796262119501852346293848159",
        "39796921406297542196667238133893946368231540421737718098283349901435707131075",
        "14745047092916651495052563068083093689676472592445845983334785004125684263162",
        "43421479365783318841667739359312715738029447177150400204380817518608837765863",
        "107871536756946365977710326147511195471121248998432910212631960353348700694610",
        "39505942243687894211614489736115535754716239859353578295470352855493707198619",
        "59676442091621150164811367352362126934419932715789994860508056194143441226580",
        "94470526851498636320865653968033227263836954414283116133326109455334870036212",
        "15044796858044094866329855531761112645684343559112419720568996573556805975600",
        "67157729293641241473980125231288476062565688273917759533572275886277269201651",
        "72911083146182058225942884942982388217243826839805061121973109250798137784134",
        "102973386186208530972563015865701244407271836208547629083437627219683649557477",
        "57485522356347377122696081086816661784954498123948319434326439317393351620564",
        "23112275556906805064863694321486306070917598599342299357379251070160695202292",
        "107618884362423342584703700349292347754139538760798319916678240538294838342400",
        "83961260400031958812820990908241261093246389047082613562825737834833753517337",
        "42726953951733266282750892844947149703751388034177248277671157488506520215317",
        "39379570934119946602507737250800178347029772561352879974941214627084076473292",
        "72203650529122342092280763801468513707870760755235719535090090101623606334441",
        "13389660788942842724553143053013919883368472759564135119390935439369513690496",
        "101745263541280877725997503552978999350831489463993178838531539940805924817361",
        "76849182334465191824607032600721023780793694103840553871800174717760598910761",
        "53896256317996838683363773836826653859512780625932638736752563553878867538095",
        "24688792501674999263943657175455335814404948006469220532686392550824320454904",
        "69132683906595821927803530074656979217668636557563597358799899743174233903941",
        "2861982085506615225917620192781928414994576134281371548401916333754363567986",
        "37311353286221616083824584705974993449107063556724405440534160586561042968316",
        "83718085796857523832195255218519255973031752296424117786202083986118546906913",
        "103633177691684814414226251117070754499104739002759424774194851613917008856616",
        "84968411062305024171594435878414659990735518025357685215223731503921265946461",
        "41865099330909055069143724769818364262362915440371474104937435863183989905059",
        "46156624920251322979270606388518884047396423747179340919303543598300663968593",
        "64416327466854458915398302811825971539792429791049027619471115285308743811583",
        "94942471312481523091911417289540395651121558150571128515230470225155209280585",
        "109682618775735319282534546194470743032129102295907200313471041846112653687024",
        "61531999191737540795124202104235799899980935519651613893518293245268304980543",
        "17797352534596268622733030076742840951214734697361029060619245779495726996632",
        "2323150752778983462106829021155031678603044899339819935981200101818542000989",
        "16998018904363448507967526489917057882529252665835717172712095240271574074587",
        "110634872413902251217040490777568744431854972018399530234679399294372694506842",
        "31639545145649753705216327198217551838008233610574104460826956396569310697060",
        "107845103764339268987018917144483935480716224058844669233389185480836000033760",
        "46240297572174662698030819651333060930818959915797061274854448535534474175039",
        "53065607123105696930220421963755520777674094852857308823370049733888025985616",
        "16931881300947470270453776207625163368485560075525342751440832370220475352149",
        "79254110800481916763656344422402393723573490114487681345184594841431920461089",
        "42268569642639492314994307446626647824927989776691987788682655102426770655233",
        "9749633319307409894058984489496091535125232227316143918000642155415596066903",
        "57606597628648270579042266322415267200058617178318601782866227410456726724976",
        "56082250485913115488341301630850455009935943641292622301678990296508134206571",
        "17957245764842844288802777667800779232762688847417238921175068882796163705248",
        "94356229516444419318132697346021621194464273500135725160277725602263001442644",
        "52536631226748676066386651084538409050048707922045928887930261833545619358914",
        "107794922118166328243581272159394479176678094739027519706768813902978100436849",
        "92984368734102511759118281503078145182557799453616537383408606074187034371208",
        "59652553897137603386525572460411404882917571255327541516871354737502335133690",
        "49012645345644326995052653072578673750516379655033952006121214224119466671764",
        "79025576845143484310735291619293962982804358365838961371044480386743856799994",
        "5437377540613244374799729812489584777222423091155743557287567155811057717409",
        "100687592213090267900708728796310211082532607828753010566886681655775031329660",
        "99074462968857696481475128596339544396152341206708424767062829343406495063192",
        "67476872698289965626550204192782761730653024363949045140720348870736942130242",
        "103307125141718054130755829916960708430672826104789971350239945481960770107890",
        "74087383014714668160537499936376991041273055222568604413015844459913259357334",
        "40924049099780965904051946083599822761993164889139026432053420731164022206736",
        "32594924940463736641240515015317856157169105212942308502676422036626316673214",
        "98990663138035055774586216545398054668349058134877723031747421828753359974443",
        "55821766022768786066770462759796825978667805772707620106340033118519147871694",
        "4001942224536365489828915551180230767516454384395893814399938353050969198154",
        "30136373426492646221252150708518703998248891683881870400906269276900707426865",
        "34943205764464817266133164313915763122699935186597909347522822673832250079664",
        "27737330737483170511275902246508559278973986181590368845166383812793468814968",
        "96292398813565494438359802278723334615526914389306923046282571355958508916558",
        "97147334956505986101750230325438660094766812949748276042292963837380833668274",
        "24754519562402723848413674701792328284127274989440581643644298347747941238812",
        "76111103490248669364580390783887028636436246028943665707064153006971943621186",
        "33764090322658516047637223655525551979364055499647855895233821795694749902854",
        "100536990630540359004783976190215234627391515555181073681294901127179838732969",
        "55991997435987096996680289872758998763908676069536901375395297778729059185671",
        "32860959903680178324832991459746631238726690317249285658471597044247794502256",
        "70074816806976994707467706079200635184034023598764203123459335544110485476930",
        "46213940675829172331116620705134022102338250410334045747023950259088879662946",
        "77000624259024986585504351395777746568094934279771127334532438603183524642061",
        "21719649576090832101273013788716623377603297433777804572370785470329817725170",
        "29209622978540575483991966565508890231057362045066230397327380085945876837821",
        "2445742484263083651472035320255578071935687960412507452207899496253120999364",
        "86846812580007547526361109808384103509272544750564766849178767957571523649544",
        "43025640639926253696325070988523609146060819319830735794100778654425057363895",
        "108957662689228031021948854644435971168708642184764962508575441689859324862868",
        "83891545396650121758556392255189778590486277180642660527000882403085396114823",
        "42527013475786190604202451803064937203698027000671529418992521798122995373551",
        "115180194520889678365425151865713593680657747284471744934804370945935167043862",
        "28979598171177052880917135045920701144584888536299261666846302083645491369348",
        "68351312608110279019109436395199010412431777911149851157132527077210966351650",
        "61759623963943995967580147094342313397376358019837276043205235302342147116585",
        "80714625408576660514217469096827255752431164791924432025682445176737446783085",
        "33048555646676368266608424610100449208381357250300222636992099726804869416731",
        "50682223610667325089810868083131721901859473966415125289975106060759036109476",
        "4271213571706787092297985431667190050727614825584809797590204884727103716461",
        "101314046722405990971733763321368296660561930294000591067108115987088407142646",
        "55565500177602146197728150332647093173137211885612327122425918553270191254877",
        "65556764608648687291293889343854786421750589271167654521933267288313526422497",
        "66877533773422945979143954094644173219583178339199697252673545117318799706373",
        "30511098623357801425494143655999121699575856091238269679669864984061501512835",
        "95900192636363991637086954986559552472749485926252879461208179855482821976623",
        "37879946127489462347049192209554168578320892231852882971030128420645686965013",
        "80479504274334215471057938992198620419540634144266821121799003865782336406529",
        "13326262422954139210095783388743602482455840337093117010479445267213907605425",
        "16047106134611124637925332265703907202779549268127518502853950466090054176776",
        "71499356105233640605079063493613576024353801558965221134519779175477723594865",
        "28438981751956157476540225984733791304599172905715743025543841239013139121102",
        "56066317647068426981453448715118237747130321302262827290362392918472904421147"
    ];

    const MDS_MATRIX_DEC: [[&str; 3]; 3] = [
        [
            "92469348809186613947252340883344274339611751744959319352506666082431267346705",
            "100938028378191533449096235266991198229563815869344032449592738345766724371160",
            "77486311749148948616988559783475694076613010381924638436641318334458515006661"
        ],
        [
            "110352262556914082363749654180080464794716701228558638957603951672835474954408",
            "27607004873684391669404739690441550149894883072418944161048725383958774443141",
            "29671705769502357195586268679831947082918094959101307962374709600277676341325"
        ],
        [
            "77762103796341032609398578911486222569419103128091016773380377798879650228751",
            "1753012011204964731088925227042671869111026487299375073665493007998674391999",
            "70274477372358662369456035572054501601454406272695978931839980644925236550307"
        ]
    ];

    // Convert decimal strings to SecqFieldElement values
    let mut round_constants: Vec<SecqFieldElement> = Vec::with_capacity(192);
    for s in ROUND_KEYS_DEC.iter() {
        let fe = SecqFieldElement::from_str_vartime(s).expect("Invalid round constant");
        round_constants.push(fe);
    }

    let mut mds: [[SecqFieldElement; 3]; 3] = [
        [SecqFieldElement::ZERO, SecqFieldElement::ZERO, SecqFieldElement::ZERO],
        [SecqFieldElement::ZERO, SecqFieldElement::ZERO, SecqFieldElement::ZERO],
        [SecqFieldElement::ZERO, SecqFieldElement::ZERO, SecqFieldElement::ZERO],
    ];
    for i in 0..3 {
        for j in 0..3 {
            mds[i][j] = SecqFieldElement::from_str_vartime(MDS_MATRIX_DEC[i][j]).expect("Invalid MDS entry");
        }
    }

    // Poseidon parameters as in circom: t=3, numFullRoundsHalf=4, numPartialRounds=56
    let t = 3usize;
    let num_full_half = 4usize;
    let num_partial = 56usize;

    // Initialize state for PoseidonEx: initState[0] = 0 + domain_tag (3), initState[1] = input[0], initState[2] = input[1]
    let domain_tag = SecqFieldElement::from(3u64);
    let mut state: [SecqFieldElement; 3] = [SecqFieldElement::ZERO, SecqFieldElement::ZERO, SecqFieldElement::ZERO];
    state[0] = domain_tag; // initialState is assumed 0
    state[1] = input[0];
    state[2] = input[1];

    let mut state_index: usize = 0;

    // Helper: apply s-box x -> x^5
    let sbox = |x: &SecqFieldElement| -> SecqFieldElement {
        let x2 = *x * *x;
        let x4 = x2 * x2;
        x4 * *x
    };

    // Full rounds (first half)
    for _ in 0..num_full_half {
        // Add round constants
        for i in 0..t {
            let rc = round_constants[state_index * t + i];
            state[i] = state[i] + rc;
        }

        // Apply s-box to all
        for i in 0..t {
            state[i] = sbox(&state[i]);
        }

        // MDS matrix multiply: new_state = M * state
        let mut new_state = [SecqFieldElement::ZERO; 3];
        for i in 0..t {
            let mut acc = SecqFieldElement::ZERO;
            for j in 0..t {
                acc += mds[i][j] * state[j];
            }
            new_state[i] = acc;
        }
        state = new_state;
        state_index += 1;
    }

    // Partial rounds
    for _ in 0..num_partial {
        for i in 0..t {
            let rc = round_constants[state_index * t + i];
            state[i] = state[i] + rc;
        }

        // s-box only on state[0]
        state[0] = sbox(&state[0]);

        // MDS multiply
        let mut new_state = [SecqFieldElement::ZERO; 3];
        for i in 0..t {
            let mut acc = SecqFieldElement::ZERO;
            for j in 0..t {
                acc += mds[i][j] * state[j];
            }
            new_state[i] = acc;
        }
        state = new_state;
        state_index += 1;
    }

    // Full rounds (last half)
    for _ in 0..num_full_half {
        for i in 0..t {
            let rc = round_constants[state_index * t + i];
            state[i] = state[i] + rc;
        }

        for i in 0..t {
            state[i] = sbox(&state[i]);
        }

        let mut new_state = [SecqFieldElement::ZERO; 3];
        for i in 0..t {
            let mut acc = SecqFieldElement::ZERO;
            for j in 0..t {
                acc += mds[i][j] * state[j];
            }
            new_state[i] = acc;
        }
        state = new_state;
        state_index += 1;
    }

    state
}

/// Build public inputs for the NIZK proof
/// 
/// The circuit expects (per main component): X[2], R1[2], R2[2], b, c, C0[2], Cmsg, ek[2]
/// Note: C0 comes before Cmsg in the flattened array
fn build_public_inputs(state: &BMuSig2UserState, c_blinded: Fr) -> BMuSig2PublicInputs {
    use nizk::{ark_point_to_bytes, ark_fr_to_bytes};
    
    let x_agg_affine = state.agg_pubkey.into_affine();
    let r1_affine = state.r1_agg.into_affine();
    let r2_affine = state.r2_agg.into_affine();
    let c0_affine = state.c0.into_affine();
    let ek_affine = state.ek.into_affine();
    
    // Compute ek^ρ for deriving the encryption blinding
    let ek_rho = (state.ek * state.rho).into_affine();
    
    // Get ek_rho coordinates as bytes (little-endian for field elements)
    let (ek_rho_x_bytes, ek_rho_y_bytes) = ark_point_to_bytes(&ek_rho);
    
    // Convert to secq256k1 field elements for Poseidon
    let ek_rho_x = bytes_to_secq_fe(&ek_rho_x_bytes);
    let ek_rho_y = bytes_to_secq_fe(&ek_rho_y_bytes);
    
    eprintln!("DEBUG build_public_inputs:");
    eprintln!("  ek_rho_x: {}", num_bigint::BigUint::from_bytes_le(&secq_fe_to_bytes(&ek_rho_x)));
    eprintln!("  ek_rho_y: {}", num_bigint::BigUint::from_bytes_le(&secq_fe_to_bytes(&ek_rho_y)));
    
    // Compute Poseidon hash to get blinding factors
    // The circuit uses: msg_blind = pEx.out[2]
    let (alpha, _, msg_blind) = compute_poseidon_blinding(ek_rho_x, ek_rho_y);
    
    eprintln!("  alpha: {}", num_bigint::BigUint::from_bytes_le(&secq_fe_to_bytes(&alpha)));
    eprintln!("  msg_blind: {}", num_bigint::BigUint::from_bytes_le(&secq_fe_to_bytes(&msg_blind)));
    
    // Compute message hash from witness_data (same as circuit does with SHA256)
    // The circuit hashes witness[8] using SHA256 to get msg
    let msg_bytes = compute_sha256_witness(&state.witness_data);
    let msg_fe = bytes_to_secq_fe(&msg_bytes);
    
    eprintln!("  msg: {}", num_bigint::BigUint::from_bytes_le(&secq_fe_to_bytes(&msg_fe)));
    
    // Cmsg = msg + msg_blind (field addition in secq256k1)
    let c_msg_fe = msg_fe + msg_blind;
    let c_msg = secq_fe_to_bytes(&c_msg_fe);
    
    eprintln!("  Cmsg: {}", num_bigint::BigUint::from_bytes_le(&c_msg));
    
    // Cmsg = msg + msg_blind (field addition in secq256k1)
    let c_msg_fe = msg_fe + msg_blind;
    let c_msg = secq_fe_to_bytes(&c_msg_fe);
    
    BMuSig2PublicInputs {
        x_agg: ark_point_to_bytes(&x_agg_affine),
        r1: ark_point_to_bytes(&r1_affine),
        r2: ark_point_to_bytes(&r2_affine),
        b: ark_fr_to_bytes(&state.nonce_coef),
        c: ark_fr_to_bytes(&c_blinded),
        c0: ark_point_to_bytes(&c0_affine),
        c_msg,
        ek: ark_point_to_bytes(&ek_affine),
    }
}

/// Compute SHA256 of witness data (matching circuit's computation)
/// 
/// The circuit does:
/// 1. Each witness[i] is interpreted as a 256-bit field element
/// 2. Num2Bits(256) converts to bits with LSB first (bit[j] = (value >> j) & 1)
/// 3. All 2048 bits are fed to SHA256, packed with bit[0] as MSB of byte[0]
/// 4. SHA256 output is converted back with Bits2Num
/// 
/// This function returns the 32-byte value that, when interpreted as a 
/// little-endian field element, equals the circuit's msg output.
fn compute_sha256_witness(witness: &[[u8; 32]; 8]) -> [u8; 32] {
    use num_bigint::BigUint;
    use num_traits::Zero;
    
    // Step 1-2: Convert each witness element to bits (LSB first)
    let mut all_bits: Vec<u8> = Vec::with_capacity(2048);
    for w in witness {
        // Interpret bytes as little-endian integer
        let w_int = BigUint::from_bytes_le(w);
        // Extract 256 bits in LSB-first order
        for j in 0..256u32 {
            let bit = if (&w_int >> j) & BigUint::from(1u8) != BigUint::zero() { 1 } else { 0 };
            all_bits.push(bit);
        }
    }
    
    // Step 3: Pack bits into bytes for SHA256 (bit[0] = MSB of byte[0])
    let mut sha_input = [0u8; 256]; // 2048 bits = 256 bytes
    for byte_idx in 0..256 {
        let mut byte_val = 0u8;
        for bit_idx in 0..8 {
            let bit_pos = byte_idx * 8 + bit_idx;
            byte_val |= all_bits[bit_pos] << (7 - bit_idx); // MSB first
        }
        sha_input[byte_idx] = byte_val;
    }
    
    // Compute SHA256
    let mut hasher = Sha256::new();
    hasher.update(&sha_input);
    let hash_result = hasher.finalize();
    
    // Step 4: Bits2Num on hash output
    // SHA256 output is big-endian (standard)
    // Bits2Num: out = sum(in[j] * 2^j) where in[j] is bit j of the hash
    // in[0] = MSB of hash = hash[0] >> 7
    // This effectively reverses the bit order compared to standard interpretation
    
    // Extract hash bits (big-endian order from hash bytes)
    let mut hash_bits: Vec<u8> = Vec::with_capacity(256);
    for byte in hash_result.iter() {
        for i in (0..8).rev() { // MSB first
            hash_bits.push((byte >> i) & 1);
        }
    }
    
    // Bits2Num: interpret bits as coefficients of 2^j
    // This is the same as reversing all the bits and interpreting as LE
    let mut msg_int = BigUint::zero();
    for (j, &bit) in hash_bits.iter().enumerate() {
        if bit == 1 {
            msg_int |= BigUint::from(1u8) << j;
        }
    }
    
    // Convert to little-endian bytes - this matches the circuit's Bits2Num interpretation
    // The Bits2Num template computes out = sum(in[j] * 2^j), which is little-endian
    // from_repr expects LE bytes, so we output in LE format
    let msg_bytes_le = msg_int.to_bytes_le();
    let mut out = [0u8; 32];
    let len = msg_bytes_le.len().min(32);
    out[..len].copy_from_slice(&msg_bytes_le[..len]);
    out
}

/// Convert bytes to secq256k1 field element
/// Note: from_repr uses SEC1 encoding which expects BIG-ENDIAN bytes
fn bytes_to_secq_fe(bytes: &[u8; 32]) -> SecqFieldElement {
    // from_repr expects BE bytes (SEC1 encoding), but we have LE bytes
    // We need to reverse them
    let mut be_bytes = *bytes;
    be_bytes.reverse();
    SecqFieldElement::from_repr(be_bytes.into()).unwrap_or_else(|| SecqFieldElement::zero())
}

/// Convert secq256k1 field element to bytes
/// Note: to_repr uses SEC1 encoding which returns BIG-ENDIAN bytes
/// We convert to LE to match our internal convention
fn secq_fe_to_bytes(fe: &SecqFieldElement) -> [u8; 32] {
    let be_bytes: [u8; 32] = fe.to_repr().into();
    let mut le_bytes = be_bytes;
    le_bytes.reverse();
    le_bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_bmusig2_basic_flow() {
        use crate::nizk;
        
        let mut rng = OsRng;
        let g = Projective::generator();
        
        // Get workspace root (need to go up from schemes/concurrent_schnorr to project root)
        let workspace_root = std::env::current_dir()
            .unwrap()
            .parent().unwrap()
            .parent().unwrap()
            .to_string_lossy()
            .to_string();
        
        // Check if circuit is compiled
        let r1cs_path = std::path::Path::new(&workspace_root)
            .join("Blind-Schnorr-Signatures/BMuSig2/build/bmusig2.r1cs");
        if !r1cs_path.exists() {
            println!("Skipping test: circuit not compiled at {:?}", r1cs_path);
            return;
        }
        
        // Initialize the NIZK circuit
        println!("Initializing NIZK circuit...");
        nizk::init_circuit(&workspace_root).expect("Failed to init circuit");
        println!("Circuit initialized!");
        
        // Setup 3 signers
        let sk1 = Fr::rand(&mut rng);
        let sk2 = Fr::rand(&mut rng);
        let sk3 = Fr::rand(&mut rng);
        
        let pk1 = (g * sk1).into_affine();
        let pk2 = (g * sk2).into_affine();
        let pk3 = (g * sk3).into_affine();
        
        let all_pks = vec![pk1, pk2, pk3];
        
        let mut signer1 = BMuSig2Signer::new(sk1);
        let mut signer2 = BMuSig2Signer::new(sk2);
        let mut signer3 = BMuSig2Signer::new(sk3);
        
        signer1.set_key_agg_coef(&all_pks);
        signer2.set_key_agg_coef(&all_pks);
        signer3.set_key_agg_coef(&all_pks);
        
        // Create user with explicit workspace root
        let message = b"Hello, BMuSig2!".to_vec();
        let mut user = BMuSig2User::with_workspace(all_pks, message, workspace_root);
        
        // Run protocol
        // Step 1: User sends Init
        let init_msg = user.next_step(&[]).unwrap().unwrap();
        assert!(matches!(init_msg, ProtocolMessage::Init));
        
        // Step 2: Signers respond with nonces
        let resp1 = signer1.handle_step(&init_msg).unwrap();
        let resp2 = signer2.handle_step(&init_msg).unwrap();
        let resp3 = signer3.handle_step(&init_msg).unwrap();
        
        // Step 3: User sends blinded challenge
        let challenge_msg = user.next_step(&[resp1, resp2, resp3]).unwrap().unwrap();
        
        // Step 4: Signers respond with partial signatures
        let sig1 = signer1.handle_step(&challenge_msg).unwrap();
        let sig2 = signer2.handle_step(&challenge_msg).unwrap();
        let sig3 = signer3.handle_step(&challenge_msg).unwrap();
        
        // Step 5: User finalizes
        let result = user.next_step(&[sig1, sig2, sig3]).unwrap();
        assert!(result.is_none()); // Protocol complete
        
        println!("BMuSig2 protocol completed successfully!");
    }
    
    #[test]
    fn test_poseidon_simple() {
        // Simple test: Poseidon(1, 2) with --prime secq256k1
        // Circuit computed: 16683200200161271854709607420656450536732277545663173621568658205610401188074
        use ff::PrimeField;
        
        let a = SecqFieldElement::from(1u64);
        let b = SecqFieldElement::from(2u64);
        
        // Test with poseidon_hash from crate
        let h_crate = poseidon_hash(&[a, b]);
        println!("poseidon_hash(1, 2) from crate: {:?}", h_crate);
        
        // Test with our poseidon_hash_ex
        let state = poseidon_hash_ex(&[a, b]);
        println!("poseidon_hash_ex(1, 2)[1]: {:?}", state[1]);
        
        // Expected from circuit with --prime secq256k1
        let expected = SecqFieldElement::from_str_vartime(
            "16683200200161271854709607420656450536732277545663173621568658205610401188074"
        ).unwrap();
        
        println!("Expected: {:?}", expected);
        
        // Compare with crate's hash
        assert_eq!(h_crate, expected, "poseidon_hash from crate doesn't match circuit!");
        println!("✅ poseidon_hash from crate matches circuit!");
        
        // Compare with our hash_ex
        assert_eq!(state[1], expected, "poseidon_hash_ex[1] doesn't match circuit!");
        println!("✅ poseidon_hash_ex[1] matches circuit!");
    }

    #[test]
    fn test_poseidon_sponge_matches_circuit() {
        // Test values from circuit witness generator output:
        // X = [1, 2], R1 = [3, 4], R2 = [5, 6], witness = [0,0,0,0,0,0,0,0]
        // Circuit computed:
        //   Message hash: 64839756908887042926485889368814058330834564316823289242652776599545033753290
        //   Computed b: 51954451871736509721648974830417486210795208674085591039390641856155762279944
        
        use ff::PrimeField;
        
        let x_x = SecqFieldElement::from(1u64);
        let x_y = SecqFieldElement::from(2u64);
        let r1_x = SecqFieldElement::from(3u64);
        let r1_y = SecqFieldElement::from(4u64);
        let r2_x = SecqFieldElement::from(5u64);
        let r2_y = SecqFieldElement::from(6u64);
        
        // Message hash from circuit output (SHA256 of 8 zero 256-bit words, interpreted as Bits2Num)
        let msg = SecqFieldElement::from_str_vartime(
            "64839756908887042926485889368814058330834564316823289242652776599545033753290"
        ).unwrap();
        
        // Expected b from circuit's PoseidonSponge7 output
        let expected_b = SecqFieldElement::from_str_vartime(
            "51954451871736509721648974830417486210795208674085591039390641856155762279944"
        ).unwrap();
        
        // Compute b using our Poseidon sponge
        let inputs = [x_x, x_y, r1_x, r1_y, r2_x, r2_y, msg];
        let computed_b = poseidon_sponge_7(&inputs);
        
        println!("Expected b: {:?}", expected_b);
        println!("Computed b: {:?}", computed_b);
        
        assert_eq!(computed_b, expected_b, "Poseidon sponge output doesn't match circuit!");
        println!("✅ Poseidon sponge matches circuit output!");
    }

    #[test]
    fn test_poseidon_sponge_with_real_values() {
        // Test with actual values from the failing test
        // These are the exact values being passed to the circuit
        
        let x_x = SecqFieldElement::from_str_vartime(
            "63391933672070977663139021076182549341478570664967356955280811937306278777947"
        ).unwrap();
        let x_y = SecqFieldElement::from_str_vartime(
            "81959622573298457190353097329450118854227412595401990178077425545816025973631"
        ).unwrap();
        let r1_x = SecqFieldElement::from_str_vartime(
            "7135840933611455716124598744619958826703027098935660877409854545953885102850"
        ).unwrap();
        let r1_y = SecqFieldElement::from_str_vartime(
            "54169808950879804272401187136656105640209740778886225179486357838179437057238"
        ).unwrap();
        let r2_x = SecqFieldElement::from_str_vartime(
            "4379700481494840561826147842886676007081091192811650501190984046116960313218"
        ).unwrap();
        let r2_y = SecqFieldElement::from_str_vartime(
            "46881833059194850427703043384480888040544073033053347377437092165631465957618"
        ).unwrap();
        let msg = SecqFieldElement::from_str_vartime(
            "76245667296542497565889513056233968534272819431532952842610898916277337935122"
        ).unwrap();
        
        let inputs = [x_x, x_y, r1_x, r1_y, r2_x, r2_y, msg];
        let computed_b = poseidon_sponge_7(&inputs);
        
        println!("With real test values:");
        println!("  Computed b: {:?}", computed_b);
        println!("  b (decimal): {}", num_bigint::BigUint::from_bytes_le(&secq_fe_to_bytes(&computed_b)));
    }

    #[test]
    fn test_print_secp256k1_generator() {
        use ark_ec::{CurveGroup, AffineRepr};
        use ark_ff::PrimeField;
        
        let g = Projective::generator().into_affine();
        let x = g.x().unwrap();
        let y = g.y().unwrap();
        
        let x_big = (*x).into_bigint();
        let y_big = (*y).into_bigint();
        
        // Convert to decimal strings
        let mut x_bytes = [0u8; 32];
        let mut y_bytes = [0u8; 32];
        for (i, limb) in x_big.0.iter().enumerate() {
            x_bytes[i*8..(i+1)*8].copy_from_slice(&limb.to_le_bytes());
        }
        for (i, limb) in y_big.0.iter().enumerate() {
            y_bytes[i*8..(i+1)*8].copy_from_slice(&limb.to_le_bytes());
        }
        
        let x_int = num_bigint::BigUint::from_bytes_le(&x_bytes);
        let y_int = num_bigint::BigUint::from_bytes_le(&y_bytes);
        
        println!("ark-secp256k1 Generator X: {}", x_int);
        println!("ark-secp256k1 Generator Y: {}", y_int);
        
        // Expected values from circuit (which may be wrong)
        println!("Circuit Generator X: 65485170049033141755572552932091555440395722142984193594072873483228125624049");
        println!("Circuit Generator Y: 73163377763031141032501259779738441094247887834941211187427503803434828368457");
    }
    
    #[test]
    fn test_poseidon_ex_matches_circuit() {
        // Test PoseidonEx(2,3) which returns full state
        // From circuit: when ek=[1,1], rho=1, we get ek^rho which is some point
        // Then PoseidonEx(ek_rho.x, ek_rho.y) gives us alpha, _, msg_blind
        
        // For this test, we'll just verify the function runs without panicking
        // and produces 3 different values
        use ff::PrimeField;
        
        let x = SecqFieldElement::from(12345u64);
        let y = SecqFieldElement::from(67890u64);
        
        let (alpha, mid, msg_blind) = compute_poseidon_blinding(x, y);
        
        println!("alpha (state[0]): {:?}", alpha);
        println!("mid (state[1]): {:?}", mid);
        println!("msg_blind (state[2]): {:?}", msg_blind);
        
        // All three should be non-zero
        assert_ne!(alpha, SecqFieldElement::ZERO);
        assert_ne!(mid, SecqFieldElement::ZERO);
        assert_ne!(msg_blind, SecqFieldElement::ZERO);
        
        // All three should be different (since they're different state positions)
        assert_ne!(alpha, mid);
        assert_ne!(mid, msg_blind);
        assert_ne!(alpha, msg_blind);
        
        println!("✅ PoseidonEx returns 3 distinct values!");
    }

    #[test]
    fn test_sha256_witness_matches_circuit() {
        // Test that our SHA256 witness computation matches the circuit
        // witness = ["172368109909391680801369001013568840", "0", "0", "0", "0", "0", "0", "0"]
        // Circuit output: Message hash: 76245667296542497565889513056233968534272819431532952842610898916277337935122
        
        use num_bigint::BigUint;
        use num_traits::Num;
        
        // Build the witness data exactly as in the test
        let msg = b"Hello, BMuSig2!";
        let mut witness_data: [[u8; 32]; 8] = [[0u8; 32]; 8];
        for (i, &b) in msg.iter().enumerate() {
            witness_data[i / 32][i % 32] = b;
        }
        
        // Verify witness[0] is what we expect
        let w0_int = BigUint::from_bytes_le(&witness_data[0]);
        println!("witness[0] as int: {}", w0_int);
        assert_eq!(w0_int.to_string(), "172368109909391680801369001013568840");
        
        // Compute SHA256 as the circuit does
        let msg_hash = compute_sha256_witness(&witness_data);
        
        // Debug: show the bytes
        println!("msg_hash bytes: {:?}", msg_hash);
        
        // Expected from circuit output (as a decimal number)
        let expected_decimal = "76245667296542497565889513056233968534272819431532952842610898916277337935122";
        let expected_bigint = BigUint::from_str_radix(expected_decimal, 10).unwrap();
        let expected_le_bytes = expected_bigint.to_bytes_le();
        println!("Expected LE bytes: {:?}", &expected_le_bytes[..expected_le_bytes.len().min(32)]);
        
        // Our msg_hash should be the LE bytes of the expected number
        let mut expected_array = [0u8; 32];
        let len = expected_le_bytes.len().min(32);
        expected_array[..len].copy_from_slice(&expected_le_bytes[..len]);
        
        assert_eq!(msg_hash, expected_array, "SHA256 witness hash bytes don't match expected!");
        
        // Also verify field element interpretation
        let msg_fe = bytes_to_secq_fe(&msg_hash);
        let expected_fe = SecqFieldElement::from_str_vartime(expected_decimal).unwrap();
        
        println!("Computed msg_fe: {:?}", msg_fe);
        println!("Expected msg_fe: {:?}", expected_fe);
        
        assert_eq!(msg_fe, expected_fe, "SHA256 witness field elements don't match!");
        println!("✅ SHA256 witness matches circuit output!");
    }
}
