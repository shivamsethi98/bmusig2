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
use crate::nizk::{self, BMuSig2Proof, BMuSig2PublicInputs, BMuSig2Witness, ark_point_to_bytes};
use crate::helpers::*;

use ark_secp256k1::{Affine, Fr, Projective};
use ark_ff::{PrimeField, UniformRand};
use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
use ark_std::Zero;
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use sha2::{Digest, Sha256};
use rand::rngs::OsRng;

// Poseidon for DHIES encryption blinding - use the hash function directly
use poseidon::poseidon_k256::{hash as poseidon_hash, FieldElement as SecqFieldElement};
use ff::PrimeField as FfPrimeField;

// ============================================================================
// BMuSig2 Signer
// ============================================================================

/// Per-session state for a BMuSig2 signer
#[derive(Clone)]
#[allow(non_snake_case)]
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
    pub commitment: Option<Projective>, // C stored from Init
    session: Option<BMuSig2SignerSession>,
    /// Time spent in NIZK proof verification (set during Round 1 handling)
    last_proof_ver_time: Option<std::time::Duration>,
}

impl BMuSig2Signer {
    pub fn new(secret_key: Fr) -> Self {
        let g = crate::helpers::circuit_generator();
        let public_key = (g * secret_key).into_affine();
        BMuSig2Signer {
            secret_key,
            public_key,
            key_agg_coef: Fr::from(1u64), // Will be set properly in setup
            commitment: None,
            session: None,
            last_proof_ver_time: None,
        }
    }

    /// Get the time spent in NIZK proof verification during the last Round 1 handling
    pub fn get_proof_ver_time(&self) -> Option<std::time::Duration> {
        self.last_proof_ver_time
    }

    /// Set the key aggregation coefficient (called after all pubkeys known)
    pub fn set_key_agg_coef(&mut self, all_pubkeys: &[Affine]) {
        self.key_agg_coef = compute_key_agg_coef(all_pubkeys, &self.public_key);
    }

    /// Generate fresh nonces for a new session
    fn generate_nonces(&mut self) {
        let mut rng = OsRng;
        // CRITICAL: Use circuit's generator point, not standard secp256k1
        let g = crate::helpers::circuit_generator();
        
        let r1 = Fr::rand(&mut rng);
        let r2 = Fr::rand(&mut rng);
        let r1_pub = g * r1;
        let r2_pub = g * r2;
        
        self.session = Some(BMuSig2SignerSession {
            r1,
            r2,
            R1: r1_pub,
            R2: r2_pub,
        });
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
            ProtocolMessage::Init(commitment_bytes) => {
                if !commitment_bytes.is_empty() {
                    self.commitment = Some(ark_from_bytes(&commitment_bytes));
                }
                
                self.generate_nonces();
                let session = self.session.as_ref().unwrap();
                
                // Serialize (R1, R2)
                let mut payload = ark_to_bytes(&session.R1);
                payload.extend(ark_to_bytes(&session.R2));
                
                log_size("Signer Round1 (R1, R2)", payload.len());
                Ok(ProtocolMessage::Round1(payload))
            }
            
            // Round 2 (Sign₂): User sends blinded challenge c, nonce coefficient b, and proof
            // Signer MUST verify the proof before responding with partial signature s_i
            // Paper: "if NArg.Ver(crs, θ, π) = 0: return ⊥"
            ProtocolMessage::Round1(data) => {
                log_size("User Round1 (c, b, proof)", data.len());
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
                
                // Verify commitment matches
                if let Some(stored_c) = self.commitment {
                    let stored_c_affine = stored_c.into_affine();
                    let (c0_x, c0_y) = crate::nizk::ark_point_to_bytes(&stored_c_affine);
                    
                    if public_inputs.c0.0 != c0_x || public_inputs.c0.1 != c0_y {
                        return Err("Commitment C in proof does not match Init commitment".into());
                    }
                }
                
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
                let proof_ver_start = std::time::Instant::now();
                let proof_valid = nizk::verify(&public_inputs, &proof)
                    .map_err(|e| format!("Proof verification error: {}", e))?;
                let proof_ver_time = proof_ver_start.elapsed();
                self.last_proof_ver_time = Some(proof_ver_time);
                
                if !proof_valid {
                    return Err("NIZK proof verification FAILED - rejecting signing request".into());
                }
                
                // Proof verified! Safe to provide partial signature
                let s_i = self.sign_partial(b, c);
                
                let payload = ark_to_bytes(&s_i);
                log_size("Signer Round2 (s_i)", payload.len());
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
    witness_data: [[u8; 32]; 1],  // Transaction data for circuit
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
    /// Time spent in NIZK proof generation (set during Round 1 processing)
    last_proof_gen_time: Option<std::time::Duration>,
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
            last_proof_gen_time: None,
        }
    }

    /// Get the time spent in NIZK proof generation during the last Round 1 processing
    pub fn get_proof_gen_time(&self) -> Option<std::time::Duration> {
        self.last_proof_gen_time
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
                // Use circuit's generator point
                let g = circuit_generator();
                
                // Generate encryption randomness
                let rho = Fr::rand(&mut rng);
                let agg_pubkey = self.compute_agg_pubkey();
                
                // Compute encryption components:
                // C0 = g^ρ (part of ElGamal ciphertext)
                let c0 = g * rho;
                
                // For now, use a deterministic encryption key
                let ek_scalar = Fr::from(12345u64); 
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
                
                // Build witness data (1 x 32 bytes = 32 bytes of transaction data)
                // This is hashed inside the circuit to get the message m
                let mut witness_data = [[0u8; 32]; 1];
                // Put the actual message in the first slots
                let msg_len = self.message.len().min(32);
                for i in 0..msg_len {
                    witness_data[0][i] = self.message[i];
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
                
                Ok(Some(ProtocolMessage::Init(ark_to_bytes(&c0))))
            }
            
            // Received nonces from signers, compute and send blinded challenge
            1 => {
                self.round = 2;
                let state = self.state.as_mut().unwrap();
                // CRITICAL: Use circuit's generator point, NOT standard secp256k1 generator
                let g = crate::helpers::circuit_generator();
                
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
                
                // Compute challenge: c' = SHA256(R'.x || X.x || msg_hash) matching circuit
                let c_prime = compute_challenge_circuit(&r_prime, &state.agg_pubkey, &msg_hash);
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
                
                // Generate NIZK proof (timed accurately)
                println!("   Generating NIZK proof...");
                let proof_gen_start = std::time::Instant::now();
                let proof = nizk::prove(&self.workspace_root, &pub_inputs, &witness)
                    .map_err(|e| format!("NIZK proof failed: {}", e))?;
                let proof_gen_time = proof_gen_start.elapsed();
                self.last_proof_gen_time = Some(proof_gen_time);
                println!("   Proof generated ({} bytes) in {:?}", proof.size(), proof_gen_time);
                
                // Serialize public inputs
                let pub_inputs_bytes = bincode::serialize(&pub_inputs)
                    .map_err(|e| format!("Failed to serialize public inputs: {}", e))?;
                
                // Send: c || b || pub_inputs_len || pub_inputs || proof
                let mut payload = ark_to_bytes(&c_blinded);
                payload.extend(ark_to_bytes(&b));
                payload.extend((pub_inputs_bytes.len() as u32).to_le_bytes());
                payload.extend(&pub_inputs_bytes);
                payload.extend(&proof.proof_bytes);
                
                log_size("User Round1 (c, b, proof)", payload.len());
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
                        log_size("Signer Round2 (s_i)", data.len());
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
        
        // Compute message hash from witness data (same as circuit does)
        let msg_hash = compute_sha256_witness(&state.witness_data);
        
        // Verify the final signature before returning
        if !verify_schnorr_signature(
            &state.r_prime,
            &state.s_final,
            &state.agg_pubkey,
            &msg_hash,
        ) {
            return Err("Final Schnorr signature verification failed".into());
        }
        
        // Return serialized signature (R', s')
        let mut sig = ark_to_bytes(&state.r_prime);
        sig.extend(ark_to_bytes(&state.s_final));
        
        Ok(sig)
    }
}

// ============================================================================
// Signature Verification
// ============================================================================

/// Verify a Schnorr signature (R', s') on aggregated public key X_agg
/// Checks: s' * G == R' + c' * X_agg
/// where c' = H(R'.x || X_agg.x || msg_hash) using circuit-compatible hash
pub fn verify_schnorr_signature(
    r_prime: &Projective,
    s_prime: &Fr,
    x_agg: &Projective,
    msg_hash: &[u8; 32],
) -> bool {
    let g = circuit_generator();
    
    // Compute challenge c' using the same method as the circuit
    let c_prime = compute_challenge_circuit(r_prime, x_agg, msg_hash);
    
    // Verify: s' * G == R' + c' * X_agg
    let lhs = g * s_prime;           // s' * G
    let rhs = *r_prime + (*x_agg * c_prime);  // R' + c' * X_agg
    
    lhs == rhs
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

/// Compute Poseidon hash with 2 inputs and 3 outputs (PoseidonEx semantics)
/// Returns (out[0], out[1], out[2]) = (alpha, hash, msg_blind)
/// Uses the library's hash_full_state function
fn compute_poseidon_blinding(x: SecqFieldElement, y: SecqFieldElement) -> (SecqFieldElement, SecqFieldElement, SecqFieldElement) {
    use poseidon::poseidon_k256::hash_full_state;
    let state = hash_full_state(&[x, y]);
    (state[0], state[1], state[2])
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
    let x_x = bytes_to_secq_fe(&coord_to_le_bytes(&x.x().unwrap()));
    let x_y = bytes_to_secq_fe(&coord_to_le_bytes(&x.y().unwrap()));
    let r1_x = bytes_to_secq_fe(&coord_to_le_bytes(&r1.x().unwrap()));
    let r1_y = bytes_to_secq_fe(&coord_to_le_bytes(&r1.y().unwrap()));
    let r2_x = bytes_to_secq_fe(&coord_to_le_bytes(&r2.x().unwrap()));
    let r2_y = bytes_to_secq_fe(&coord_to_le_bytes(&r2.y().unwrap()));
    let msg_fe = bytes_to_secq_fe(msg_hash);
    
    // DEBUG: Print inputs to Poseidon sponge
    // Compute b using Poseidon sponge (matches circuit's PoseidonSponge7)
    let inputs = [x_x, x_y, r1_x, r1_y, r2_x, r2_y, msg_fe];
    let b_secq = poseidon_sponge_7(&inputs);
    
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

/// Compute Schnorr challenge matching circuit: c' = SHA256(R'.x || X.x || msg)
/// 
/// The circuit does:
/// 1. Num2Bits(R'.x) - converts to 256 bits, LSB first
/// 2. Num2Bits(X.x) - converts to 256 bits, LSB first  
/// 3. Num2Bits(msg) - msg is SHA256(witness) as field element
/// 4. SHA256 over all 768 bits
/// 5. Bits2Num on output
///
/// Num2Bits outputs bit[i] = (n >> i) & 1, so bit[0] = LSB
/// These bits are fed to SHA256 where in[0] becomes MSB of byte[0]
fn compute_challenge_circuit(r_prime: &Projective, x_agg: &Projective, msg_hash: &[u8; 32]) -> Fr {
    use ark_ff::BigInteger;
    
    let r_prime_affine = r_prime.into_affine();
    let x_agg_affine = x_agg.into_affine();
    
    // Get x-coordinates as field elements, then convert to LE bytes
    // This matches Num2Bits which outputs LSB first
    let mut r_x_bytes = [0u8; 32];
    let mut x_x_bytes = [0u8; 32];
    
    let r_x_bigint = r_prime_affine.x.into_bigint();
    let x_x_bigint = x_agg_affine.x.into_bigint();
    
    // Convert BigInt to LE bytes
    for (i, limb) in r_x_bigint.0.iter().enumerate() {
        let limb_bytes = limb.to_le_bytes();
        r_x_bytes[i*8..(i+1)*8].copy_from_slice(&limb_bytes);
    }
    for (i, limb) in x_x_bigint.0.iter().enumerate() {
        let limb_bytes = limb.to_le_bytes();
        x_x_bytes[i*8..(i+1)*8].copy_from_slice(&limb_bytes);
    }
    
    // msg_hash is already the SHA256 output interpreted as LE bytes (from compute_sha256_witness)
    // which matches how the circuit's Bits2Num interprets the msg
    
    // Now we need to convert these LE bytes to bits and pack for SHA256
    // Circuit: for each number, Num2Bits outputs bit[i] = (n >> i) & 1
    // Then these go into SHA256 where in[0..255] is R'.x, in[256..511] is X.x, etc.
    // SHA256 in circomlib packs: byte[i] = Σ(in[8*i + j] * 2^(7-j)) for j=0..7
    // So in[8*i] is MSB of byte[i], in[8*i+7] is LSB of byte[i]
    
    // This means bit[0] of Num2Bits (LSB of number) goes to in[0] which is MSB of byte[0]
    // Effectively this reverses the bit order within each byte
    
    // To replicate: convert LE bytes to bits (LSB first), then pack into bytes with bit reversal
    fn le_bytes_to_sha256_input(le_bytes: &[u8; 32]) -> [u8; 32] {
        let mut result = [0u8; 32];
        for byte_idx in 0..32 {
            let bit_offset = byte_idx * 8;
            let mut byte_val = 0u8;
            for bit_in_byte in 0..8 {
                // Global bit index in the 256-bit number (LSB first)
                let global_bit = bit_offset + bit_in_byte;
                // Get bit from LE bytes
                let src_byte = global_bit / 8;
                let src_bit = global_bit % 8;
                let bit = (le_bytes[src_byte] >> src_bit) & 1;
                // Pack into output byte with MSB first (as SHA256 expects)
                byte_val |= bit << (7 - bit_in_byte);
            }
            result[byte_idx] = byte_val;
        }
        result
    }
    
    let r_x_sha = le_bytes_to_sha256_input(&r_x_bytes);
    let x_x_sha = le_bytes_to_sha256_input(&x_x_bytes);
    let msg_sha = le_bytes_to_sha256_input(msg_hash);
    
    // Now hash them together
    let mut hasher = Sha256::new();
    hasher.update(&r_x_sha);
    hasher.update(&x_x_sha);
    hasher.update(&msg_sha);
    let result = hasher.finalize();
    
    // Circuit converts SHA256 output back using Bits2Num
    // SHA256 output bits go to Bits2Num which computes: out = Σ(in[j] * 2^j)
    // SHA256 out[i] corresponds to bit i of the output
    // We need to interpret this the same way
    
    // SHA256 in circomlib outputs: out[8*i + j] = bit (7-j) of byte[i]
    // So out[0] = MSB of byte[0], out[7] = LSB of byte[0], etc.
    // Bits2Num: result = Σ(out[j] * 2^j)
    // This means out[0] (MSB of byte[0]) contributes 2^0
    //           out[7] (LSB of byte[0]) contributes 2^7
    // etc.
    
    // Convert result bytes to the circuit's interpretation
    fn sha256_output_to_num(hash: &[u8]) -> [u8; 32] {
        let mut le_bytes = [0u8; 32];
        for byte_idx in 0..32 {
            for bit_in_byte in 0..8 {
                let global_bit = byte_idx * 8 + bit_in_byte;
                // SHA256 out[global_bit] = bit (7 - (global_bit % 8)) of byte[global_bit / 8]
                let src_byte = global_bit / 8;
                let src_bit = 7 - (global_bit % 8);
                let bit = (hash[src_byte] >> src_bit) & 1;
                // This bit contributes 2^global_bit to the result
                // Store in LE format
                let dst_byte = global_bit / 8;
                let dst_bit = global_bit % 8;
                le_bytes[dst_byte] |= bit << dst_bit;
            }
        }
        le_bytes
    }
    
    let result_le = sha256_output_to_num(&result);
    Fr::from_le_bytes_mod_order(&result_le)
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
    
    // Compute Poseidon hash to get blinding factors
    // The circuit uses: msg_blind = pEx.out[2]
    let (_alpha, _, msg_blind) = compute_poseidon_blinding(ek_rho_x, ek_rho_y);
    
    // Compute message hash from witness_data (same as circuit does with SHA256)
    // The circuit hashes witness[8] using SHA256 to get msg
    let msg_bytes = compute_sha256_witness(&state.witness_data);
    let msg_fe = bytes_to_secq_fe(&msg_bytes);
    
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
pub fn compute_sha256_witness(witness: &[[u8; 32]; 1]) -> [u8; 32] {
    use num_bigint::BigUint;
    use num_traits::Zero;
    
    // Step 1-2: Convert each witness element to bits (LSB first)
    let mut all_bits: Vec<u8> = Vec::with_capacity(256);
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
    let mut sha_input = [0u8; 32]; // 256 bits = 32 bytes
    for byte_idx in 0..32 {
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

/// Convert a message to witness_data format
/// This pads/truncates the message to 32 bytes (1 x 32-byte chunk)
/// which is the format the circuit expects
pub fn compute_witness_data(message: &[u8]) -> [[u8; 32]; 1] {
    let mut witness_data = [[0u8; 32]; 1];
    for (i, b) in message.iter().enumerate().take(32) {
        witness_data[0][i] = *b;
    }
    witness_data
}

/// Compute the msg_hash from a raw message
/// This is the combined function that converts message -> witness_data -> SHA256 hash
pub fn compute_msg_hash(message: &[u8]) -> [u8; 32] {
    let witness_data = compute_witness_data(message);
    compute_sha256_witness(&witness_data)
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
        // Use the circuit's generator point
        let g = circuit_generator();
        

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
        assert!(matches!(init_msg, ProtocolMessage::Init(_)));
        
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
    fn test_verify_schnorr_signature() {
        // Test the verify_schnorr_signature function directly
        // by creating a simple Schnorr signature and verifying it
        use ark_ff::UniformRand;
        
        let mut rng = OsRng;
        let g = circuit_generator();
        
        // Generate random keypair
        let sk = Fr::rand(&mut rng);
        let pk: Projective = g * sk;
        
        // Random message hash (simulating output of compute_sha256_witness)
        let mut msg_hash = [0u8; 32];
        for i in 0..32 {
            msg_hash[i] = rand::random();
        }
        
        // Generate a random nonce
        let k = Fr::rand(&mut rng);
        let r_point: Projective = g * k;
        
        // Compute challenge using the circuit-compatible method
        let c = compute_challenge_circuit(&r_point, &pk, &msg_hash);
        
        // Compute signature: s = k + c * sk
        let s = k + c * sk;
        
        // Verify using our function
        let valid = verify_schnorr_signature(&r_point, &s, &pk, &msg_hash);
        
        assert!(valid, "Basic Schnorr signature verification should pass");
        println!("✅ Basic Schnorr signature verification passed");
        
        // Test with wrong message - should fail
        let mut wrong_msg = msg_hash;
        wrong_msg[0] ^= 0xFF;
        let invalid = verify_schnorr_signature(&r_point, &s, &pk, &wrong_msg);
        assert!(!invalid, "Verification with wrong message should fail");
        println!("✅ Wrong message correctly rejected");
        
        // Test with wrong s - should fail
        let wrong_s = s + Fr::from(1u64);
        let invalid = verify_schnorr_signature(&r_point, &wrong_s, &pk, &msg_hash);
        assert!(!invalid, "Verification with wrong s should fail");
        println!("✅ Wrong signature correctly rejected");
    }
}
