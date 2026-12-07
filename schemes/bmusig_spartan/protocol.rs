
use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use crate::nizk::{self, BMuSig2Proof, BMuSig2PublicInputs, BMuSig2Witness, ark_point_to_bytes};
use crate::helpers::*;

use ark_secp256k1::{Affine, Fr, Projective};
use ark_ff::{PrimeField, UniformRand};
use ark_ec::{AffineRepr, CurveGroup};
use ark_std::Zero;
use sha2::{Digest, Sha256};
use rand::rngs::OsRng;

// Poseidon for DHIES encryption blinding - use the hash function directly
use poseidon::poseidon_k256::{hash as poseidon_hash, FieldElement as SecqFieldElement};
use ff::PrimeField as FfPrimeField;



#[derive(Clone)]
#[allow(non_snake_case)]
pub struct BMuSig2SignerSession {
    pub nonces: Vec<Fr>,           // [r1, r2] or [r1, r2, r3, r4]
    pub nonce_pubs: Vec<Projective>, // [R1, R2] or [R1, R2, R3, R4]
}

/// BMuSig2 Signer with secret key and per-session state
pub struct BMuSig2Signer {
    pub secret_key: Fr,
    pub public_key: Affine,
    pub key_agg_coef: Fr,
    pub commitment: Option<Projective>,
    session: Option<BMuSig2SignerSession>,
    last_proof_ver_time: Option<std::time::Duration>,
    nonce_count: usize,
}

impl BMuSig2Signer {
    pub fn new(secret_key: Fr) -> Self {
        Self::new_with_nonce_count(secret_key, 2)
    }

    pub fn new_with_nonce_count(secret_key: Fr, nonce_count: usize) -> Self {
        assert!(nonce_count == 2 || nonce_count == 4, "nonce_count must be 2 or 4");
        let g = crate::helpers::circuit_generator();
        let public_key = (g * secret_key).into_affine();
        BMuSig2Signer {
            secret_key,
            public_key,
            key_agg_coef: Fr::from(1u64),
            commitment: None,
            session: None,
            last_proof_ver_time: None,
            nonce_count,
        }
    }

    /// Get the nonce count for this signer
    pub fn nonce_count(&self) -> usize {
        self.nonce_count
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
        let g = crate::helpers::circuit_generator();

        let mut nonces = Vec::with_capacity(self.nonce_count);
        let mut nonce_pubs = Vec::with_capacity(self.nonce_count);

        for _ in 0..self.nonce_count {
            let r = Fr::rand(&mut rng);
            let r_pub = g * r;
            nonces.push(r);
            nonce_pubs.push(r_pub);
        }

        self.session = Some(BMuSig2SignerSession {
            nonces,
            nonce_pubs,
        });
    }

    /// Compute partial signature: s_i = Σ nonces[l] * b^l + c*a_i*x_i
    /// b powers are computed in field p (matching the circuit) then converted to Fr.
    fn sign_partial(&self, b: Fr, c: Fr) -> Fr {
        let session = self.session.as_ref().expect("No active session");
        // Convert b to field p for power computation
        let b_bytes = nizk::ark_fr_to_bytes(&b);
        let b_secq = bytes_to_secq_fe(&b_bytes);
        let b_powers = compute_b_powers(&b_secq, self.nonce_count);

        let mut s = Fr::zero();
        for (l, nonce) in session.nonces.iter().enumerate() {
            s += *nonce * b_powers[l];
        }
        s += c * self.key_agg_coef * self.secret_key;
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

                // Serialize nonce public keys (33 bytes each, compressed)
                let mut payload = Vec::new();
                for nonce_pub in &session.nonce_pubs {
                    payload.extend(ark_to_bytes(nonce_pub));
                }

                log_size("Signer Round1 (nonces)", payload.len());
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
                // 1. Computed b = H_non(X_agg, R'_1, ..., R'_nu, m) over the blinded nonces
                // 2. Computed c = H_sig(X_agg, R', m) + β with R' = Σ b^(t-1) R'_t
                // 3. The commitment C encrypts (m, α_1..α_nu, β) correctly
                //
                // Without this check, a malicious user could extract signatures
                // that can be forged, breaking the blindness property.
                let proof_ver_start = std::time::Instant::now();
                let proof_valid = nizk::verify(&public_inputs, &proof, self.nonce_count)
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
    witness_data: [[u8; 32]; 1],
    alphas: Vec<Fr>,        // Per-nonce blinding factors alpha_1..alpha_nu
    alpha_eff: Fr,          // Effective blinding factor alpha = sum alpha_t b^(t-1) (set in round 2)
    beta: Fr,               // Blinding factor for challenge
    rho: Fr,                // Encryption randomness (for NIZK witness)
    agg_pubkey: Projective, // X_agg = Σ a_i * X_i

    // Encryption components (computed from rho)
    c0: Projective,         // C0 = g^ρ
    ek: Projective,         // Encryption public key

    // Cached from Round 1 responses
    nonce_aggs: Vec<Projective>, // [R1_agg, R2_agg] or [R1_agg..R4_agg]
    nonce_coef: Fr,         // b = H_non(X_agg, R'_1, ..., R'_nu, m)  (blinded nonces)
    r_prime: Projective,    // R' = sum b^(t-1) R'_t = R + α*G + β*X_agg
    c_prime: Fr,            // c' = H_sig(X_agg, R', m)
    s_final: Fr,            // Final unblinded signature scalar
}


pub struct BMuSig2User {
    signer_pubkeys: Vec<Affine>,
    message: Vec<u8>,
    workspace_root: String,
    state: Option<BMuSig2UserState>,
    round: u8,
    last_proof_gen_time: Option<std::time::Duration>,
    nonce_count: usize,
}

impl BMuSig2User {
    pub fn new(signer_pubkeys: Vec<Affine>, message: Vec<u8>) -> Self {
        let workspace_root = std::env::current_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| ".".to_string());
        Self::with_workspace(signer_pubkeys, message, workspace_root)
    }

    pub fn with_workspace(signer_pubkeys: Vec<Affine>, message: Vec<u8>, workspace_root: String) -> Self {
        Self::with_workspace_and_nonce_count(signer_pubkeys, message, workspace_root, 2)
    }

    pub fn with_workspace_and_nonce_count(signer_pubkeys: Vec<Affine>, message: Vec<u8>, workspace_root: String, nonce_count: usize) -> Self {
        assert!(nonce_count == 2 || nonce_count == 4, "nonce_count must be 2 or 4");
        BMuSig2User {
            signer_pubkeys,
            message,
            workspace_root,
            state: None,
            round: 0,
            last_proof_gen_time: None,
            nonce_count,
        }
    }

    /// Get the nonce count for this user
    pub fn nonce_count(&self) -> usize {
        self.nonce_count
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
                
                let c0 = g * rho;
                
                // For now, use a deterministic encryption key
                let ek_scalar = Fr::from(12345u64); 
                let ek = g * ek_scalar;
                
                // Compute ek_rho = ek * rho (shared secret for DHIES)
                let ek_rho = (ek * rho).into_affine();
                
                // Derive alpha_1..alpha_nu, beta from Poseidon(ek_rho)
                // (revised construction: one blinding factor per nonce)
                let (ek_rho_x_bytes, ek_rho_y_bytes) = ark_point_to_bytes(&ek_rho);
                let ek_rho_x = bytes_to_secq_fe(&ek_rho_x_bytes);
                let ek_rho_y = bytes_to_secq_fe(&ek_rho_y_bytes);
                let o = compute_poseidon_blinding(ek_rho_x, ek_rho_y);

                // Convert circuit-field elements to secp256k1 Fr (scalar field);
                // the circuit multiplies points by the same values, i.e. mod the group order.
                let to_fr = |fe: &SecqFieldElement| Fr::from_le_bytes_mod_order(&secq_fe_to_bytes(fe));
                let alphas: Vec<Fr> = o[0..self.nonce_count].iter().map(to_fr).collect();
                let beta = to_fr(&o[self.nonce_count]);
                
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
                    alphas,
                    alpha_eff: Fr::zero(),
                    beta,
                    rho,
                    agg_pubkey,
                    c0,
                    ek,
                    nonce_aggs: vec![Projective::zero(); self.nonce_count],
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
                let nonce_count = self.nonce_count;
                let state = self.state.as_mut().unwrap();
                let g = crate::helpers::circuit_generator();

                // Parse all signer nonces (nonce_count * 33 bytes per signer)
                let mut nonce_aggs = vec![Projective::zero(); nonce_count];

                for resp in responses {
                    if let ProtocolMessage::Round1(data) = resp {
                        for l in 0..nonce_count {
                            let start = l * 33;
                            let r: Projective = ark_from_bytes(&data[start..start + 33]);
                            nonce_aggs[l] += r;
                        }
                    }
                }

                // Cache aggregated nonces
                state.nonce_aggs = nonce_aggs.clone();

                // Compute message hash = SHA256(witness_data)
                let msg_hash = compute_sha256_witness(&state.witness_data);

                // Blind every aggregated nonce (revised construction):
                //   R'_1 = R_1 + α_1*G + β*X_agg,   R'_t = R_t + α_t*G  (t >= 2)
                let blinded_nonces: Vec<Projective> = nonce_aggs.iter().enumerate()
                    .map(|(l, r_agg)| {
                        let mut p = *r_agg + g * state.alphas[l];
                        if l == 0 {
                            p += state.agg_pubkey * state.beta;
                        }
                        p
                    })
                    .collect();

                // Nonce coefficient over the BLINDED nonces: b = H_non(X_agg, R'_1..R'_nu, msg_hash)
                let (b, b_secq) = compute_nonce_coef_generic(&state.agg_pubkey, &blinded_nonces, &msg_hash);
                state.nonce_coef = b;

                // CRITICAL: b powers must be computed in the circuit field (matching the
                // circuit's bpow[t] <== bpow[t-1]*b), not in Fr. The signers use the same powers.
                let b_powers = compute_b_powers(&b_secq, nonce_count);

                // R' = Σ b^(t-1) R'_t   and   α = Σ b^(t-1) α_t
                let mut r_prime = Projective::zero();
                let mut alpha_eff = Fr::zero();
                for l in 0..nonce_count {
                    r_prime += blinded_nonces[l] * b_powers[l];
                    alpha_eff += state.alphas[l] * b_powers[l];
                }
                state.r_prime = r_prime;
                state.alpha_eff = alpha_eff;

                // Sanity check: R' = R + α*G + β*X_agg with R = Σ b^(t-1) R_t (what the signers use)
                debug_assert!({
                    let mut r_effective = Projective::zero();
                    for (l, r_agg) in nonce_aggs.iter().enumerate() {
                        r_effective += *r_agg * b_powers[l];
                    }
                    r_prime == r_effective + g * alpha_eff + state.agg_pubkey * state.beta
                }, "R' != R + alpha*G + beta*X");

                // Compute challenge: c' = SHA256(R'.x || X.x || msg_hash)
                let c_prime = compute_challenge_circuit(&r_prime, &state.agg_pubkey, &msg_hash);
                state.c_prime = c_prime;

                // Blinded challenge: c = c' + β
                let c_blinded = c_prime + state.beta;

                // Build public inputs for NIZK
                let pub_inputs = build_public_inputs(state, c_blinded);

                // Build the witness (private inputs)
                let witness = BMuSig2Witness {
                    rho: nizk::ark_fr_to_bytes(&state.rho),
                    witness_data: state.witness_data,
                };

                // Generate NIZK proof
                println!("   Generating NIZK proof...");
                let proof_gen_start = std::time::Instant::now();
                let proof = nizk::prove(&self.workspace_root, &pub_inputs, &witness, nonce_count)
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
                
                // Unblind: s' = s_agg + α  with α = Σ b^(t-1) α_t
                let s_final = s_agg + state.alpha_eff;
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


fn poseidon_sponge_7(inputs: &[SecqFieldElement; 7]) -> SecqFieldElement {
    let h1 = poseidon_hash(&[inputs[0], inputs[1]]);
    let h2 = poseidon_hash(&[h1, inputs[2]]);
    let h3 = poseidon_hash(&[h2, inputs[3]]);
    let h4 = poseidon_hash(&[h3, inputs[4]]);
    let h5 = poseidon_hash(&[h4, inputs[5]]);
    let h6 = poseidon_hash(&[h5, inputs[6]]);
    h6
}

fn poseidon_sponge_n(inputs: &[SecqFieldElement]) -> SecqFieldElement {
    assert!(inputs.len() >= 2);
    let mut acc = poseidon_hash(&[inputs[0], inputs[1]]);
    for inp in &inputs[2..] {
        acc = poseidon_hash(&[acc, *inp]);
    }
    acc
}


/// Derive six pseudorandom circuit-field elements from the KEM key S = rho*ek.
/// Must match `SecpDeriveBlinding` in
/// circom_circuits/BMuSig2_secp256k1/bmusig2_secp256k1_blind_core.circom:
///   kappa  = Poseidon(S.x, S.y)
///   o[0..3] = PoseidonEx(kappa, 0),  o[3..6] = PoseidonEx(kappa, 1)
/// For nu nonces: alpha_t = o[t-1] (t = 1..nu), beta = o[nu], msg_blind = o[nu+1].
fn compute_poseidon_blinding(x: SecqFieldElement, y: SecqFieldElement) -> [SecqFieldElement; 6] {
    use poseidon::poseidon_k256::hash_full_state;
    let kappa = poseidon_hash(&[x, y]);
    let p0 = hash_full_state(&[kappa, SecqFieldElement::zero()]);
    let p1 = hash_full_state(&[kappa, SecqFieldElement::one()]);
    [p0[0], p0[1], p0[2], p1[0], p1[1], p1[2]]
}

/// Compute nonce coefficient: b = PoseidonSponge7(X.x, X.y, R1.x, R1.y, R2.x, R2.y, msg)
/// For 2-nonce variant only (backward compatible)
#[allow(dead_code)]
fn compute_nonce_coef(
    x_agg: &Projective,
    r1_agg: &Projective,
    r2_agg: &Projective,
    msg_hash: &[u8; 32]
) -> Fr {
    compute_nonce_coef_generic(x_agg, &[*r1_agg, *r2_agg], msg_hash).0
}

/// Compute nonce coefficient for any nonce count over the given points
/// (in the revised construction these are the BLINDED nonces R'_t):
/// 2-nonce: b = PoseidonSponge7(X.x, X.y, P1.x, P1.y, P2.x, P2.y, msg)
/// 4-nonce: b = PoseidonSponge11(X.x, X.y, P1.x, P1.y, ..., P4.x, P4.y, msg)
///
/// Returns (b_fr, b_secq) where b_fr is for protocol use and b_secq is the raw
/// field-p value needed for computing b^2, b^3 correctly (matching the circuit).
fn compute_nonce_coef_generic(
    x_agg: &Projective,
    nonce_aggs: &[Projective],
    msg_hash: &[u8; 32]
) -> (Fr, SecqFieldElement) {
    use ark_ec::AffineRepr;

    let x = x_agg.into_affine();
    let x_x = bytes_to_secq_fe(&coord_to_le_bytes(&x.x().unwrap()));
    let x_y = bytes_to_secq_fe(&coord_to_le_bytes(&x.y().unwrap()));
    let msg_fe = bytes_to_secq_fe(msg_hash);

    // Build inputs: X.x, X.y, R1.x, R1.y, [R2.x, R2.y, ...], msg
    let mut inputs = vec![x_x, x_y];
    for r_agg in nonce_aggs {
        let r = r_agg.into_affine();
        inputs.push(bytes_to_secq_fe(&coord_to_le_bytes(&r.x().unwrap())));
        inputs.push(bytes_to_secq_fe(&coord_to_le_bytes(&r.y().unwrap())));
    }
    inputs.push(msg_fe);

    let b_secq = if inputs.len() == 7 {
        let arr: [SecqFieldElement; 7] = inputs.try_into().unwrap();
        poseidon_sponge_7(&arr)
    } else {
        poseidon_sponge_n(&inputs)
    };

    let b_bytes = secq_fe_to_bytes(&b_secq);
    (Fr::from_le_bytes_mod_order(&b_bytes), b_secq)
}

/// Compute b powers in field p (secq256k1 base field = secp256k1 base field),
/// then convert each to Fr (secp256k1 scalar field).
///
/// This is critical for 4-nonce: the circuit computes b^2 = b*b in its native field (p),
/// NOT in the scalar field (q). Since p ≠ q, b^2 mod p ≠ b^2 mod q.
/// For 2-nonce this doesn't matter (only b^0=1 and b^1=b are used).
fn compute_b_powers(b_secq: &SecqFieldElement, nonce_count: usize) -> Vec<Fr> {
    let mut powers = Vec::with_capacity(nonce_count);
    let mut pow_secq = SecqFieldElement::one();
    for _ in 0..nonce_count {
        let pow_bytes = secq_fe_to_bytes(&pow_secq);
        powers.push(Fr::from_le_bytes_mod_order(&pow_bytes));
        pow_secq *= *b_secq;
    }
    powers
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
fn compute_challenge_circuit(r_prime: &Projective, x_agg: &Projective, msg_hash: &[u8; 32]) -> Fr {
    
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
    
    fn sha256_output_to_num(hash: &[u8]) -> [u8; 32] {
        let mut le_bytes = [0u8; 32];
        for byte_idx in 0..32 {
            for bit_in_byte in 0..8 {
                let global_bit = byte_idx * 8 + bit_in_byte;
                // SHA256 out[global_bit] = bit (7 - (global_bit % 8)) of byte[global_bit / 8]
                let src_byte = global_bit / 8;
                let src_bit = 7 - (global_bit % 8);
                let bit = (hash[src_byte] >> src_bit) & 1;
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



fn build_public_inputs(state: &BMuSig2UserState, c_blinded: Fr) -> BMuSig2PublicInputs {
    use nizk::{ark_point_to_bytes, ark_fr_to_bytes};

    let x_agg_affine = state.agg_pubkey.into_affine();
    let c0_affine = state.c0.into_affine();
    let ek_affine = state.ek.into_affine();

    // Convert all aggregated nonces to (x, y) byte pairs
    let nonce_aggs: Vec<([u8; 32], [u8; 32])> = state.nonce_aggs.iter()
        .map(|r| ark_point_to_bytes(&r.into_affine()))
        .collect();

    // Compute ek^ρ for deriving the encryption blinding
    let ek_rho = (state.ek * state.rho).into_affine();
    let (ek_rho_x_bytes, ek_rho_y_bytes) = ark_point_to_bytes(&ek_rho);
    let ek_rho_x = bytes_to_secq_fe(&ek_rho_x_bytes);
    let ek_rho_y = bytes_to_secq_fe(&ek_rho_y_bytes);

    let nonce_count = state.nonce_aggs.len();
    let msg_blind = compute_poseidon_blinding(ek_rho_x, ek_rho_y)[nonce_count + 1];

    let msg_bytes = compute_sha256_witness(&state.witness_data);
    let msg_fe = bytes_to_secq_fe(&msg_bytes);

    // Cmsg = msg + msg_blind (field addition in secq256k1)
    let c_msg_fe = msg_fe + msg_blind;
    let c_msg = secq_fe_to_bytes(&c_msg_fe);

    BMuSig2PublicInputs {
        x_agg: ark_point_to_bytes(&x_agg_affine),
        nonce_aggs,
        b: ark_fr_to_bytes(&state.nonce_coef),
        c: ark_fr_to_bytes(&c_blinded),
        c0: ark_point_to_bytes(&c0_affine),
        c_msg,
        ek: ark_point_to_bytes(&ek_affine),
    }
}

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
    

    let mut hash_bits: Vec<u8> = Vec::with_capacity(256);
    for byte in hash_result.iter() {
        for i in (0..8).rev() { // MSB first
            hash_bits.push((byte >> i) & 1);
        }
    }
    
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
            .join("circom_circuits/BMuSig2_secp256k1/build/bmusig2_secp256k1.r1cs");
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
