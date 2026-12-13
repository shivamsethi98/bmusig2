
use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use crate::nizk::{self, BMuSig2Proof, BMuSig2PublicInputs, BMuSig2Witness, ark_point_to_bytes};
use crate::helpers::*;

/// Default number of nonces per signer (the spec fixes nu = 4; nu = 2 stays selectable).
pub const DEFAULT_NONCE_COUNT: usize = 4;

use ark_secp256k1::{Affine, Fr, Projective};
use ark_ff::{PrimeField, UniformRand};
use ark_ec::{AffineRepr, CurveGroup};
use ark_std::Zero;
use sha2::{Digest, Sha256};
use rand::rngs::OsRng;

// Poseidon for DHIES encryption blinding - use the hash function directly
use poseidon::poseidon_k256::{hash as poseidon_hash, FieldElement as SecqFieldElement};
use ff::PrimeField as FfPrimeField;



/// Per-session signer state (one open session at a time).
///
/// The session is opened by Sign_1, which receives and stores the commitment
/// C = (C0, Cmsg) *before* any nonce is generated, and it is consumed by the
/// first Sign_2 request (successful or not): nonces are single-use.
#[derive(Clone)]
#[allow(non_snake_case)]
pub struct BMuSig2SignerSession {
    pub nonces: Vec<Fr>,           // [r1, r2] or [r1, r2, r3, r4]
    pub nonce_pubs: Vec<Projective>, // [R1, R2] or [R1, R2, R3, R4]
    /// Commitment received in round 1: C0 = rho*G
    pub c0: Affine,
    /// Commitment received in round 1: Cmsg = m + msg_blind (circuit field, LE bytes)
    pub c_msg: [u8; 32],
}

/// BMuSig2 Signer with secret key and per-session state
pub struct BMuSig2Signer {
    pub secret_key: Fr,
    pub public_key: Affine,
    pub key_agg_coef: Fr,
    /// Aggregated public key X, computed by the signer itself from the key set
    agg_pubkey: Option<Affine>,
    /// System encryption key ek (setup parameter; nobody holds dk)
    ek: Affine,
    session: Option<BMuSig2SignerSession>,
    last_proof_ver_time: Option<std::time::Duration>,
    nonce_count: usize,
}

/// Size of the Sign_1 request: C0 (33 bytes, compressed) || Cmsg (32 bytes)
pub const INIT_MSG_LEN: usize = 33 + 32;

impl BMuSig2Signer {
    pub fn new(secret_key: Fr) -> Self {
        Self::new_with_nonce_count(secret_key, DEFAULT_NONCE_COUNT)
    }

    /// Signer using the default system encryption key (`setup_encryption_key`).
    pub fn new_with_nonce_count(secret_key: Fr, nonce_count: usize) -> Self {
        Self::new_with_setup(secret_key, nonce_count, setup_encryption_key())
    }

    /// Signer with an explicit setup parameter `ek`.
    pub fn new_with_setup(secret_key: Fr, nonce_count: usize, ek: Affine) -> Self {
        assert!(nonce_count == 2 || nonce_count == 4, "nonce_count must be 2 or 4");
        let g = crate::helpers::circuit_generator();
        let public_key = (g * secret_key).into_affine();
        BMuSig2Signer {
            secret_key,
            public_key,
            key_agg_coef: Fr::from(1u64),
            agg_pubkey: None,
            ek,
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

    /// Whether a signing session is currently open (nonces issued, not yet used).
    pub fn has_open_session(&self) -> bool {
        self.session.is_some()
    }

    /// Set the key set: computes this signer's key aggregation coefficient and
    /// the aggregated public key X that the signer later puts into the statement.
    pub fn set_key_agg_coef(&mut self, all_pubkeys: &[Affine]) {
        assert!(
            all_pubkeys.iter().all(is_valid_pubkey),
            "signer public keys must be valid, non-identity curve points"
        );
        assert!(all_pubkeys.contains(&self.public_key), "key set does not contain this signer's key");
        self.key_agg_coef = compute_key_agg_coef(all_pubkeys, &self.public_key);
        self.agg_pubkey = Some(aggregate_pubkeys(all_pubkeys).into_affine());
    }

    /// Sign_1: store the commitment C = (C0, Cmsg), then generate fresh nonces.
    fn sign1(&mut self, commitment_bytes: &[u8]) -> Result<ProtocolMessage, String> {
        if commitment_bytes.len() != INIT_MSG_LEN {
            return Err(format!(
                "Init must carry the commitment C0 || Cmsg ({} bytes), got {} bytes",
                INIT_MSG_LEN,
                commitment_bytes.len()
            ));
        }
        let c0 = try_point_from_bytes(&commitment_bytes[0..33])
            .ok_or("Init: C0 is not a valid curve point")?;
        let mut c_msg = [0u8; 32];
        c_msg.copy_from_slice(&commitment_bytes[33..65]);
        if try_bytes_to_secq_fe(&c_msg).is_none() {
            return Err("Init: Cmsg is not a canonical field element".into());
        }

        // The commitment is fixed before any nonce exists. A new Init replaces
        // (and thereby discards) a previous unfinished session.
        let mut rng = OsRng;
        let g = crate::helpers::circuit_generator();
        let mut nonces = Vec::with_capacity(self.nonce_count);
        let mut nonce_pubs = Vec::with_capacity(self.nonce_count);
        for _ in 0..self.nonce_count {
            let r = Fr::rand(&mut rng);
            nonces.push(r);
            nonce_pubs.push(g * r);
        }

        // Serialize nonce public keys (33 bytes each, compressed)
        let mut payload = Vec::new();
        for nonce_pub in &nonce_pubs {
            payload.extend(ark_to_bytes(nonce_pub));
        }

        self.session = Some(BMuSig2SignerSession { nonces, nonce_pubs, c0, c_msg });

        log_size("Signer Round1 (nonces)", payload.len());
        Ok(ProtocolMessage::Round1(payload))
    }

    /// Build the statement theta = (X, R_1..R_nu, b, c, C, ek) for Sign_2.
    ///
    /// Everything except R_1..R_nu, b and c comes from the signer's own state:
    /// X from its key set, ek from the setup and C from round 1. The user never
    /// supplies public inputs.
    fn build_statement(
        &self,
        session: &BMuSig2SignerSession,
        nonce_aggs: &[Affine],
        b: &Fr,
        c: &Fr,
    ) -> Result<BMuSig2PublicInputs, String> {
        let x_agg = self.agg_pubkey
            .ok_or("Key set not configured: call set_key_agg_coef first")?;
        Ok(BMuSig2PublicInputs {
            x_agg: ark_point_to_bytes(&x_agg),
            nonce_aggs: nonce_aggs.iter().map(ark_point_to_bytes).collect(),
            b: nizk::ark_fr_to_bytes(b),
            c: nizk::ark_fr_to_bytes(c),
            c0: ark_point_to_bytes(&session.c0),
            c_msg: session.c_msg,
            ek: ark_point_to_bytes(&self.ek),
        })
    }

    /// Sign_2 with a pluggable proof verifier (`handle_step` passes `nizk::verify`).
    ///
    /// Request format: c (32) || b (32) || R_1..R_nu (33 bytes each) || proof.
    /// The session is consumed before anything else happens, so a second
    /// request for the same session is rejected whatever the first one did.
    pub(crate) fn sign2_with<V>(&mut self, data: &[u8], verify: V) -> Result<ProtocolMessage, String>
    where
        V: FnOnce(&BMuSig2PublicInputs, &BMuSig2Proof, usize) -> Result<bool, String>,
    {
        log_size("User Round1 (c, b, nonces, proof)", data.len());

        // Single use: take the session (and with it the nonces) out of the signer.
        let session = self.session.take()
            .ok_or("No open signing session (unknown, already used or closed)")?;

        let nu = self.nonce_count;
        let header_len = 64 + 33 * nu;
        if data.len() <= header_len {
            return Err("Invalid Sign_2 request: too short".into());
        }

        let c: Fr = try_scalar_from_bytes(&data[0..32])
            .ok_or("Invalid Sign_2 request: c is not a canonical scalar")?;
        let b: Fr = try_scalar_from_bytes(&data[32..64])
            .ok_or("Invalid Sign_2 request: b is not a canonical scalar")?;

        let mut nonce_aggs = Vec::with_capacity(nu);
        for l in 0..nu {
            let start = 64 + 33 * l;
            let r_l = try_point_from_bytes(&data[start..start + 33])
                .ok_or("Invalid Sign_2 request: aggregated nonce is not a valid curve point")?;
            nonce_aggs.push(r_l);
        }
        let proof = BMuSig2Proof::from_bytes(data[header_len..].to_vec());

        // The signer builds the statement itself.
        let public_inputs = self.build_statement(&session, &nonce_aggs, &b, &c)?;

        // ========== CRITICAL: VERIFY NIZK PROOF ==========
        // Paper: "if NArg.Ver(crs, θ, π) = 0: return ⊥". The proof shows that
        // 1. b = H_non(X, R'_1, ..., R'_nu, m) over the blinded nonces
        // 2. c = H_sig(X, R', m) + β with R' = Σ b^(t-1) R'_t
        // 3. the commitment C received in round 1 fixes (m, α_1..α_nu, β)
        let proof_ver_start = std::time::Instant::now();
        let proof_valid = verify(&public_inputs, &proof, nu)
            .map_err(|e| format!("Proof verification error: {}", e))?;
        self.last_proof_ver_time = Some(proof_ver_start.elapsed());

        if !proof_valid {
            return Err("NIZK proof verification FAILED - rejecting signing request".into());
        }

        // Proof verified: s_i = Σ r_{i,t} b^(t-1) + c*a_i*x_i.
        // `session` is dropped at the end of this call; the nonces are gone.
        let b_powers = compute_b_powers(&b, nu);
        let mut s_i = Fr::zero();
        for (l, nonce) in session.nonces.iter().enumerate() {
            s_i += *nonce * b_powers[l];
        }
        s_i += c * self.key_agg_coef * self.secret_key;

        let payload = ark_to_bytes(&s_i);
        log_size("Signer Round2 (s_i)", payload.len());
        Ok(ProtocolMessage::Round2(payload))
    }
}

impl BlindProtocolSigner for BMuSig2Signer {
    fn handle_step(&mut self, msg: &ProtocolMessage) -> Result<ProtocolMessage, String> {
        match msg {
            // Sign_1: the user sends the commitment C = (C0, Cmsg);
            // the signer stores it and answers with fresh nonces R_{i,1..nu}.
            ProtocolMessage::Init(commitment_bytes) => self.sign1(commitment_bytes),

            // Sign_2: the user sends (c, b, R_1..R_nu, proof). The signer builds
            // the statement itself and MUST verify the proof before answering.
            ProtocolMessage::Round1(data) => {
                self.sign2_with(data, |public_inputs, proof, nonce_count| {
                    nizk::verify(public_inputs, proof, nonce_count)
                })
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

    // Commitment C = (C0, Cmsg), sent in round 1
    c0: Projective,         // C0 = g^ρ
    c_msg: [u8; 32],        // Cmsg = m + msg_blind (circuit field, LE bytes)
    ek: Projective,         // Encryption public key (setup parameter)

    // Cached from Round 1 responses
    nonce_aggs: Vec<Projective>, // [R1_agg, R2_agg] or [R1_agg..R4_agg]
    nonce_coef: Fr,         // b = H_non(X_agg, R'_1, ..., R'_nu, m)  (blinded nonces)
    r_effective: Projective, // R = sum b^(t-1) R_t (what the signers sign under)
    r_prime: Projective,    // R' = sum b^(t-1) R'_t = R + α*G + β*X_agg
    c_prime: Fr,            // c' = H_sig(X_agg, R', m)
    c_blinded: Fr,          // c = c' + β (sent to the signers)
    s_final: Fr,            // Final unblinded signature scalar
}

/// What the user sends in its second move, before the proof is attached.
pub(crate) struct BMuSig2Round2 {
    pub c: Fr,
    pub b: Fr,
    pub nonce_aggs: Vec<Affine>,
    pub public_inputs: BMuSig2PublicInputs,
    pub witness: BMuSig2Witness,
}

/// Sign_2 request: c (32) || b (32) || R_1..R_nu (33 bytes each) || proof.
/// The public inputs are NOT sent: every signer rebuilds the statement itself.
pub(crate) fn encode_round2(c: &Fr, b: &Fr, nonce_aggs: &[Affine], proof_bytes: &[u8]) -> Vec<u8> {
    let mut payload = ark_to_bytes(c);
    payload.extend(ark_to_bytes(b));
    for r in nonce_aggs {
        payload.extend(ark_to_bytes(r));
    }
    payload.extend(proof_bytes);
    payload
}


pub struct BMuSig2User {
    signer_pubkeys: Vec<Affine>,
    message: Vec<u8>,
    workspace_root: String,
    /// System encryption key ek (setup parameter; nobody holds dk)
    ek: Affine,
    state: Option<BMuSig2UserState>,
    round: u8,
    last_proof_gen_time: Option<std::time::Duration>,
    last_circuit_load_time: Option<std::time::Duration>,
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
        Self::with_workspace_and_nonce_count(signer_pubkeys, message, workspace_root, DEFAULT_NONCE_COUNT)
    }

    /// User with the default system encryption key (`setup_encryption_key`).
    pub fn with_workspace_and_nonce_count(signer_pubkeys: Vec<Affine>, message: Vec<u8>, workspace_root: String, nonce_count: usize) -> Self {
        Self::with_setup(signer_pubkeys, message, workspace_root, nonce_count, setup_encryption_key())
    }

    /// User with an explicit setup parameter `ek` (must be the signers' `ek`).
    pub fn with_setup(signer_pubkeys: Vec<Affine>, message: Vec<u8>, workspace_root: String, nonce_count: usize, ek: Affine) -> Self {
        assert!(nonce_count == 2 || nonce_count == 4, "nonce_count must be 2 or 4");
        assert!(message.len() <= 32, "BMuSig2 (Spartan) signs at most 32 bytes (hash the message first)");
        assert!(
            !signer_pubkeys.is_empty() && signer_pubkeys.iter().all(is_valid_pubkey),
            "signer public keys must be valid, non-identity curve points"
        );
        BMuSig2User {
            signer_pubkeys,
            message,
            workspace_root,
            ek,
            state: None,
            round: 0,
            last_proof_gen_time: None,
            last_circuit_load_time: None,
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

    /// Time the user spent loading the circuit from disk in the last issuance
    /// (part of issuance, not part of proof generation)
    pub fn get_circuit_load_time(&self) -> Option<std::time::Duration> {
        self.last_circuit_load_time
    }

    /// Compute aggregated public key: X_agg = Σ a_i * X_i
    fn compute_agg_pubkey(&self) -> Projective {
        aggregate_pubkeys(&self.signer_pubkeys)
    }

    /// First move: choose rho, derive the blinding factors from rho*ek and
    /// return the commitment C = C0 || Cmsg that fixes the message.
    fn round1_commit(&mut self) -> Vec<u8> {
        let mut rng = OsRng;
        // Use circuit's generator point
        let g = circuit_generator();

        // Generate encryption randomness
        let rho = Fr::rand(&mut rng);
        let agg_pubkey = self.compute_agg_pubkey();

        let c0 = g * rho;

        // ek is a setup parameter; shared KEM key S = rho * ek
        let ek: Projective = self.ek.into_group();
        let ek_rho = (ek * rho).into_affine();

        // Derive alpha_1..alpha_nu, beta, msg_blind from Poseidon(ek_rho)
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
        let msg_blind = o[self.nonce_count + 1];

        // Build witness data (1 x 32 bytes = 32 bytes of transaction data)
        // This is hashed inside the circuit to get the message m
        let witness_data = compute_witness_data(&self.message);

        // Cmsg = msg + msg_blind (field addition in the circuit field)
        let msg_fe = bytes_to_secq_fe(&compute_sha256_witness(&witness_data));
        let c_msg = secq_fe_to_bytes(&(msg_fe + msg_blind));

        self.state = Some(BMuSig2UserState {
            message: self.message.clone(),
            witness_data,
            alphas,
            alpha_eff: Fr::zero(),
            beta,
            rho,
            agg_pubkey,
            c0,
            c_msg,
            ek,
            nonce_aggs: vec![Projective::zero(); self.nonce_count],
            nonce_coef: Fr::zero(),
            r_effective: Projective::zero(),
            r_prime: Projective::zero(),
            c_prime: Fr::zero(),
            c_blinded: Fr::zero(),
            s_final: Fr::zero(),
        });

        // C = C0 || Cmsg: the message is committed before any nonce is seen.
        let mut payload = ark_to_bytes(&c0);
        payload.extend_from_slice(&c_msg);
        payload
    }

    /// Second move without the proof: aggregate the signers' nonces, blind them,
    /// compute b, R, R', c and the statement/witness for the NIZK.
    pub(crate) fn prepare_round2(&mut self, responses: &[ProtocolMessage]) -> Result<BMuSig2Round2, String> {
        let nonce_count = self.nonce_count;
        if responses.len() != self.signer_pubkeys.len() {
            return Err(format!(
                "Expected nonces from {} signers, got {} responses",
                self.signer_pubkeys.len(),
                responses.len()
            ));
        }
        let state = self.state.as_mut().ok_or("Round 1 (commitment) not done")?;
        let g = crate::helpers::circuit_generator();

        // Parse all signer nonces (nonce_count * 33 bytes per signer)
        let mut nonce_aggs = vec![Projective::zero(); nonce_count];
        for resp in responses {
            let data = match resp {
                ProtocolMessage::Round1(data) if data.len() == 33 * nonce_count => data,
                _ => return Err("Malformed nonce message from a signer".into()),
            };
            for l in 0..nonce_count {
                let start = l * 33;
                let r = try_point_from_bytes(&data[start..start + 33])
                    .ok_or("Signer nonce is not a valid curve point")?;
                nonce_aggs[l] += r;
            }
        }
        if nonce_aggs.iter().any(|r| r.is_zero()) {
            return Err("Aggregated nonce is the point at infinity".into());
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
        let (b, _b_secq) = compute_nonce_coef_generic(&state.agg_pubkey, &blinded_nonces, &msg_hash);
        state.nonce_coef = b;

        // Powers of b in the scalar field Fr (mod the group order), as in the
        // circuit's Horner evaluation and in the signers' partial signatures.
        let b_powers = compute_b_powers(&b, nonce_count);

        // R = Σ b^(t-1) R_t,   R' = Σ b^(t-1) R'_t   and   α = Σ b^(t-1) α_t
        let mut r_effective = Projective::zero();
        let mut r_prime = Projective::zero();
        let mut alpha_eff = Fr::zero();
        for l in 0..nonce_count {
            r_effective += nonce_aggs[l] * b_powers[l];
            r_prime += blinded_nonces[l] * b_powers[l];
            alpha_eff += state.alphas[l] * b_powers[l];
        }
        state.r_effective = r_effective;
        state.r_prime = r_prime;
        state.alpha_eff = alpha_eff;

        // Sanity check: R' = R + α*G + β*X_agg (what the signers use is R)
        debug_assert!(
            r_prime == r_effective + g * alpha_eff + state.agg_pubkey * state.beta,
            "R' != R + alpha*G + beta*X"
        );

        // Compute challenge: c' = SHA256(R'.x || X.x || msg_hash)
        let c_prime = compute_challenge_circuit(&r_prime, &state.agg_pubkey, &msg_hash);
        state.c_prime = c_prime;

        // Blinded challenge: c = c' + β
        let c_blinded = c_prime + state.beta;
        state.c_blinded = c_blinded;

        // Statement (as the signers will rebuild it) and witness for the NIZK
        let public_inputs = build_public_inputs(state, c_blinded);
        let witness = BMuSig2Witness {
            rho: nizk::ark_fr_to_bytes(&state.rho),
            witness_data: state.witness_data,
        };

        Ok(BMuSig2Round2 {
            c: c_blinded,
            b,
            nonce_aggs: nonce_aggs.iter().map(|r| r.into_affine()).collect(),
            public_inputs,
            witness,
        })
    }

    /// Third move: aggregate the partial signatures, check g^s = R * X^c
    /// (before unblinding) and unblind.
    pub(crate) fn finish(&mut self, responses: &[ProtocolMessage]) -> Result<(), String> {
        if responses.len() != self.signer_pubkeys.len() {
            return Err(format!(
                "Expected partial signatures from {} signers, got {} responses",
                self.signer_pubkeys.len(),
                responses.len()
            ));
        }
        let state = self.state.as_mut().ok_or("No state available")?;

        // Aggregate partial signatures
        let mut s_agg = Fr::zero();
        for resp in responses {
            let data = match resp {
                ProtocolMessage::Round2(data) => data,
                _ => return Err("Malformed partial signature message".into()),
            };
            log_size("Signer Round2 (s_i)", data.len());
            let s_i: Fr = try_scalar_from_bytes(data)
                .ok_or("Partial signature is not a canonical scalar")?;
            s_agg += s_i;
        }

        // U2 check: g^s == R * X^c for the aggregate response
        let g = circuit_generator();
        if g * s_agg != state.r_effective + state.agg_pubkey * state.c_blinded {
            return Err("Aggregate partial signature check failed: g^s != R * X^c".into());
        }

        // Unblind: s' = s_agg + α  with α = Σ b^(t-1) α_t
        state.s_final = s_agg + state.alpha_eff;
        Ok(())
    }
}

impl BlindProtocolUser for BMuSig2User {
    fn next_step(&mut self, responses: &[ProtocolMessage]) -> Result<Option<ProtocolMessage>, String> {
        match self.round {
            // Initial: commit to the message, C = Enc(m, α_1..α_nu, β), and send C
            0 => {
                self.round = 1;
                let payload = self.round1_commit();
                log_size("User Init (C0, Cmsg)", payload.len());
                Ok(Some(ProtocolMessage::Init(payload)))
            }

            // Received nonces from signers, compute and send blinded challenge
            1 => {
                self.round = 2;
                let nonce_count = self.nonce_count;
                let round2 = self.prepare_round2(responses)?;

                // Generate NIZK proof
                println!("   Generating NIZK proof...");
                // The user loads the circuit for this issuance itself (a client
                // that asks for one token has to), then computes the witness
                // and proves. The two are timed separately.
                let circuit_load_start = std::time::Instant::now();
                let circuit = nizk::load_prover_circuit(&self.workspace_root, nonce_count)
                    .map_err(|e| format!("Circuit load failed: {}", e))?;
                self.last_circuit_load_time = Some(circuit_load_start.elapsed());
                let proof_gen_start = std::time::Instant::now();
                let proof = nizk::prove_with_circuit(&circuit, &self.workspace_root, &round2.public_inputs, &round2.witness, nonce_count)
                    .map_err(|e| format!("NIZK proof failed: {}", e))?;
                let proof_gen_time = proof_gen_start.elapsed();
                drop(circuit);
                self.last_proof_gen_time = Some(proof_gen_time);
                println!("   Proof generated ({} bytes) in {:?}", proof.size(), proof_gen_time);

                // Send: c || b || R_1..R_nu || proof
                let payload = encode_round2(&round2.c, &round2.b, &round2.nonce_aggs, &proof.proof_bytes);

                log_size("User Round1 (c, b, nonces, proof)", payload.len());
                Ok(Some(ProtocolMessage::Round1(payload)))
            }

            // Received partial signatures, aggregate, check and unblind
            2 => {
                self.round = 3;
                self.finish(responses)?;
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

/// Powers 1, b, b^2, ..., b^(nu-1) in the scalar field Fr (mod the group order n).
///
/// The circuit computes R' by Horner's rule with the scalar b, i.e. it multiplies
/// by (b mod n) at every step, so the powers must be taken mod n. (Earlier
/// versions took the powers in the circuit field p and reduced afterwards, which
/// is a different value for nu = 4.)
fn compute_b_powers(b: &Fr, nonce_count: usize) -> Vec<Fr> {
    let mut powers = Vec::with_capacity(nonce_count);
    let mut pow = Fr::from(1u64);
    for _ in 0..nonce_count {
        powers.push(pow);
        pow *= *b;
    }
    powers
}

/// Aggregated public key X = Σ a_i * X_i for the key set `all_keys`.
fn aggregate_pubkeys(all_keys: &[Affine]) -> Projective {
    let mut agg = Projective::zero();
    for pk in all_keys {
        let a_i = compute_key_agg_coef(all_keys, pk);
        agg += pk.into_group() * a_i;
    }
    agg
}

/// A public key must be a point on the curve other than the identity.
/// (secp256k1 has cofactor 1, so on-curve implies in the group.)
fn is_valid_pubkey(p: &Affine) -> bool {
    !p.is_zero() && p.is_on_curve()
}

/// Deserialize a compressed point; rejects malformed encodings, points off the
/// curve and the point at infinity. (secp256k1 has cofactor 1.)
fn try_point_from_bytes(data: &[u8]) -> Option<Affine> {
    use ark_serialize::CanonicalDeserialize;
    let p = Affine::deserialize_compressed(data).ok()?;
    if p.is_zero() { None } else { Some(p) }
}

/// Deserialize a canonical scalar (< n).
fn try_scalar_from_bytes(data: &[u8]) -> Option<Fr> {
    use ark_serialize::CanonicalDeserialize;
    if data.len() != 32 {
        return None;
    }
    Fr::deserialize_compressed(data).ok()
}

/// Canonical circuit-field element from little-endian bytes (None if >= p).
fn try_bytes_to_secq_fe(bytes: &[u8; 32]) -> Option<SecqFieldElement> {
    let mut be_bytes = *bytes;
    be_bytes.reverse();
    Option::from(SecqFieldElement::from_repr(be_bytes.into()))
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

    BMuSig2PublicInputs {
        x_agg: ark_point_to_bytes(&x_agg_affine),
        nonce_aggs,
        b: ark_fr_to_bytes(&state.nonce_coef),
        c: ark_fr_to_bytes(&c_blinded),
        c0: ark_point_to_bytes(&c0_affine),
        c_msg: state.c_msg,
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
///
/// Messages longer than 32 bytes are rejected: truncating them would make every
/// message with the same first 32 bytes share one signature. Hash long messages
/// to 32 bytes before signing. Shorter messages are zero-padded, so a message
/// and the same message with trailing zero bytes are the same signed value.
pub fn compute_witness_data(message: &[u8]) -> [[u8; 32]; 1] {
    assert!(
        message.len() <= 32,
        "BMuSig2 (Spartan) signs at most 32 bytes; got {} bytes (hash the message first)",
        message.len()
    );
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

/// Affine point from the (x, y) little-endian byte pair used in the public inputs.
/// Rejects non-canonical coordinates and points off the curve.
fn point_from_le_bytes(xy: &([u8; 32], [u8; 32])) -> Option<Affine> {
    use ark_secp256k1::Fq;
    let x = Fq::from_le_bytes_mod_order(&xy.0);
    let y = Fq::from_le_bytes_mod_order(&xy.1);
    let p = Affine::new_unchecked(x, y);
    if ark_point_to_bytes(&p) != *xy || !p.is_on_curve() {
        return None;
    }
    Some(p)
}

/// Native check of the relation that the NIZK proves, given the witness.
///
/// This is a line-by-line Rust counterpart of `BMuSig2_BlindCore` in
/// circom_circuits/BMuSig2_secp256k1/bmusig2_secp256k1_blind_core.circom and is
/// the reference for what the circuit must accept:
///
///   C0 == rho*G,  S = rho*ek,  (alpha_t, beta, msg_blind) = KDF(S)
///   m = SHA256(witness),  Cmsg == m + msg_blind
///   R'_1 = R_1 + alpha_1 G + beta X,  R'_t = R_t + alpha_t G
///   b == H_non(X, R'_1..R'_nu, m)
///   R' = R'_1 + b (R'_2 + b (... + b R'_nu))       (Horner, b mod n)
///   c == SHA256(R'.x || X.x || m) + beta  mod n,   c < n
///
/// It is used by the tests in place of the Spartan verifier (the "proof" is
/// then the witness itself) and can be used to debug a failing proof.
pub fn check_relation_native(public_inputs: &BMuSig2PublicInputs, witness: &BMuSig2Witness) -> bool {
    let nu = public_inputs.nonce_aggs.len();
    if nu != 2 && nu != 4 {
        return false;
    }
    let g = circuit_generator();

    let (x_agg, c0, ek) = match (
        point_from_le_bytes(&public_inputs.x_agg),
        point_from_le_bytes(&public_inputs.c0),
        point_from_le_bytes(&public_inputs.ek),
    ) {
        (Some(x), Some(c0), Some(ek)) => (x, c0, ek),
        _ => return false,
    };
    let mut nonce_aggs = Vec::with_capacity(nu);
    for r in &public_inputs.nonce_aggs {
        match point_from_le_bytes(r) {
            Some(p) => nonce_aggs.push(p),
            None => return false,
        }
    }

    // C0 == rho*G,  S = rho*ek
    let rho = Fr::from_le_bytes_mod_order(&witness.rho);
    if (g * rho).into_affine() != c0 {
        return false;
    }
    let s = (ek.into_group() * rho).into_affine();
    let (s_x, s_y) = ark_point_to_bytes(&s);
    let o = compute_poseidon_blinding(bytes_to_secq_fe(&s_x), bytes_to_secq_fe(&s_y));
    let to_fr = |fe: &SecqFieldElement| Fr::from_le_bytes_mod_order(&secq_fe_to_bytes(fe));
    let beta = to_fr(&o[nu]);

    // Cmsg == m + msg_blind  (circuit field)
    let msg_hash = compute_sha256_witness(&witness.witness_data);
    let c_msg = secq_fe_to_bytes(&(bytes_to_secq_fe(&msg_hash) + o[nu + 1]));
    if c_msg != public_inputs.c_msg {
        return false;
    }

    // Blinded nonces
    let x_proj: Projective = x_agg.into_group();
    let blinded: Vec<Projective> = nonce_aggs.iter().enumerate()
        .map(|(l, r)| {
            let mut p = r.into_group() + g * to_fr(&o[l]);
            if l == 0 {
                p += x_proj * beta;
            }
            p
        })
        .collect();

    // b == H_non(X, R'_1..R'_nu, m)  (equality in the circuit field)
    let (_, b_secq) = compute_nonce_coef_generic(&x_proj, &blinded, &msg_hash);
    if secq_fe_to_bytes(&b_secq) != public_inputs.b {
        return false;
    }
    let b = Fr::from_le_bytes_mod_order(&public_inputs.b);

    // R' by Horner's rule with the scalar b
    let mut r_prime = blinded[nu - 1];
    for j in 0..nu - 1 {
        r_prime = blinded[nu - 2 - j] + r_prime * b;
    }

    // c == H_sig(R', X, m) + beta mod n, with c canonical (< n)
    let c = Fr::from_le_bytes_mod_order(&public_inputs.c);
    if nizk::ark_fr_to_bytes(&c) != public_inputs.c {
        return false;
    }
    compute_challenge_circuit(&r_prime, &x_proj, &msg_hash) + beta == c
}

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------
    // Test harness
    // ------------------------------------------------------------------

    struct Party {
        signers: Vec<BMuSig2Signer>,
        sks: Vec<Fr>,
        pks: Vec<Affine>,
    }

    fn setup(n_signers: usize, nonce_count: usize) -> Party {
        let mut rng = OsRng;
        let g = circuit_generator();
        let sks: Vec<Fr> = (0..n_signers).map(|_| Fr::rand(&mut rng)).collect();
        let pks: Vec<Affine> = sks.iter().map(|sk| (g * sk).into_affine()).collect();
        let mut signers: Vec<BMuSig2Signer> = sks.iter()
            .map(|sk| BMuSig2Signer::new_with_nonce_count(*sk, nonce_count))
            .collect();
        for s in signers.iter_mut() {
            s.set_key_agg_coef(&pks);
        }
        Party { signers, sks, pks }
    }

    fn new_user(party: &Party, message: &[u8], nonce_count: usize) -> BMuSig2User {
        BMuSig2User::with_workspace_and_nonce_count(
            party.pks.clone(), message.to_vec(), ".".to_string(), nonce_count)
    }

    /// Stand-in for the Spartan proof in tests that must run without compiled
    /// circuits: the "proof" is the witness itself (rho || witness_data) and the
    /// verifier evaluates the relation natively on the statement that the SIGNER
    /// built. Sound but not zero-knowledge; it exercises exactly the code path
    /// around `nizk::verify`.
    fn witness_as_proof(witness: &BMuSig2Witness) -> Vec<u8> {
        let mut bytes = witness.rho.to_vec();
        bytes.extend_from_slice(&witness.witness_data[0]);
        bytes
    }

    fn native_verifier(
        public_inputs: &BMuSig2PublicInputs,
        proof: &BMuSig2Proof,
        nonce_count: usize,
    ) -> Result<bool, String> {
        if proof.proof_bytes.len() != 64 {
            return Ok(false);
        }
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&proof.proof_bytes[0..32]);
        let mut w = [0u8; 32];
        w.copy_from_slice(&proof.proof_bytes[32..64]);
        let witness = BMuSig2Witness { rho, witness_data: [w] };
        Ok(public_inputs.nonce_aggs.len() == nonce_count
            && check_relation_native(public_inputs, &witness))
    }

    fn round1(party: &mut Party, init: &ProtocolMessage) -> Vec<ProtocolMessage> {
        party.signers.iter_mut().map(|s| s.handle_step(init).unwrap()).collect()
    }

    fn sign2_all(party: &mut Party, payload: &[u8]) -> Vec<Result<ProtocolMessage, String>> {
        party.signers.iter_mut().map(|s| s.sign2_with(payload, native_verifier)).collect()
    }

    fn parse_signature(sig: &[u8]) -> (Projective, Fr) {
        let r_prime: Projective = try_point_from_bytes(&sig[0..33]).unwrap().into_group();
        let s_prime: Fr = try_scalar_from_bytes(&sig[33..65]).unwrap();
        (r_prime, s_prime)
    }

    /// Honest run with the native relation check in place of the Spartan proof.
    fn run_honest_flow(nonce_count: usize) {
        let message = b"Hello, BMuSig2!";
        let mut party = setup(3, nonce_count);
        let mut user = new_user(&party, message, nonce_count);
        let g = circuit_generator();

        // Round 1: the commitment C0 || Cmsg goes out before any nonce exists
        let init = user.next_step(&[]).unwrap().unwrap();
        match &init {
            ProtocolMessage::Init(c) => assert_eq!(c.len(), INIT_MSG_LEN),
            _ => panic!("expected Init"),
        }
        assert!(party.signers.iter().all(|s| !s.has_open_session()));
        let nonces = round1(&mut party, &init);
        assert!(party.signers.iter().all(|s| s.has_open_session()));

        // Round 2
        let r2 = user.prepare_round2(&nonces).unwrap();
        assert!(check_relation_native(&r2.public_inputs, &r2.witness));
        let payload = encode_round2(&r2.c, &r2.b, &r2.nonce_aggs, &witness_as_proof(&r2.witness));
        let partials: Vec<ProtocolMessage> =
            sign2_all(&mut party, &payload).into_iter().map(|r| r.unwrap()).collect();
        assert!(party.signers.iter().all(|s| !s.has_open_session()));

        // Per-signer partial signature check:
        //   g^{s_i} == prod_t R_{i,t}^{b^(t-1)} * X_i^{c * a_i}
        let b_powers = compute_b_powers(&r2.b, nonce_count);
        assert_eq!(b_powers[1], r2.b);
        for (i, partial) in partials.iter().enumerate() {
            let s_i: Fr = match partial {
                ProtocolMessage::Round2(d) => try_scalar_from_bytes(d).unwrap(),
                _ => panic!("expected Round2"),
            };
            let nonce_bytes = match &nonces[i] {
                ProtocolMessage::Round1(d) => d,
                _ => panic!("expected Round1"),
            };
            let mut rhs = Projective::zero();
            for t in 0..nonce_count {
                let r_it = try_point_from_bytes(&nonce_bytes[33 * t..33 * (t + 1)]).unwrap();
                rhs += r_it.into_group() * b_powers[t];
            }
            let a_i = compute_key_agg_coef(&party.pks, &party.pks[i]);
            rhs += party.pks[i].into_group() * (r2.c * a_i);
            assert_eq!(g * s_i, rhs, "partial signature of signer {} is invalid", i);
            assert_eq!(party.pks[i], (g * party.sks[i]).into_affine());
        }

        // Finish: U2 check, unblinding, and the final signature verifies as a
        // plain Schnorr signature under X.
        user.finish(&partials).unwrap();
        let sig = user.finalize().unwrap();
        let (r_prime, s_prime) = parse_signature(&sig);
        let x_agg = aggregate_pubkeys(&party.pks);
        assert!(verify_schnorr_signature(&r_prime, &s_prime, &x_agg, &compute_msg_hash(message)));

        // End-to-end identity R' = prod_t R'_t^{b^(t-1)}: R' equals R + alpha*G + beta*X
        let state = user.state.as_ref().unwrap();
        assert_eq!(r_prime, state.r_effective + g * state.alpha_eff + state.agg_pubkey * state.beta);
        // b is computed from the blinded nonces, not from R_1..R_nu
        let (b_unblinded, _) = compute_nonce_coef_generic(
            &state.agg_pubkey, &state.nonce_aggs, &compute_msg_hash(message));
        assert_ne!(r2.b, b_unblinded);
    }

    #[test]
    fn test_honest_flow_2_nonces() {
        run_honest_flow(2);
    }

    #[test]
    fn test_honest_flow_4_nonces() {
        run_honest_flow(4);
    }

    #[test]
    #[should_panic(expected = "at most 32 bytes")]
    fn test_long_message_is_rejected() {
        // 33 bytes: truncation would make it collide with its 32-byte prefix
        compute_witness_data(&[7u8; 33]);
    }

    #[test]
    #[should_panic(expected = "valid, non-identity")]
    fn test_identity_public_key_is_rejected() {
        let mut signer = BMuSig2Signer::new(Fr::from(5u64));
        let keys = [signer.public_key, Affine::identity()];
        signer.set_key_agg_coef(&keys);
    }

    #[test]
    fn test_default_nonce_count_is_4() {
        assert_eq!(DEFAULT_NONCE_COUNT, 4);
        assert_eq!(BMuSig2Signer::new(Fr::from(7u64)).nonce_count(), 4);
        let signer = BMuSig2Signer::new(Fr::from(7u64));
        assert_eq!(BMuSig2User::new(vec![signer.public_key], vec![]).nonce_count(), 4);
    }

    // ------------------------------------------------------------------
    // Negative tests
    // ------------------------------------------------------------------

    /// Runs round 1 and returns everything needed to build Sign_2 requests.
    fn open_sessions(nonce_count: usize) -> (Party, BMuSig2User, BMuSig2Round2) {
        let mut party = setup(2, nonce_count);
        let mut user = new_user(&party, b"negative test", nonce_count);
        let init = user.next_step(&[]).unwrap().unwrap();
        let nonces = round1(&mut party, &init);
        let r2 = user.prepare_round2(&nonces).unwrap();
        (party, user, r2)
    }

    fn assert_all_rejected(results: Vec<Result<ProtocolMessage, String>>, needle: &str) {
        for r in results {
            let err = r.expect_err("signer must reject");
            assert!(err.contains(needle), "unexpected error: {}", err);
        }
    }

    #[test]
    fn test_wrong_b_is_rejected() {
        for nonce_count in [2, 4] {
            let (mut party, _user, r2) = open_sessions(nonce_count);
            let wrong_b = r2.b + Fr::from(1u64);
            let payload = encode_round2(&r2.c, &wrong_b, &r2.nonce_aggs, &witness_as_proof(&r2.witness));
            assert_all_rejected(sign2_all(&mut party, &payload), "verification FAILED");
        }
    }

    #[test]
    fn test_wrong_c_is_rejected() {
        for nonce_count in [2, 4] {
            let (mut party, _user, r2) = open_sessions(nonce_count);
            let wrong_c = r2.c + Fr::from(1u64);
            let payload = encode_round2(&wrong_c, &r2.b, &r2.nonce_aggs, &witness_as_proof(&r2.witness));
            assert_all_rejected(sign2_all(&mut party, &payload), "verification FAILED");
        }
    }

    #[test]
    fn test_wrong_nonces_are_rejected() {
        let (mut party, _user, r2) = open_sessions(4);
        let mut nonce_aggs = r2.nonce_aggs.clone();
        nonce_aggs[1] = (nonce_aggs[1].into_group() + circuit_generator()).into_affine();
        let payload = encode_round2(&r2.c, &r2.b, &nonce_aggs, &witness_as_proof(&r2.witness));
        assert_all_rejected(sign2_all(&mut party, &payload), "verification FAILED");
    }

    /// The commitment is fixed in round 1: a proof about a different C (here a
    /// different message, chosen after seeing the nonces) is rejected because
    /// the signer puts the STORED C into the statement.
    #[test]
    fn test_changed_commitment_is_rejected() {
        for nonce_count in [2, 4] {
            let mut party = setup(2, nonce_count);
            let mut user_a = new_user(&party, b"message committed in round 1", nonce_count);
            let init_a = user_a.next_step(&[]).unwrap().unwrap();
            let nonces = round1(&mut party, &init_a);

            // Second commitment, never sent to the signers
            let mut user_b = new_user(&party, b"message chosen after the nonces", nonce_count);
            let _init_b = user_b.next_step(&[]).unwrap().unwrap();
            let r2_b = user_b.prepare_round2(&nonces).unwrap();
            // ... it is a valid statement/witness pair on its own
            assert!(check_relation_native(&r2_b.public_inputs, &r2_b.witness));

            let payload = encode_round2(&r2_b.c, &r2_b.b, &r2_b.nonce_aggs, &witness_as_proof(&r2_b.witness));
            assert_all_rejected(sign2_all(&mut party, &payload), "verification FAILED");
        }
    }

    /// Changing only Cmsg (or only C0) between the two rounds is rejected too.
    #[test]
    fn test_tampered_commitment_parts_are_rejected() {
        for tamper_c0 in [false, true] {
            let nonce_count = 4;
            let mut party = setup(2, nonce_count);
            let mut user = new_user(&party, b"tamper", nonce_count);
            let init = user.next_step(&[]).unwrap().unwrap();
            let mut c = match init {
                ProtocolMessage::Init(c) => c,
                _ => panic!("expected Init"),
            };
            if tamper_c0 {
                let other = (circuit_generator() * Fr::from(42u64)).into_affine();
                c[0..33].copy_from_slice(&ark_to_bytes(&other));
            } else {
                c[33..65].copy_from_slice(&[0u8; 32]);
                c[33] = 5; // Cmsg := 5
            }
            let nonces = round1(&mut party, &ProtocolMessage::Init(c));
            let r2 = user.prepare_round2(&nonces).unwrap();
            let payload = encode_round2(&r2.c, &r2.b, &r2.nonce_aggs, &witness_as_proof(&r2.witness));
            assert_all_rejected(sign2_all(&mut party, &payload), "verification FAILED");
        }
    }

    /// One Sign_2 per session: the second request fails, after a successful
    /// first request ...
    #[test]
    fn test_second_sign2_on_same_session_is_rejected() {
        for nonce_count in [2, 4] {
            let (mut party, _user, r2) = open_sessions(nonce_count);
            let payload = encode_round2(&r2.c, &r2.b, &r2.nonce_aggs, &witness_as_proof(&r2.witness));
            for r in sign2_all(&mut party, &payload) {
                r.expect("first Sign_2 must succeed");
            }
            assert_all_rejected(sign2_all(&mut party, &payload), "No open signing session");
        }
    }

    /// ... and after a rejected one (the nonces are gone either way).
    #[test]
    fn test_session_is_closed_after_rejected_sign2() {
        let (mut party, _user, r2) = open_sessions(4);
        let wrong_c = r2.c + Fr::from(1u64);
        let bad = encode_round2(&wrong_c, &r2.b, &r2.nonce_aggs, &witness_as_proof(&r2.witness));
        assert_all_rejected(sign2_all(&mut party, &bad), "verification FAILED");
        let good = encode_round2(&r2.c, &r2.b, &r2.nonce_aggs, &witness_as_proof(&r2.witness));
        assert_all_rejected(sign2_all(&mut party, &good), "No open signing session");
    }

    #[test]
    fn test_sign2_without_session_is_rejected() {
        let (_party, _user, r2) = open_sessions(4);
        let payload = encode_round2(&r2.c, &r2.b, &r2.nonce_aggs, &witness_as_proof(&r2.witness));
        // fresh signers that never saw an Init
        let mut fresh = setup(2, 4);
        assert_all_rejected(sign2_all(&mut fresh, &payload), "No open signing session");
        // the trait entry point behaves the same (no circuit needed to get there)
        let err = fresh.signers[0].handle_step(&ProtocolMessage::Round1(payload)).unwrap_err();
        assert!(err.contains("No open signing session"), "{}", err);
    }

    #[test]
    fn test_init_without_full_commitment_is_rejected() {
        let mut party = setup(1, 4);
        let signer = &mut party.signers[0];
        // no commitment at all
        assert!(signer.handle_step(&ProtocolMessage::Init(vec![])).is_err());
        // C0 only (the pre-revision message): Cmsg missing
        let c0 = ark_to_bytes(&(circuit_generator() * Fr::from(3u64)).into_affine());
        assert_eq!(c0.len(), 33);
        assert!(signer.handle_step(&ProtocolMessage::Init(c0.clone())).is_err());
        // garbage C0
        let mut bad = vec![0xffu8; 33];
        bad.extend_from_slice(&[0u8; 32]);
        assert!(signer.handle_step(&ProtocolMessage::Init(bad)).is_err());
        // non-canonical Cmsg (>= p)
        let mut bad = c0.clone();
        bad.extend_from_slice(&[0xffu8; 32]);
        assert!(signer.handle_step(&ProtocolMessage::Init(bad)).is_err());
        // no session was opened by any of these
        assert!(!signer.has_open_session());
        // well-formed commitment
        let mut ok = c0;
        ok.extend_from_slice(&[1u8; 32]);
        assert!(signer.handle_step(&ProtocolMessage::Init(ok)).is_ok());
        assert!(signer.has_open_session());
    }

    /// The signer uses its own ek and its own X: a statement proved for another
    /// encryption key is rejected.
    #[test]
    fn test_wrong_encryption_key_is_rejected() {
        let nonce_count = 4;
        let mut party = setup(2, nonce_count);
        let other_ek = (circuit_generator() * Fr::from(12345u64)).into_affine();
        assert_ne!(other_ek, setup_encryption_key());
        let mut user = BMuSig2User::with_setup(
            party.pks.clone(), b"wrong ek".to_vec(), ".".to_string(), nonce_count, other_ek);
        let init = user.next_step(&[]).unwrap().unwrap();
        let nonces = round1(&mut party, &init);
        let r2 = user.prepare_round2(&nonces).unwrap();
        assert!(check_relation_native(&r2.public_inputs, &r2.witness));
        let payload = encode_round2(&r2.c, &r2.b, &r2.nonce_aggs, &witness_as_proof(&r2.witness));
        assert_all_rejected(sign2_all(&mut party, &payload), "verification FAILED");
    }

    /// U2: the user checks g^s = R * X^c before unblinding.
    #[test]
    fn test_user_rejects_bad_partial_signature() {
        let (mut party, mut user, r2) = open_sessions(4);
        let payload = encode_round2(&r2.c, &r2.b, &r2.nonce_aggs, &witness_as_proof(&r2.witness));
        let mut partials: Vec<ProtocolMessage> =
            sign2_all(&mut party, &payload).into_iter().map(|r| r.unwrap()).collect();
        let s_0: Fr = match &partials[0] {
            ProtocolMessage::Round2(d) => try_scalar_from_bytes(d).unwrap(),
            _ => panic!("expected Round2"),
        };
        partials[0] = ProtocolMessage::Round2(ark_to_bytes(&(s_0 + Fr::from(1u64))));
        let err = user.finish(&partials).unwrap_err();
        assert!(err.contains("g^s != R * X^c"), "{}", err);
    }

    #[test]
    fn test_setup_encryption_key() {
        let ek = setup_encryption_key();
        assert!(ek.is_on_curve());
        assert!(!ek.is_zero());
        assert_eq!(ek, setup_encryption_key());
        assert_ne!(ek, circuit_generator().into_affine());
    }

    // ------------------------------------------------------------------
    // End-to-end with the real Spartan NIZK (needs compiled circuits)
    // ------------------------------------------------------------------

    fn run_nizk_flow(nonce_count: usize) {
        use crate::nizk;

        let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent().unwrap()
            .parent().unwrap()
            .to_string_lossy()
            .to_string();

        println!("Initializing NIZK circuit ({} nonces)...", nonce_count);
        nizk::init_circuit_with_nonce_count(&workspace_root, nonce_count)
            .expect("circuit not compiled: see README (circom-secq)");

        let message = b"Hello, BMuSig2!".to_vec();
        let mut party = setup(3, nonce_count);
        let mut user = BMuSig2User::with_workspace_and_nonce_count(
            party.pks.clone(), message.clone(), workspace_root, nonce_count);

        // Step 1: User sends Init (commitment)
        let init_msg = user.next_step(&[]).unwrap().unwrap();
        assert!(matches!(init_msg, ProtocolMessage::Init(_)));

        // Step 2: Signers respond with nonces
        let nonces = round1(&mut party, &init_msg);

        // Step 3: User sends blinded challenge + proof
        let challenge_msg = user.next_step(&nonces).unwrap().unwrap();

        // Step 4: Signers rebuild the statement, verify, and sign
        let partials: Vec<ProtocolMessage> = party.signers.iter_mut()
            .map(|s| s.handle_step(&challenge_msg).unwrap())
            .collect();

        // A replay of the same request is rejected (single-use session)
        assert!(party.signers[0].handle_step(&challenge_msg).is_err());

        // Step 5: User finalizes
        assert!(user.next_step(&partials).unwrap().is_none());
        let sig = user.finalize().unwrap();
        let (r_prime, s_prime) = parse_signature(&sig);
        let x_agg = aggregate_pubkeys(&party.pks);
        assert!(verify_schnorr_signature(&r_prime, &s_prime, &x_agg, &compute_msg_hash(&message)));

        // Negative: a tampered c must fail real proof verification
        let mut party2 = setup(2, nonce_count);
        let mut user2 = BMuSig2User::with_workspace_and_nonce_count(
            party2.pks.clone(), message.clone(),
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap()
                .to_string_lossy().to_string(),
            nonce_count);
        let init2 = user2.next_step(&[]).unwrap().unwrap();
        let nonces2 = round1(&mut party2, &init2);
        let mut bad = match user2.next_step(&nonces2).unwrap().unwrap() {
            ProtocolMessage::Round1(d) => d,
            _ => panic!("expected Round1"),
        };
        let c: Fr = try_scalar_from_bytes(&bad[0..32]).unwrap();
        bad[0..32].copy_from_slice(&ark_to_bytes(&(c + Fr::from(1u64))));
        assert!(party2.signers[0].handle_step(&ProtocolMessage::Round1(bad)).is_err());

        println!("BMuSig2 protocol with Spartan NIZK completed successfully!");
    }

    #[test]
    #[ignore = "needs the compiled 2-nonce secp256k1 circuit (circom-secq), see README"]
    fn test_bmusig2_nizk_flow_2_nonces() {
        run_nizk_flow(2);
    }

    #[test]
    #[ignore = "needs the compiled 4-nonce secp256k1 circuit (circom-secq), see README"]
    fn test_bmusig2_nizk_flow_4_nonces() {
        run_nizk_flow(4);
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
