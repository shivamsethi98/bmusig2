//! BJB has two field types
//! 
//! - `Fq` = `ark_bn254::Fr` = BN254 scalar field = BJB base field (point coordinates)
//!   - Used in circuit arithmetic
//!   - Used in Poseidon hashing (inputs and outputs)
//!   - Point coordinates (x, y) live in this field
//! 
//! - `Fr` = `ark_ed_on_bn254::Fr` = BJB scalar field (251-bit subgroup order)
//!   - Used for private keys, nonces
//!   - Used in curve scalar multiplication

/// BN254 scalar field (254-bit) - used for circuit arithmetic, Poseidon, point coordinates
pub type BN254Fr = ark_bn254::Fr;

/// BJB scalar field (251-bit) - used for private keys, nonces, curve operations
pub type BJBFr = ark_ed_on_bn254::Fr;

use ark_ed_on_bn254::{EdwardsAffine, EdwardsProjective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{UniformRand, PrimeField, BigInteger};
use ark_std::Zero;
use rand::Rng;

use crate::poseidon::{PoseidonHasher, PoseidonEx, poseidon_sponge_7};
use crate::nizk::{BJBPoint, BJBProof, BJBPublicInputs, BJBWitness};


// ============================================================================
// Field Conversions
// ============================================================================

/// Convert BN254 Fr (254-bit) to BJB Fr (251-bit)
/// Values are reduced modulo BJB order
pub fn bn254_to_bjb(f: &BN254Fr) -> BJBFr {
    let bytes = f.into_bigint().to_bytes_le();
    BJBFr::from_le_bytes_mod_order(&bytes)
}

/// Convert BJB Fr (251-bit) to BN254 Fr (254-bit)
/// Always fits since BJB order < BN254 order
pub fn bjb_to_bn254(f: &BJBFr) -> BN254Fr {
    let bytes = f.into_bigint().to_bytes_le();
    BN254Fr::from_le_bytes_mod_order(&bytes)
}


pub fn add_mod_bjb_order(a: &BN254Fr, b: &BN254Fr) -> BN254Fr {
    use num_bigint::BigUint;
    
    // BJB scalar field order (251 bits)
    let q_bjb = BigUint::parse_bytes(
        b"2736030358979909402780800718157159386076813972158567259200215660948447373041",
        10
    ).unwrap();
    
    // Convert a and b to BigUint
    let a_bytes = a.into_bigint().to_bytes_le();
    let b_bytes = b.into_bigint().to_bytes_le();
    let a_big = BigUint::from_bytes_le(&a_bytes);
    let b_big = BigUint::from_bytes_le(&b_bytes);
    
    // Compute (a + b) mod q_bjb
    let sum = a_big + b_big;
    let result = sum % q_bjb;
    
    // Convert back to BN254Fr
    let result_bytes = result.to_bytes_le();
    BN254Fr::from_le_bytes_mod_order(&result_bytes)
}

pub fn compute_k_hint(hash_out: &BN254Fr, beta: &BN254Fr) -> BN254Fr {
    use num_bigint::BigUint;
    
    // BJB scalar field order (251 bits)
    let q_bjb = BigUint::parse_bytes(
        b"2736030358979909402780800718157159386076813972158567259200215660948447373041",
        10
    ).unwrap();
    
    // Convert to BigUint for integer arithmetic
    let hash_bytes = hash_out.into_bigint().to_bytes_le();
    let beta_bytes = beta.into_bigint().to_bytes_le();
    let hash_big = BigUint::from_bytes_le(&hash_bytes);
    let beta_big = BigUint::from_bytes_le(&beta_bytes);
    
    // k = (hash_out + beta) / q_bjb
    let sum = hash_big + beta_big;
    let k = &sum / &q_bjb;
    
    // Convert back to BN254Fr
    let k_bytes = k.to_bytes_le();
    BN254Fr::from_le_bytes_mod_order(&k_bytes)
}


use ark_ff::Field;
use std::sync::OnceLock;

// Circomlib Base8 generator coordinates
const CIRCUIT_GX: &str = "5299619240641551281634865583518297030282874472190772894086521144482721001553";
const CIRCUIT_GY: &str = "16950150798460657717958625567821834550301663161624707787222815936182638968203";

// Cache sqrt(168700) and its inverse for efficient conversions
static SQRT_A: OnceLock<BN254Fr> = OnceLock::new();
static INV_SQRT_A: OnceLock<BN254Fr> = OnceLock::new();

fn get_sqrt_a() -> BN254Fr {
    *SQRT_A.get_or_init(|| {
        BN254Fr::from(168700u64).sqrt().expect("168700 is a quadratic residue")
    })
}

fn get_inv_sqrt_a() -> BN254Fr {
    *INV_SQRT_A.get_or_init(|| {
        get_sqrt_a().inverse().expect("sqrt(168700) is invertible")
    })
}

/// Convert a circomlib point to arkworks form: x_ark = sqrt(168700) * x_circ
#[inline]
pub fn circ_to_ark(circ: &EdwardsAffine) -> EdwardsAffine {
    EdwardsAffine::new_unchecked(get_sqrt_a() * circ.x, circ.y)
}

/// Convert an arkworks point to circomlib form: x_circ = x_ark / sqrt(168700)
#[inline]
pub fn ark_to_circ(ark: &EdwardsAffine) -> EdwardsAffine {
    EdwardsAffine::new_unchecked(get_inv_sqrt_a() * ark.x, ark.y)
}

/// Baby Jubjub generator point in ARKWORKS form (for fast scalar multiplication)
/// This is circomlib's Base8 transformed to arkworks coordinates
pub fn generator() -> EdwardsProjective {
    use num_bigint::BigUint;
    use num_traits::Num;
    
    // Parse circomlib coordinates
    let gx_int = BigUint::from_str_radix(CIRCUIT_GX, 10).unwrap();
    let gy_int = BigUint::from_str_radix(CIRCUIT_GY, 10).unwrap();
    
    let gx_bytes = gx_int.to_bytes_le();
    let gy_bytes = gy_int.to_bytes_le();
    
    let mut gx_arr = [0u8; 32];
    let mut gy_arr = [0u8; 32];
    gx_arr[..gx_bytes.len().min(32)].copy_from_slice(&gx_bytes[..gx_bytes.len().min(32)]);
    gy_arr[..gy_bytes.len().min(32)].copy_from_slice(&gy_bytes[..gy_bytes.len().min(32)]);
    
    let gx_circ = BN254Fr::from_le_bytes_mod_order(&gx_arr);
    let gy_circ = BN254Fr::from_le_bytes_mod_order(&gy_arr);
    
    // Transform to arkworks form: x_ark = sqrt(168700) * x_circ
    let gx_ark = get_sqrt_a() * gx_circ;
    let gy_ark = gy_circ; // y unchanged
    
    EdwardsProjective::from(EdwardsAffine::new_unchecked(gx_ark, gy_ark))
}


#[inline]
pub fn scalar_mul(scalar: &BJBFr, point: &EdwardsProjective) -> EdwardsProjective {
    // Point is already in arkworks form, multiply, result is in arkworks form
    *point * *scalar
}

/// Scalar multiplication with BN254 scalar (converts to BJB scalar first)
#[inline]
pub fn scalar_mul_bn254(scalar: &BN254Fr, point: &EdwardsProjective) -> EdwardsProjective {
    let bjb_scalar = bn254_to_bjb(scalar);
    *point * bjb_scalar
}

/// Convert affine point from internal arkworks form to circomlib form for circuit
#[inline]
pub fn to_circuit_affine(p: &EdwardsProjective) -> EdwardsAffine {
    ark_to_circ(&p.into_affine())
}

/// Point addition (projective for speed)
#[inline]
pub fn point_add(a: &EdwardsProjective, b: &EdwardsProjective) -> EdwardsProjective {
    *a + *b
}

/// Convert projective to affine in CIRCOMLIB form (for circuit verification)
/// Use this when you need to pass points to the circuit!
#[inline]
pub fn to_affine(p: &EdwardsProjective) -> EdwardsAffine {
    ark_to_circ(&p.into_affine())
}

/// Convert projective to affine in ARKWORKS form (for internal use)
#[inline]
pub fn to_ark_affine(p: &EdwardsProjective) -> EdwardsAffine {
    p.into_affine()
}




pub fn compute_key_agg_coeff(all_pks: &[EdwardsAffine], pk_i: &EdwardsAffine) -> BN254Fr {
    use crate::poseidon::PoseidonHasher;
    
    let hasher = PoseidonHasher::new();
    
    let mut k_hash = BN254Fr::from(0u64);
    for pk in all_pks {
        k_hash = hasher.hash3(&k_hash, &pk.x, &pk.y);
    }
    
    // Then hash with this specific public key: a_i = Poseidon(K_hash, X_i.x, X_i.y)
    hasher.hash3(&k_hash, &pk_i.x, &pk_i.y)
}


pub fn compute_all_key_agg_coeffs(all_pks: &[EdwardsAffine]) -> Vec<BN254Fr> {
    all_pks.iter()
        .map(|pk| compute_key_agg_coeff(all_pks, pk))
        .collect()
}


pub fn aggregate_public_keys_musig2(pks: &[EdwardsAffine]) -> EdwardsAffine {
    let coeffs = compute_all_key_agg_coeffs(pks);
    
    let sum: EdwardsProjective = pks.iter()
        .zip(coeffs.iter())
        .map(|(pk, a_i)| {
            let pk_ark = EdwardsProjective::from(circ_to_ark(pk));
            scalar_mul_bn254(a_i, &pk_ark)
        })
        .fold(EdwardsProjective::zero(), |acc, pk| acc + pk);
    
    to_affine(&sum)
}


/// Domain tag for deriving the DHIES encryption key.
const EK_NUMS_TAG: &[u8] = b"BMuSig2/babyjubjub/encryption-key";

/// Nothing-up-my-sleeve encryption key `ek` (circomlib form), derived by
/// hashing to the curve (try-and-increment on SHA256(tag || counter), then
/// clearing the cofactor). Nobody knows dk = log(ek), which blindness needs:
/// anyone holding dk could decrypt the user's round-1 ciphertext.
pub fn nums_encryption_key() -> EdwardsAffine {
    use sha2::{Digest, Sha256};
    for counter in 0u32.. {
        let mut hasher = Sha256::new();
        hasher.update(EK_NUMS_TAG);
        hasher.update(counter.to_le_bytes());
        let y = BN254Fr::from_be_bytes_mod_order(&hasher.finalize());
        if let Some(point) = EdwardsAffine::get_point_from_y_unchecked(y, false) {
            let point = point.mul_by_cofactor_to_group();
            if !point.is_zero() {
                return to_affine(&point);
            }
        }
    }
    unreachable!("try-and-increment always finds a point")
}

pub struct BJBMuSig2Signer {
    sk: BJBFr,
    pk: EdwardsProjective,
    nonces: Vec<BJBFr>,
    key_agg_coeff: Option<BN254Fr>,
    /// Aggregate key X computed locally from the signer set (circomlib form).
    agg_pk: Option<EdwardsAffine>,
    /// Round-1 commitment C = (C0, Cmsg), received before nonces are sent.
    commitment: Option<(EdwardsAffine, BN254Fr)>,
    nonce_count: usize,
}

impl BJBMuSig2Signer {
    pub fn new<R: Rng>(rng: &mut R) -> Self {
        Self::new_with_nonce_count(rng, 2)
    }

    pub fn new_with_nonce_count<R: Rng>(rng: &mut R, nonce_count: usize) -> Self {
        assert!(nonce_count == 2 || nonce_count == 4, "nonce_count must be 2 or 4");
        let sk = BJBFr::rand(rng);
        let pk = scalar_mul(&sk, &generator());
        Self {
            sk,
            pk,
            nonces: Vec::new(),
            key_agg_coeff: None,
            agg_pk: None,
            commitment: None,
            nonce_count,
        }
    }

    pub fn from_sk(sk: BJBFr) -> Self {
        Self::from_sk_with_nonce_count(sk, 2)
    }

    pub fn from_sk_with_nonce_count(sk: BJBFr, nonce_count: usize) -> Self {
        assert!(nonce_count == 2 || nonce_count == 4, "nonce_count must be 2 or 4");
        let pk = scalar_mul(&sk, &generator());
        Self {
            sk,
            pk,
            nonces: Vec::new(),
            key_agg_coeff: None,
            agg_pk: None,
            commitment: None,
            nonce_count,
        }
    }

    pub fn nonce_count(&self) -> usize {
        self.nonce_count
    }

    pub fn public_key(&self) -> EdwardsAffine {
        to_affine(&self.pk)
    }

    pub fn set_key_agg_coeff(&mut self, all_pks: &[EdwardsAffine]) {
        let my_pk = self.public_key();
        self.key_agg_coeff = Some(compute_key_agg_coeff(all_pks, &my_pk));
        self.agg_pk = Some(aggregate_public_keys_musig2(all_pks));
    }

    /// Round 1: store the user's commitment C = (C0, Cmsg) and only then
    /// return fresh nonces. Committing to (m, alpha, beta, gamma) before seeing
    /// nonces is what stops the user from choosing them adaptively (ROS).
    pub fn open_session<R: Rng>(
        &mut self,
        rng: &mut R,
        c0: &EdwardsAffine,
        cmsg: &BN254Fr,
    ) -> Vec<EdwardsAffine> {
        self.commitment = Some((*c0, *cmsg));
        self.generate_nonces(rng)
    }

    /// Round 2: check the statement against this signer's own view, verify
    /// the proof, and sign with the (b, c) taken from the verified statement.
    /// Each session yields at most one partial signature.
    pub fn verify_and_sign(
        &mut self,
        public_inputs: &BJBPublicInputs,
        proof: &BJBProof,
    ) -> Result<BJBFr, String> {
        if self.nonces.is_empty() {
            return Err("No open signing session".into());
        }
        let (c0, cmsg) = self.commitment.ok_or("No commitment received in round 1")?;
        let agg_pk = self.agg_pk.ok_or("Aggregate key not set (call set_key_agg_coeff)")?;

        if public_inputs.x != BJBPoint::from_affine(&agg_pk) {
            return Err("Statement aggregate key does not match the signer set".into());
        }
        if public_inputs.ek != BJBPoint::from_affine(&nums_encryption_key()) {
            return Err("Statement encryption key is not the NUMS key".into());
        }
        if public_inputs.c0 != BJBPoint::from_affine(&c0) || public_inputs.cmsg != cmsg {
            return Err("Commitment C in proof does not match round-1 commitment".into());
        }
        if public_inputs.nonce_count() != self.nonce_count {
            return Err("Wrong number of aggregate nonces".into());
        }

        // The circuit takes R as a public input, so the signer recomputes
        // R = Σ R_l · b^(l-1) itself rather than trusting the user's value.
        let b_bjb = bn254_to_bjb(&public_inputs.b);
        let mut r_eff = EdwardsProjective::zero();
        let mut b_pow = BJBFr::from(1u64);
        for nonce in &public_inputs.nonce_aggs {
            let point = circ_to_ark(&EdwardsAffine::new_unchecked(nonce.x, nonce.y));
            if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
                return Err("Aggregate nonce is not a valid subgroup point".into());
            }
            r_eff += scalar_mul(&b_pow, &EdwardsProjective::from(point));
            b_pow *= b_bjb;
        }
        if public_inputs.r != BJBPoint::from_affine(&to_affine(&r_eff)) {
            return Err("Statement R does not equal R1 + b*R2 (+ ...)".into());
        }

        let (valid, _) = crate::nizk::verify_with_nonce_count(&public_inputs.to_vec(), proof, self.nonce_count)
            .map_err(|e| format!("Proof verification error: {}", e))?;
        if !valid {
            return Err("NIZK proof verification FAILED - rejecting signing request".into());
        }

        let s_i = self.partial_sign(&public_inputs.b, &public_inputs.c);
        self.nonces.clear();
        self.commitment = None;
        Ok(s_i)
    }

    /// Generate nonces for signing round. Returns Vec of nonce public points.
    fn generate_nonces<R: Rng>(&mut self, rng: &mut R) -> Vec<EdwardsAffine> {
        self.nonces.clear();
        let mut nonce_pubs = Vec::with_capacity(self.nonce_count);

        for _ in 0..self.nonce_count {
            let r = BJBFr::rand(rng);
            let r_point = scalar_mul(&r, &generator());
            self.nonces.push(r);
            nonce_pubs.push(to_affine(&r_point));
        }

        nonce_pubs
    }

    /// Compute partial signature: s_i = Σ nonces[l] * b^l + c * a_i * x_i
    fn partial_sign(&self, b: &BN254Fr, c: &BN254Fr) -> BJBFr {
        assert!(!self.nonces.is_empty(), "Must generate nonces first");
        let a_i = self.key_agg_coeff.expect("Must call set_key_agg_coeff first");

        let b_bjb = bn254_to_bjb(b);
        let c_bjb = bn254_to_bjb(c);
        let a_i_bjb = bn254_to_bjb(&a_i);

        let mut s = BJBFr::zero();
        let mut b_pow = BJBFr::from(1u64);
        for nonce in &self.nonces {
            s += *nonce * b_pow;
            b_pow *= b_bjb;
        }
        s += c_bjb * a_i_bjb * self.sk;
        s
    }
}



/// The party requesting blind signatures
pub struct BJBMuSig2User {
    /// Encryption key (public NUMS point; nobody knows its dlog)
    ek: EdwardsProjective,
    /// Encryption randomness
    rho: Option<BJBFr>,
    /// Blinding factors (in BN254 field, from Poseidon hash)
    alpha: Option<BN254Fr>,
    beta: Option<BN254Fr>,
    msg_blind: Option<BN254Fr>,
    /// Mask for the nonce coefficient b
    gamma: Option<BN254Fr>,
}

impl BJBMuSig2User {
    pub fn new<R: Rng>(_rng: &mut R) -> Self {
        let ek = EdwardsProjective::from(circ_to_ark(&nums_encryption_key()));
        Self {
            ek,
            rho: None,
            alpha: None,
            beta: None,
            msg_blind: None,
            gamma: None,
        }
    }

    /// Get encryption public key
    pub fn encryption_key(&self) -> EdwardsAffine {
        to_affine(&self.ek)
    }

    /// Get encryption randomness
    pub fn get_rho(&self) -> Option<BJBFr> {
        self.rho
    }

    /// Get blinding factor alpha 
    pub fn get_alpha(&self) -> Option<BN254Fr> {
        self.alpha
    }

    /// Get blinding factor beta 
    pub fn get_beta(&self) -> Option<BN254Fr> {
        self.beta
    }

    /// Compute the encrypted message and ElGamal ciphertext
    /// Returns (C0, Cmsg) and stores blinding factors
    pub fn encrypt_message<R: Rng>(
        &mut self,
        rng: &mut R,
        msg: &BN254Fr,
    ) -> (EdwardsAffine, BN254Fr) {
        // Generate encryption randomness
        let rho = BJBFr::rand(rng);
        self.rho = Some(rho);
        
        // C0 = g^rho
        let c0 = scalar_mul(&rho, &generator());
        
        // Shared secret S = ek^rho
        let s = scalar_mul(&rho, &self.ek);
        let s_affine = to_affine(&s);
        
        let poseidon_ex = PoseidonEx::new();
        let state = poseidon_ex.hash_2_3(&s_affine.x, &s_affine.y);
        
        let alpha = state[0];
        let beta = state[1];      // out[1] for beta (like reference circuits)
        let msg_blind = state[2]; // out[2] for msg_blind
        // gamma: separate domain (initialState = 1), matching the circuit
        let gamma = poseidon_ex.hash_2_3_with_initial_state(&s_affine.x, &s_affine.y, &BN254Fr::from(1u64))[0];
        
        self.alpha = Some(alpha);
        self.beta = Some(beta);
        self.msg_blind = Some(msg_blind);
        self.gamma = Some(gamma);
        
        // Encrypted message: Cmsg = msg + msg_blind
        let cmsg = *msg + msg_blind;
        
        (to_affine(&c0), cmsg)
    }

    /// Mask the nonce coefficient: b = H_non + gamma mod q, together with the
    /// quotient hint kb_hint the circuit uses to check the reduction.
    /// Sending an unmasked b lets signers link sessions once m is public.
    pub fn mask_nonce_coeff(&self, h_non: &BN254Fr) -> (BN254Fr, BN254Fr) {
        let gamma = self.gamma.expect("Must encrypt message first");
        (add_mod_bjb_order(h_non, &gamma), compute_k_hint(h_non, &gamma))
    }

    /// Compute the unmasked nonce hash H_non(X, R1, R2, msg) (2-nonce)
    pub fn compute_nonce_coeff(
        x: &EdwardsAffine,
        r1: &EdwardsAffine,
        r2: &EdwardsAffine,
        msg: &BN254Fr,
    ) -> BN254Fr {
        poseidon_sponge_7(&[
            x.x, x.y,
            r1.x, r1.y,
            r2.x, r2.y,
            *msg,
        ])
    }

    /// Compute the unmasked nonce hash for any nonce count (mask it with
    /// `mask_nonce_coeff` before sending):
    /// 2-nonce: b = PoseidonSponge7(X.x, X.y, R1.x, R1.y, R2.x, R2.y, msg)
    /// 4-nonce: b = PoseidonSponge11(X.x, X.y, R1..R4 coords, msg)
    pub fn compute_nonce_coeff_generic(
        x: &EdwardsAffine,
        nonce_aggs: &[EdwardsAffine],
        msg: &BN254Fr,
    ) -> BN254Fr {
        use crate::poseidon::poseidon_sponge_n;

        let mut inputs = vec![x.x, x.y];
        for r in nonce_aggs {
            inputs.push(r.x);
            inputs.push(r.y);
        }
        inputs.push(*msg);

        if inputs.len() == 7 {
            poseidon_sponge_7(&inputs.try_into().unwrap())
        } else {
            poseidon_sponge_n(&inputs)
        }
    }

    /// Compute blinded challenge c = H(R', X, msg) + beta
    /// Where R' = R + alpha*G + beta*X
    pub fn compute_blinded_challenge_with_hint(
        &self,
        x: &EdwardsAffine,       // circomlib form
        r: &EdwardsAffine,       // circomlib form  
        msg: &BN254Fr,
    ) -> (BN254Fr, BN254Fr) {
        let alpha = self.alpha.expect("Must encrypt message first");
        let beta = self.beta.expect("Must encrypt message first");
        
        let x_ark = circ_to_ark(x);
        let r_ark = circ_to_ark(r);
        
        // Note: alpha, beta are BN254Fr, need to convert for scalar mul
        let alpha_g = scalar_mul_bn254(&alpha, &generator());
        let beta_x = scalar_mul_bn254(&beta, &EdwardsProjective::from(x_ark));
        let r_proj = EdwardsProjective::from(r_ark);
        
        let r_prime = point_add(&point_add(&r_proj, &alpha_g), &beta_x);
        let r_prime_affine = to_affine(&r_prime);  // back to circomlib for hashing
        
        // c' = Poseidon(R'.x, X.x, msg)
        // Use circomlib-form coordinates for hash
        let hasher = PoseidonHasher::new();
        let c_prime = hasher.hash3(&r_prime_affine.x, &x.x, msg);
        
        // Compute k_hint = (c' + beta) / q_bjb
        let k_hint = compute_k_hint(&c_prime, &beta);
        
        // c = c' + beta mod q_bjb (NOT mod BN254!)
        // The circuit computes (c' + beta) mod q_bjb using BigInt arithmetic
        let c = add_mod_bjb_order(&c_prime, &beta);
        
        (c, k_hint)
    }

    /// Compute blinded challenge c = H(R', X, msg) + beta
    /// Where R' = R + alpha*G + beta*X
    pub fn compute_blinded_challenge(
        &self,
        x: &EdwardsAffine,       // circomlib form
        r: &EdwardsAffine,       // circomlib form  
        msg: &BN254Fr,
    ) -> BN254Fr {
        self.compute_blinded_challenge_with_hint(x, r, msg).0
    }

    /// Prepare public inputs and witness for NIZK proof
    pub fn prepare_proof_inputs(
        &self,
        x: &EdwardsAffine,
        r1: &EdwardsAffine,
        r2: &EdwardsAffine,
        r: &EdwardsAffine,
        b: &BN254Fr,
        c: &BN254Fr,
        cmsg: &BN254Fr,
        c0: &EdwardsAffine,
        witness_data: &[BN254Fr],
        k_hint: &BN254Fr,
        kb_hint: &BN254Fr,
    ) -> (BJBPublicInputs, BJBWitness) {
        self.prepare_proof_inputs_generic(
            x, &[*r1, *r2], r, b, c, cmsg, c0, witness_data, k_hint, kb_hint,
        )
    }

    /// Prepare public inputs and witness for NIZK proof (generic nonce count)
    pub fn prepare_proof_inputs_generic(
        &self,
        x: &EdwardsAffine,
        nonce_aggs: &[EdwardsAffine],
        r: &EdwardsAffine,
        b: &BN254Fr,
        c: &BN254Fr,
        cmsg: &BN254Fr,
        c0: &EdwardsAffine,
        witness_data: &[BN254Fr],
        k_hint: &BN254Fr,
        kb_hint: &BN254Fr,
    ) -> (BJBPublicInputs, BJBWitness) {
        let ek = self.encryption_key();

        let nonce_agg_points: Vec<BJBPoint> = nonce_aggs.iter()
            .map(|r| BJBPoint::from_affine(r))
            .collect();

        let public_inputs = BJBPublicInputs {
            x: BJBPoint::from_affine(x),
            nonce_aggs: nonce_agg_points,
            r: BJBPoint::from_affine(r),
            b: *b,
            c: *c,
            cmsg: *cmsg,
            c0: BJBPoint::from_affine(c0),
            ek: BJBPoint::from_affine(&ek),
        };

        let rho = self.rho.expect("Must encrypt message first");
        let rho_bn254 = bjb_to_bn254(&rho);

        let witness = BJBWitness {
            rho: rho_bn254,
            witness: witness_data.to_vec(),
            k_hint: *k_hint,
            kb_hint: *kb_hint,
        };

        (public_inputs, witness)
    }

    /// Unblind the signature: s' = s + alpha (blind Schnorr protocol)
    pub fn unblind_signature(&self, s: &BJBFr) -> BJBFr {
        let alpha = self.alpha.expect("Must encrypt message first");
        let alpha_bjb = bn254_to_bjb(&alpha);
        *s + alpha_bjb  // Addition, not subtraction!
    }
}



pub fn aggregate_public_keys(pks: &[EdwardsAffine]) -> EdwardsAffine {
    aggregate_public_keys_musig2(pks)
}



/// Input: circomlib-form points, Output: circomlib-form point
pub fn aggregate_nonces(nonces: &[EdwardsAffine]) -> EdwardsAffine {
    // Convert to arkworks form, aggregate, convert back
    let sum: EdwardsProjective = nonces.iter()
        .map(|n| EdwardsProjective::from(circ_to_ark(n)))
        .fold(EdwardsProjective::zero(), |acc, n| acc + n);
    to_affine(&sum)
}

/// Aggregate partial signatures
pub fn aggregate_signatures(sigs: &[BJBFr]) -> BJBFr {
    sigs.iter().fold(BJBFr::zero(), |acc, s| acc + s)
}

/// Verify a Schnorr signature (R, s) on message m with public key X
/// Points x and r should be in CIRCOMLIB form (for Poseidon hashing compatibility)
pub fn verify_signature(
    x: &EdwardsAffine,      
    r: &EdwardsAffine,      
    s: &BJBFr,
    msg: &BN254Fr,
) -> bool {
    let hasher = PoseidonHasher::new();
    
    // c = H(R.x, X.x, msg) - use circomlib coordinates for hash
    let c = hasher.hash3(&r.x, &x.x, msg);
    let c_bjb = bn254_to_bjb(&c);
    
    // Convert to arkworks form for curve operations
    let x_ark = circ_to_ark(x);
    let r_ark = circ_to_ark(r);
    
    // Verify: s*G == R + c*X (in arkworks coordinates)
    let s_g = scalar_mul(s, &generator());
    let c_x = scalar_mul(&c_bjb, &EdwardsProjective::from(x_ark));
    let rhs = point_add(&EdwardsProjective::from(r_ark), &c_x);
    
    s_g == rhs
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_std::test_rng;

    #[test]
    fn test_field_conversion_roundtrip() {
        let mut rng = test_rng();
        
        // BJB -> BN254 -> BJB should be identity for valid BJB scalars
        let bjb = BJBFr::rand(&mut rng);
        let bn254 = bjb_to_bn254(&bjb);
        let back = bn254_to_bjb(&bn254);
        assert_eq!(bjb, back);
    }

    #[test]
    fn test_basic_schnorr() {
        let mut rng = test_rng();
        
        // Keygen
        let sk = BJBFr::rand(&mut rng);
        let pk = to_affine(&scalar_mul(&sk, &generator()));
        
        // Sign
        let msg = BN254Fr::from(12345u64);
        let r = BJBFr::rand(&mut rng);
        let r_point = to_affine(&scalar_mul(&r, &generator()));
        
        let hasher = PoseidonHasher::new();
        let c = hasher.hash3(&r_point.x, &pk.x, &msg);
        let c_bjb = bn254_to_bjb(&c);
        let s = r + (c_bjb * sk);
        
        // Debug
        println!("sk: {:?}", sk);
        println!("pk: ({:?}, {:?})", pk.x, pk.y);
        println!("r: {:?}", r);
        println!("r_point: ({:?}, {:?})", r_point.x, r_point.y);
        println!("c (BN254): {:?}", c);
        println!("c_bjb: {:?}", c_bjb);
        println!("s: {:?}", s);
        
        // Manual verification
        let s_g = scalar_mul(&s, &generator());
        let c_x = scalar_mul(&c_bjb, &EdwardsProjective::from(pk));
        let rhs = point_add(&EdwardsProjective::from(r_point), &c_x);
        println!("s*G: ({:?}, {:?})", to_affine(&s_g).x, to_affine(&s_g).y);
        println!("R + c*X: ({:?}, {:?})", to_affine(&rhs).x, to_affine(&rhs).y);
        println!("Equal: {}", s_g == rhs);
        
        // Verify
        assert!(verify_signature(&pk, &r_point, &s, &msg));
    }

    #[test]
    fn test_signer_creation() {
        let mut rng = test_rng();
        let signer = BJBMuSig2Signer::new(&mut rng);
        let pk = signer.public_key();
        println!("Signer PK: ({:?}, {:?})", pk.x, pk.y);
    }

    #[test]
    fn test_user_encryption() {
        let mut rng = test_rng();
        let mut user = BJBMuSig2User::new(&mut rng);
        
        let msg = BN254Fr::from(42u64);
        let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);
        
        println!("C0: ({:?}, {:?})", c0.x, c0.y);
        println!("Cmsg: {:?}", cmsg);
    }

    /// One signer (2-of-2 set), a committed session and a statement that is
    /// consistent with everything the signer knows. No proving.
    fn open_session() -> (BJBMuSig2Signer, BJBPublicInputs) {
        let mut rng = test_rng();
        let mut signer = BJBMuSig2Signer::new(&mut rng);
        let other = BJBMuSig2Signer::new(&mut rng);
        let pks = vec![signer.public_key(), other.public_key()];
        signer.set_key_agg_coeff(&pks);

        let mut user = BJBMuSig2User::new(&mut rng);
        let (c0, cmsg) = user.encrypt_message(&mut rng, &BN254Fr::from(42u64));
        let nonces = signer.open_session(&mut rng, &c0, &cmsg);

        let b = BN254Fr::from(7u64);
        let r = point_add(
            &EdwardsProjective::from(circ_to_ark(&nonces[0])),
            &scalar_mul(&bn254_to_bjb(&b), &EdwardsProjective::from(circ_to_ark(&nonces[1]))),
        );
        let statement = BJBPublicInputs {
            x: BJBPoint::from_affine(&aggregate_public_keys(&pks)),
            nonce_aggs: nonces.iter().map(BJBPoint::from_affine).collect(),
            r: BJBPoint::from_affine(&to_affine(&r)),
            b,
            c: BN254Fr::from(9u64),
            cmsg,
            c0: BJBPoint::from_affine(&c0),
            ek: BJBPoint::from_affine(&nums_encryption_key()),
        };
        (signer, statement)
    }

    fn dummy_proof() -> BJBProof {
        use ark_bn254::{G1Affine, G2Affine};
        BJBProof {
            proof: ark_groth16::Proof { a: G1Affine::generator(), b: G2Affine::generator(), c: G1Affine::generator() },
        }
    }

    fn assert_rejected(tamper: impl Fn(&mut BJBPublicInputs), expected: &str) {
        let (mut signer, mut statement) = open_session();
        tamper(&mut statement);
        let err = signer.verify_and_sign(&statement, &dummy_proof()).unwrap_err();
        assert!(err.contains(expected), "unexpected error: {err}");
    }

    #[test]
    fn test_signer_binds_statement() {
        assert_rejected(|s| s.x.x += BN254Fr::from(1u64), "aggregate key");
        assert_rejected(|s| s.ek = BJBPoint::from_affine(&to_affine(&generator())), "NUMS");
        assert_rejected(|s| s.cmsg += BN254Fr::from(1u64), "Commitment");
        assert_rejected(|s| s.r = s.nonce_aggs[0].clone(), "Statement R");
        assert_rejected(|s| s.nonce_aggs.truncate(1), "number of aggregate nonces");
    }

    #[test]
    fn test_signer_requires_open_session() {
        let (mut signer, statement) = open_session();
        signer.nonces.clear();
        assert!(signer.verify_and_sign(&statement, &dummy_proof()).unwrap_err().contains("No open signing session"));
    }

    #[test]
    fn test_nums_key_and_gamma() {
        let ek = nums_encryption_key();
        let ek_ark = circ_to_ark(&ek);
        assert!(ek_ark.is_on_curve() && ek_ark.is_in_correct_subgroup_assuming_on_curve());
        assert_eq!(ek, nums_encryption_key());

        let mut rng = test_rng();
        let mut user = BJBMuSig2User::new(&mut rng);
        user.encrypt_message(&mut rng, &BN254Fr::from(42u64));
        let (alpha, beta, kappa, gamma) = (user.alpha.unwrap(), user.beta.unwrap(), user.msg_blind.unwrap(), user.gamma.unwrap());
        let all = [alpha, beta, kappa, gamma];
        for i in 0..4 {
            for j in i + 1..4 {
                assert_ne!(all[i], all[j], "KDF outputs {i} and {j} coincide");
            }
        }
        let h_non = BN254Fr::from(1234u64);
        let (b, _) = user.mask_nonce_coeff(&h_non);
        assert_eq!(b, add_mod_bjb_order(&h_non, &gamma));
        assert_ne!(b, h_non);
    }
}
