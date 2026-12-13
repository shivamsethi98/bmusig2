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
use ark_ec::CurveGroup;
use ark_ff::{UniformRand, PrimeField, BigInteger};
use ark_std::Zero;
use rand::Rng;

use crate::poseidon::{PoseidonHasher, PoseidonEx, poseidon_sponge_7};
use crate::nizk::{BJBPoint, BJBPublicInputs, BJBWitness};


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




/// Domain tag for the key-aggregation coefficient hash.
const KEY_AGG_TAG: &[u8] = b"BMuSig2/BJB/KeyAgg";

pub fn compute_key_agg_coeff(all_pks: &[EdwardsAffine], pk_i: &EdwardsAffine) -> BN254Fr {
    use crate::poseidon::PoseidonHasher;
    
    let hasher = PoseidonHasher::new();
    
    // Domain tag: the same Poseidon(3) also computes the signature challenge
    // H_sig(R'.x, X.x, m), so the key-aggregation hash starts from a distinct
    // constant instead of 0.
    let mut k_hash = BN254Fr::from_le_bytes_mod_order(KEY_AGG_TAG);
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


/// Default number of nonces per signer (the spec fixes nu = 4; nu = 2 stays selectable).
pub const DEFAULT_NONCE_COUNT: usize = 4;

/// System encryption key `ek` for the commitment C = Enc(ek, ...): a setup
/// parameter shared by the user and all signers (circomlib form).
///
/// It is derived by hashing to the curve (try-and-increment on the y-coordinate,
/// y = Poseidon(tag, counter), then clearing the cofactor), so no party knows
/// the decryption key dk.
pub fn setup_encryption_key() -> EdwardsAffine {
    use ark_ec::AffineRepr;
    let hasher = PoseidonHasher::new();
    let tag = BN254Fr::from_le_bytes_mod_order(b"BMuSig2/BJB/ek");
    let mut counter = 0u64;
    loop {
        let y = hasher.hash2(&tag, &BN254Fr::from(counter));
        if let Some(p) = EdwardsAffine::get_point_from_y_unchecked(y, false) {
            let p = p.mul_by_cofactor();
            if !p.is_zero() {
                return ark_to_circ(&p);
            }
        }
        counter += 1;
    }
}

/// Is `p` (circomlib form) a valid group element: on the curve, in the
/// prime-order subgroup and not the identity?
pub fn is_valid_point(p: &EdwardsAffine) -> bool {
    let a = circ_to_ark(p);
    a.is_on_curve() && a.is_in_correct_subgroup_assuming_on_curve() && !a.is_zero()
}

/// Per-session signer state. Opened by `sign1`, which stores the commitment
/// C = (C0, Cmsg) before any nonce is generated; consumed by the first
/// `sign2` / `partial_sign` call (nonces are single-use).
struct BJBSignerSession {
    nonces: Vec<BJBFr>,
    c0: EdwardsAffine,
    cmsg: BN254Fr,
}

pub struct BJBMuSig2Signer {
    sk: BJBFr,
    pk: EdwardsProjective,
    session: Option<BJBSignerSession>,
    key_agg_coeff: Option<BN254Fr>,
    /// Aggregated public key X, computed by the signer from the key set
    x_agg: Option<EdwardsAffine>,
    /// System encryption key (setup parameter)
    ek: Option<EdwardsAffine>,
    nonce_count: usize,
}

impl BJBMuSig2Signer {
    pub fn new<R: Rng>(rng: &mut R) -> Self {
        Self::new_with_nonce_count(rng, DEFAULT_NONCE_COUNT)
    }

    pub fn new_with_nonce_count<R: Rng>(rng: &mut R, nonce_count: usize) -> Self {
        Self::from_sk_with_nonce_count(BJBFr::rand(rng), nonce_count)
    }

    pub fn from_sk(sk: BJBFr) -> Self {
        Self::from_sk_with_nonce_count(sk, DEFAULT_NONCE_COUNT)
    }

    pub fn from_sk_with_nonce_count(sk: BJBFr, nonce_count: usize) -> Self {
        assert!(nonce_count == 2 || nonce_count == 4, "nonce_count must be 2 or 4");
        let pk = scalar_mul(&sk, &generator());
        Self {
            sk,
            pk,
            session: None,
            key_agg_coeff: None,
            x_agg: None,
            ek: None,
            nonce_count,
        }
    }

    pub fn nonce_count(&self) -> usize {
        self.nonce_count
    }

    pub fn public_key(&self) -> EdwardsAffine {
        to_affine(&self.pk)
    }

    /// Set the key set: computes this signer's key aggregation coefficient and
    /// the aggregated key X that the signer later puts into the statement.
    pub fn set_key_agg_coeff(&mut self, all_pks: &[EdwardsAffine]) {
        // Every key must be in the prime-order subgroup: the circuit's
        // EscalarMulAny(beta, X) is only sound for subgroup points, and a key
        // with a small-order component would make X one.
        assert!(all_pks.iter().all(is_valid_point), "public key is not a valid group element");
        let my_pk = self.public_key();
        assert!(all_pks.contains(&my_pk), "key set does not contain this signer's key");
        self.key_agg_coeff = Some(compute_key_agg_coeff(all_pks, &my_pk));
        self.x_agg = Some(aggregate_public_keys_musig2(all_pks));
    }

    /// Set the system encryption key (setup parameter, see `setup_encryption_key`).
    pub fn set_encryption_key(&mut self, ek: &EdwardsAffine) {
        assert!(is_valid_point(ek), "ek is not a valid group element");
        self.ek = Some(*ek);
    }

    /// Whether a signing session is open (nonces issued, not yet used).
    pub fn has_open_session(&self) -> bool {
        self.session.is_some()
    }

    /// Sign_1: store the commitment C = (C0, Cmsg), THEN generate fresh nonces.
    /// Returns the nonce public points R_{i,1..nu} (circomlib form).
    /// A new call discards a previous unfinished session.
    pub fn sign1<R: Rng>(
        &mut self,
        rng: &mut R,
        c0: &EdwardsAffine,
        cmsg: &BN254Fr,
    ) -> Result<Vec<EdwardsAffine>, String> {
        if !is_valid_point(c0) {
            return Err("Sign_1: C0 is not a valid group element".into());
        }

        let mut nonces = Vec::with_capacity(self.nonce_count);
        let mut nonce_pubs = Vec::with_capacity(self.nonce_count);
        for _ in 0..self.nonce_count {
            let r = BJBFr::rand(rng);
            nonce_pubs.push(to_affine(&scalar_mul(&r, &generator())));
            nonces.push(r);
        }
        self.session = Some(BJBSignerSession { nonces, c0: *c0, cmsg: *cmsg });
        Ok(nonce_pubs)
    }

    fn statement_for(
        &self,
        session: &BJBSignerSession,
        nonce_aggs: &[EdwardsAffine],
        b: &BN254Fr,
        c: &BN254Fr,
    ) -> Result<BJBPublicInputs, String> {
        let x = self.x_agg.ok_or("Key set not configured: call set_key_agg_coeff first")?;
        let ek = self.ek.ok_or("Encryption key not configured: call set_encryption_key first")?;
        if nonce_aggs.len() != self.nonce_count {
            return Err(format!("Expected {} aggregated nonces, got {}", self.nonce_count, nonce_aggs.len()));
        }
        if !nonce_aggs.iter().all(is_valid_point) {
            return Err("Aggregated nonce is not a valid group element".into());
        }
        Ok(BJBPublicInputs {
            x: BJBPoint::from_affine(&x),
            nonce_aggs: nonce_aggs.iter().map(BJBPoint::from_affine).collect(),
            b: *b,
            c: *c,
            cmsg: session.cmsg,
            c0: BJBPoint::from_affine(&session.c0),
            ek: BJBPoint::from_affine(&ek),
        })
    }

    /// The statement theta = (X, R_1..R_nu, b, c, C, ek) for the open session.
    /// X, ek and C come from the signer's own state; only R_1..R_nu, b and c
    /// are taken from the user.
    pub fn build_statement(
        &self,
        nonce_aggs: &[EdwardsAffine],
        b: &BN254Fr,
        c: &BN254Fr,
    ) -> Result<BJBPublicInputs, String> {
        let session = self.session.as_ref().ok_or("No open signing session")?;
        self.statement_for(session, nonce_aggs, b, c)
    }

    fn respond(&self, session: &BJBSignerSession, b: &BN254Fr, c: &BN254Fr) -> Result<BJBFr, String> {
        let a_i = self.key_agg_coeff.ok_or("Key set not configured: call set_key_agg_coeff first")?;

        let b_bjb = bn254_to_bjb(b);
        let c_bjb = bn254_to_bjb(c);
        let a_i_bjb = bn254_to_bjb(&a_i);

        let mut s = BJBFr::zero();
        let mut b_pow = BJBFr::from(1u64);
        for nonce in &session.nonces {
            s += *nonce * b_pow;
            b_pow *= b_bjb;
        }
        s += c_bjb * a_i_bjb * self.sk;
        Ok(s)
    }

    /// Sign_2: the signer builds the statement itself, runs `verify` on it and
    /// only then returns s_i = Σ r_{i,t} b^(t-1) + c * a_i * x_i.
    ///
    /// The session is consumed first, so a second request for the same session
    /// is rejected whatever the outcome of the first one.
    pub fn sign2<V>(
        &mut self,
        nonce_aggs: &[EdwardsAffine],
        b: &BN254Fr,
        c: &BN254Fr,
        verify: V,
    ) -> Result<BJBFr, String>
    where
        V: FnOnce(&BJBPublicInputs) -> Result<bool, String>,
    {
        let session = self.session.take()
            .ok_or("No open signing session (unknown, already used or closed)")?;
        let statement = self.statement_for(&session, nonce_aggs, b, c)?;
        if !verify(&statement).map_err(|e| format!("Proof verification error: {}", e))? {
            return Err("NIZK proof verification FAILED - rejecting signing request".into());
        }
        self.respond(&session, b, c)
    }

    /// Partial signature WITHOUT proof verification: s_i = Σ r_{i,t} b^(t-1) + c * a_i * x_i.
    /// Consumes the session's nonces. Only for tests and measurements of the
    /// bare signing step; a real signer must go through `sign2`.
    pub fn partial_sign(&mut self, b: &BN254Fr, c: &BN254Fr) -> Result<BJBFr, String> {
        let session = self.session.take()
            .ok_or("No open signing session (unknown, already used or closed)")?;
        self.respond(&session, b, c)
    }
}

/// Per-signer check of a partial signature (circomlib-form points):
///   g^{s_i} == prod_t R_{i,t}^{b^(t-1)} * X_i^{c * a_i}
pub fn verify_partial_signature(
    pk_i: &EdwardsAffine,
    a_i: &BN254Fr,
    nonces_i: &[EdwardsAffine],
    b: &BN254Fr,
    c: &BN254Fr,
    s_i: &BJBFr,
) -> bool {
    let r_i = EdwardsProjective::from(circ_to_ark(&combine_nonces(nonces_i, b)));
    let exp = bn254_to_bjb(c) * bn254_to_bjb(a_i);
    let rhs = point_add(&r_i, &scalar_mul(&exp, &EdwardsProjective::from(circ_to_ark(pk_i))));
    scalar_mul(s_i, &generator()) == rhs
}

/// Check of the aggregate response before unblinding (circomlib-form points):
///   g^s == R * X^c   with R = sum b^(t-1) R_t
pub fn verify_aggregate_response(
    x: &EdwardsAffine,
    r: &EdwardsAffine,
    c: &BN254Fr,
    s: &BJBFr,
) -> bool {
    let rhs = point_add(
        &EdwardsProjective::from(circ_to_ark(r)),
        &scalar_mul_bn254(c, &EdwardsProjective::from(circ_to_ark(x))),
    );
    scalar_mul(s, &generator()) == rhs
}



// ============================================================================
// Blinding factors and blinded nonces (revised BMuSig2 construction)
// ============================================================================

/// Derive six pseudorandom field elements from the KEM key S = rho*ek
/// (S in circomlib form). Must match `BJBDeriveBlinding` in
/// circom_circuits/BMuSig2_bjb/bmusig2_bjb_blind_core.circom:
///   kappa  = Poseidon(S.x, S.y)
///   o[0..3] = PoseidonEx(kappa, 0),  o[3..6] = PoseidonEx(kappa, 1)
/// For nu nonces: alpha_t = o[t-1] (t = 1..nu), beta = o[nu], msg_blind = o[nu+1].
pub fn derive_blinding(s: &EdwardsAffine) -> [BN254Fr; 6] {
    let hasher = PoseidonHasher::new();
    let kappa = hasher.hash2(&s.x, &s.y);
    let poseidon_ex = PoseidonEx::new();
    let p0 = poseidon_ex.hash_2_3(&kappa, &BN254Fr::from(0u64));
    let p1 = poseidon_ex.hash_2_3(&kappa, &BN254Fr::from(1u64));
    [p0[0], p0[1], p0[2], p1[0], p1[1], p1[2]]
}

/// R = sum_t b^(t-1) * R_t with b reduced mod the BJB subgroup order
/// (the same convention as `BJBMuSig2Signer::partial_sign`).
/// Input and output points are in circomlib form.
pub fn combine_nonces(points: &[EdwardsAffine], b: &BN254Fr) -> EdwardsAffine {
    let b_bjb = bn254_to_bjb(b);
    let mut acc = EdwardsProjective::zero();
    let mut b_pow = BJBFr::from(1u64);
    for p in points {
        let p_ark = EdwardsProjective::from(circ_to_ark(p));
        acc = point_add(&acc, &scalar_mul(&b_pow, &p_ark));
        b_pow *= b_bjb;
    }
    to_affine(&acc)
}

/// Everything the user computes in its second move.
/// All points are in circomlib form.
#[derive(Clone, Debug)]
pub struct BJBUserRound2 {
    /// Blinded nonces R'_1, ..., R'_nu (hashed into b; never sent)
    pub blinded_nonces: Vec<EdwardsAffine>,
    /// Nonce coefficient b = H_non(X, R'_1, ..., R'_nu, m)
    pub b: BN254Fr,
    /// Unblinded aggregated nonce R = sum b^(t-1) R_t (part of the statement)
    pub r: EdwardsAffine,
    /// Final nonce R' = sum b^(t-1) R'_t = R + alpha*G + beta*X
    pub r_prime: EdwardsAffine,
    /// Blinded challenge c = H_sig(R'.x, X.x, m) + beta mod q
    pub c: BN254Fr,
}

/// The party requesting blind signatures
pub struct BJBMuSig2User {
    /// System encryption key (setup parameter; the user holds no dk)
    ek: EdwardsProjective,
    /// Number of nonces per signer (2 or 4)
    nonce_count: usize,
    /// Encryption randomness
    rho: Option<BJBFr>,
    /// Per-nonce blinding factors alpha_1..alpha_nu (BN254 field, from Poseidon)
    alphas: Vec<BN254Fr>,
    /// Blinding factor beta (BN254 field, from Poseidon)
    beta: Option<BN254Fr>,
    msg_blind: Option<BN254Fr>,
    /// Effective blinding factor alpha = sum alpha_t b^(t-1) mod q (set in round 2)
    alpha_eff: Option<BJBFr>,
}

impl BJBMuSig2User {
    /// User for the system encryption key `ek` (circomlib form, see
    /// `setup_encryption_key`) with the default number of nonces.
    pub fn new(ek: &EdwardsAffine) -> Self {
        Self::new_with_nonce_count(ek, DEFAULT_NONCE_COUNT)
    }

    pub fn new_with_nonce_count(ek: &EdwardsAffine, nonce_count: usize) -> Self {
        assert!(nonce_count == 2 || nonce_count == 4, "nonce_count must be 2 or 4");
        assert!(is_valid_point(ek), "ek is not a valid group element");
        let ek = EdwardsProjective::from(circ_to_ark(ek));
        Self {
            ek,
            nonce_count,
            rho: None,
            alphas: Vec::new(),
            beta: None,
            msg_blind: None,
            alpha_eff: None,
        }
    }

    pub fn nonce_count(&self) -> usize {
        self.nonce_count
    }

    /// Get encryption public key
    pub fn encryption_key(&self) -> EdwardsAffine {
        to_affine(&self.ek)
    }

    /// Get encryption randomness
    pub fn get_rho(&self) -> Option<BJBFr> {
        self.rho
    }

    /// Per-nonce blinding factors alpha_1..alpha_nu
    pub fn get_alphas(&self) -> &[BN254Fr] {
        &self.alphas
    }

    /// Effective blinding factor alpha = sum alpha_t b^(t-1) (available after round 2)
    pub fn get_effective_alpha(&self) -> Option<BJBFr> {
        self.alpha_eff
    }

    /// Get blinding factor beta
    pub fn get_beta(&self) -> Option<BN254Fr> {
        self.beta
    }

    /// First move: compute the ElGamal-KEM ciphertext (C0, Cmsg) and derive the
    /// blinding factors alpha_1..alpha_nu, beta from the shared key rho*ek.
    pub fn encrypt_message<R: Rng>(
        &mut self,
        rng: &mut R,
        msg: &BN254Fr,
    ) -> (EdwardsAffine, BN254Fr) {
        let nu = self.nonce_count;

        // Generate encryption randomness
        let rho = BJBFr::rand(rng);
        self.rho = Some(rho);

        // C0 = g^rho
        let c0 = scalar_mul(&rho, &generator());

        // Shared secret S = ek^rho (circomlib form, as in the circuit)
        let s = scalar_mul(&rho, &self.ek);
        let o = derive_blinding(&to_affine(&s));

        self.alphas = o[0..nu].to_vec();
        self.beta = Some(o[nu]);
        self.msg_blind = Some(o[nu + 1]);
        self.alpha_eff = None;

        // Encrypted message: Cmsg = msg + msg_blind
        let cmsg = *msg + o[nu + 1];

        (to_affine(&c0), cmsg)
    }

    /// Blind every aggregated nonce:
    ///   R'_1 = R_1 + alpha_1*G + beta*X,   R'_t = R_t + alpha_t*G  (t >= 2)
    /// Inputs/outputs in circomlib form.
    pub fn blind_nonces(&self, x: &EdwardsAffine, nonce_aggs: &[EdwardsAffine]) -> Vec<EdwardsAffine> {
        assert_eq!(nonce_aggs.len(), self.nonce_count, "wrong number of aggregated nonces");
        assert_eq!(self.alphas.len(), self.nonce_count, "Must encrypt message first");
        let beta = self.beta.expect("Must encrypt message first");
        let g = generator();
        let x_ark = EdwardsProjective::from(circ_to_ark(x));

        nonce_aggs.iter().enumerate().map(|(t, r_t)| {
            let mut p = EdwardsProjective::from(circ_to_ark(r_t));
            p = point_add(&p, &scalar_mul_bn254(&self.alphas[t], &g));
            if t == 0 {
                p = point_add(&p, &scalar_mul_bn254(&beta, &x_ark));
            }
            to_affine(&p)
        }).collect()
    }

    /// Compute the nonce coefficient for any nonce count over the given points:
    /// 2-nonce: b = PoseidonSponge7(X.x, X.y, P1.x, P1.y, P2.x, P2.y, msg)
    /// 4-nonce: b = PoseidonSponge11(X.x, X.y, P1..P4 coords, msg)
    /// In the revised construction the points are the BLINDED nonces R'_t.
    pub fn compute_nonce_coeff_generic(
        x: &EdwardsAffine,
        points: &[EdwardsAffine],
        msg: &BN254Fr,
    ) -> BN254Fr {
        use crate::poseidon::poseidon_sponge_n;

        let mut inputs = vec![x.x, x.y];
        for r in points {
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

    /// Second move (revised construction). Given the aggregated nonces R_1..R_nu
    /// (circomlib form), computes the blinded nonces, b, R, R' and c, and stores
    /// the effective blinding factor alpha for unblinding.
    pub fn compute_challenge(
        &mut self,
        x: &EdwardsAffine,
        nonce_aggs: &[EdwardsAffine],
        msg: &BN254Fr,
    ) -> BJBUserRound2 {
        let beta = self.beta.expect("Must encrypt message first");

        // 1. Blinded nonces and nonce coefficient b = H_non(X, R'_1..R'_nu, m)
        let blinded_nonces = self.blind_nonces(x, nonce_aggs);
        let b = Self::compute_nonce_coeff_generic(x, &blinded_nonces, msg);

        // 2. R = sum b^(t-1) R_t  and  R' = sum b^(t-1) R'_t
        let r = combine_nonces(nonce_aggs, &b);
        let r_prime = combine_nonces(&blinded_nonces, &b);

        // 3. Effective blinding factor alpha = sum alpha_t b^(t-1)  (mod q)
        let b_bjb = bn254_to_bjb(&b);
        let mut alpha_eff = BJBFr::zero();
        let mut b_pow = BJBFr::from(1u64);
        for a_t in &self.alphas {
            alpha_eff += bn254_to_bjb(a_t) * b_pow;
            b_pow *= b_bjb;
        }
        self.alpha_eff = Some(alpha_eff);

        // Sanity check: R' = R + alpha*G + beta*X
        debug_assert_eq!(
            r_prime,
            to_affine(&point_add(
                &point_add(&EdwardsProjective::from(circ_to_ark(&r)), &scalar_mul(&alpha_eff, &generator())),
                &scalar_mul_bn254(&beta, &EdwardsProjective::from(circ_to_ark(x))),
            )),
            "R' != R + alpha*G + beta*X"
        );

        // 4. c' = Poseidon(R'.x, X.x, msg),  c = c' + beta mod q
        let hasher = PoseidonHasher::new();
        let c_prime = hasher.hash3(&r_prime.x, &x.x, msg);
        let c = add_mod_bjb_order(&c_prime, &beta);

        BJBUserRound2 { blinded_nonces, b, r, r_prime, c }
    }

    /// Prepare public inputs and witness for NIZK proof
    pub fn prepare_proof_inputs(
        &self,
        x: &EdwardsAffine,
        r1: &EdwardsAffine,
        r2: &EdwardsAffine,
        b: &BN254Fr,
        c: &BN254Fr,
        cmsg: &BN254Fr,
        c0: &EdwardsAffine,
        witness_data: &[BN254Fr],
    ) -> (BJBPublicInputs, BJBWitness) {
        self.prepare_proof_inputs_generic(
            x, &[*r1, *r2], b, c, cmsg, c0, witness_data,
        )
    }

    /// Prepare public inputs and witness for NIZK proof (generic nonce count).
    /// `nonce_aggs` are the UNBLINDED aggregated nonces R_1..R_nu.
    pub fn prepare_proof_inputs_generic(
        &self,
        x: &EdwardsAffine,
        nonce_aggs: &[EdwardsAffine],
        b: &BN254Fr,
        c: &BN254Fr,
        cmsg: &BN254Fr,
        c0: &EdwardsAffine,
        witness_data: &[BN254Fr],
    ) -> (BJBPublicInputs, BJBWitness) {
        let ek = self.encryption_key();

        let nonce_agg_points: Vec<BJBPoint> = nonce_aggs.iter()
            .map(|r| BJBPoint::from_affine(r))
            .collect();

        let public_inputs = BJBPublicInputs {
            x: BJBPoint::from_affine(x),
            nonce_aggs: nonce_agg_points,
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
        };

        (public_inputs, witness)
    }

    /// Unblind the signature: s' = s + alpha, alpha = sum alpha_t b^(t-1).
    /// Does NOT check the signers' response; use `check_and_unblind`.
    pub fn unblind_signature(&self, s: &BJBFr) -> BJBFr {
        let alpha = self.alpha_eff.expect("Must call compute_challenge first");
        *s + alpha
    }

    /// Final move: check g^s == R * X^c for the aggregate response s, and only
    /// then unblind (s' = s + alpha).
    pub fn check_and_unblind(
        &self,
        x: &EdwardsAffine,
        round2: &BJBUserRound2,
        s: &BJBFr,
    ) -> Result<BJBFr, String> {
        if !verify_aggregate_response(x, &round2.r, &round2.c, s) {
            return Err("Aggregate partial signature check failed: g^s != R * X^c".into());
        }
        Ok(self.unblind_signature(s))
    }
}

/// Native check of the relation that the NIZK proves, given the witness.
///
/// Rust counterpart of `BJB_BMuSig2_BlindCore` in
/// circom_circuits/BMuSig2_bjb/bmusig2_bjb_blind_core.circom:
///
///   C0 == rho*G,  S = rho*ek,  (alpha_t, beta, msg_blind) = KDF(S)
///   m = Poseidon(witness),  Cmsg == m + msg_blind
///   R'_1 = R_1 + alpha_1 G + beta X,  R'_t = R_t + alpha_t G
///   b == H_non(X, R'_1..R'_nu, m)
///   R' = R'_1 + b (R'_2 + b (... + b R'_nu))
///   c == H_sig(R'.x, X.x, m) + beta  mod q,   c < q
///
/// Used by the tests in place of the Groth16 verifier where no compiled
/// circuit is available, and as a reference when a proof fails.
pub fn check_relation_native(public_inputs: &BJBPublicInputs, witness: &BJBWitness) -> bool {
    let nu = public_inputs.nonce_aggs.len();
    if nu != 2 && nu != 4 {
        return false;
    }
    let pt = |p: &BJBPoint| EdwardsAffine::new_unchecked(p.x, p.y);
    let x = pt(&public_inputs.x);
    let c0 = pt(&public_inputs.c0);
    let ek = pt(&public_inputs.ek);
    let nonce_aggs: Vec<EdwardsAffine> = public_inputs.nonce_aggs.iter().map(pt).collect();
    if !is_valid_point(&x) || !is_valid_point(&ek) || !nonce_aggs.iter().all(is_valid_point) {
        return false;
    }

    // rho is a 251-bit scalar in the circuit (Num2Bits(251))
    if witness.rho.into_bigint().num_bits() > 251 {
        return false;
    }
    let rho = bn254_to_bjb(&witness.rho);
    if to_affine(&scalar_mul(&rho, &generator())) != c0 {
        return false;
    }
    let s = scalar_mul(&rho, &EdwardsProjective::from(circ_to_ark(&ek)));
    let o = derive_blinding(&to_affine(&s));
    let beta = o[nu];

    let msg = PoseidonHasher::new().hash(&witness.witness);
    if msg + o[nu + 1] != public_inputs.cmsg {
        return false;
    }

    let g = generator();
    let x_ark = EdwardsProjective::from(circ_to_ark(&x));
    let blinded: Vec<EdwardsAffine> = nonce_aggs.iter().enumerate().map(|(t, r_t)| {
        let mut p = EdwardsProjective::from(circ_to_ark(r_t));
        p = point_add(&p, &scalar_mul_bn254(&o[t], &g));
        if t == 0 {
            p = point_add(&p, &scalar_mul_bn254(&beta, &x_ark));
        }
        to_affine(&p)
    }).collect();

    if BJBMuSig2User::compute_nonce_coeff_generic(&x, &blinded, &msg) != public_inputs.b {
        return false;
    }

    // Horner with b (mod q)
    let b_bjb = bn254_to_bjb(&public_inputs.b);
    let mut acc = EdwardsProjective::from(circ_to_ark(&blinded[nu - 1]));
    for j in 0..nu - 1 {
        acc = point_add(
            &EdwardsProjective::from(circ_to_ark(&blinded[nu - 2 - j])),
            &scalar_mul(&b_bjb, &acc),
        );
    }
    let r_prime = to_affine(&acc);

    let c_prime = PoseidonHasher::new().hash3(&r_prime.x, &x.x, &msg);
    add_mod_bjb_order(&c_prime, &beta) == public_inputs.c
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
        let mut user = BJBMuSig2User::new(&setup_encryption_key());
        assert_eq!(user.nonce_count(), 4);

        let msg = BN254Fr::from(42u64);
        let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);
        assert!(is_valid_point(&c0));

        println!("C0: ({:?}, {:?})", c0.x, c0.y);
        println!("Cmsg: {:?}", cmsg);
    }

    #[test]
    fn test_setup_encryption_key() {
        let ek = setup_encryption_key();
        assert!(is_valid_point(&ek));
        assert_eq!(ek, setup_encryption_key());
        assert_ne!(ek, to_affine(&generator()));
    }

    #[test]
    #[should_panic(expected = "not a valid group element")]
    fn test_small_order_public_key_is_rejected() {
        let mut rng = test_rng();
        let mut signer = BJBMuSig2Signer::new(&mut rng);
        // (0, -1) is on the curve and has order 2
        let low_order = EdwardsAffine::new_unchecked(BN254Fr::from(0u64), -BN254Fr::from(1u64));
        let keys = [signer.public_key(), low_order];
        signer.set_key_agg_coeff(&keys);
    }

    #[test]
    fn test_default_nonce_count_is_4() {
        let mut rng = test_rng();
        assert_eq!(DEFAULT_NONCE_COUNT, 4);
        assert_eq!(BJBMuSig2Signer::new(&mut rng).nonce_count(), 4);
        assert_eq!(BJBMuSig2Signer::from_sk(BJBFr::from(3u64)).nonce_count(), 4);
    }

    // ------------------------------------------------------------------
    // Test harness
    // ------------------------------------------------------------------

    /// Everything up to (and including) the user's second move.
    struct Run {
        signers: Vec<BJBMuSig2Signer>,
        pks: Vec<EdwardsAffine>,
        x: EdwardsAffine,
        user: BJBMuSig2User,
        msg: BN254Fr,
        all_nonces: Vec<Vec<EdwardsAffine>>,
        nonce_aggs: Vec<EdwardsAffine>,
        round2: BJBUserRound2,
        public_inputs: BJBPublicInputs,
        witness: BJBWitness,
    }

    fn make_signers<R: Rng>(rng: &mut R, n_signers: usize, nonce_count: usize)
        -> (Vec<BJBMuSig2Signer>, Vec<EdwardsAffine>, EdwardsAffine)
    {
        let mut signers: Vec<BJBMuSig2Signer> = (0..n_signers)
            .map(|_| BJBMuSig2Signer::new_with_nonce_count(rng, nonce_count))
            .collect();
        let pks: Vec<EdwardsAffine> = signers.iter().map(|s| s.public_key()).collect();
        let ek = setup_encryption_key();
        for s in signers.iter_mut() {
            s.set_key_agg_coeff(&pks);
            s.set_encryption_key(&ek);
        }
        let x = aggregate_public_keys(&pks);
        (signers, pks, x)
    }

    fn aggregate_all(all_nonces: &[Vec<EdwardsAffine>], nonce_count: usize) -> Vec<EdwardsAffine> {
        (0..nonce_count)
            .map(|l| aggregate_nonces(&all_nonces.iter().map(|n| n[l]).collect::<Vec<_>>()))
            .collect()
    }

    /// Protocol order of the spec: the commitment C goes to the signers BEFORE
    /// they generate nonces.
    fn run_until_round2(n_signers: usize, nonce_count: usize, witness_value: u64) -> Run {
        let mut rng = test_rng();
        let (mut signers, pks, x) = make_signers(&mut rng, n_signers, nonce_count);

        let mut user = BJBMuSig2User::new_with_nonce_count(&setup_encryption_key(), nonce_count);
        let witness_data = vec![BN254Fr::from(witness_value)];
        let msg = PoseidonHasher::new().hash(&witness_data);
        let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);

        let all_nonces: Vec<Vec<EdwardsAffine>> = signers.iter_mut()
            .map(|s| s.sign1(&mut rng, &c0, &cmsg).unwrap())
            .collect();
        let nonce_aggs = aggregate_all(&all_nonces, nonce_count);

        let round2 = user.compute_challenge(&x, &nonce_aggs, &msg);
        let (public_inputs, witness) = user.prepare_proof_inputs_generic(
            &x, &nonce_aggs, &round2.b, &round2.c, &cmsg, &c0, &witness_data);

        Run { signers, pks, x, user, msg, all_nonces, nonce_aggs, round2, public_inputs, witness }
    }

    /// Stand-in for the Groth16 verifier in tests that must run without
    /// compiled circuits: evaluates the relation natively, with the witness, on
    /// the statement that the SIGNER built. Sound, not zero-knowledge.
    fn native_verifier(witness: &BJBWitness) -> impl Fn(&BJBPublicInputs) -> Result<bool, String> + '_ {
        move |statement| Ok(check_relation_native(statement, witness))
    }

    fn assert_rejected(result: Result<BJBFr, String>, needle: &str) {
        let err = result.expect_err("signer must reject");
        assert!(err.contains(needle), "unexpected error: {}", err);
    }

    /// Full signing flow (revised blinded-nonce construction) with the native
    /// relation check in place of the NIZK: the final (R', s') must verify as a
    /// plain Schnorr signature under X.
    fn run_protocol_native(nonce_count: usize) {
        let mut run = run_until_round2(3, nonce_count, 12345);
        let r2 = run.round2.clone();

        // The user's statement satisfies the relation ...
        assert!(check_relation_native(&run.public_inputs, &run.witness));
        // ... and equals, element by element, the one every signer builds itself
        for s in &run.signers {
            let own = s.build_statement(&run.nonce_aggs, &r2.b, &r2.c).unwrap();
            assert_eq!(own.to_vec(), run.public_inputs.to_vec());
        }

        // b is computed from the blinded nonces, not from R_1..R_nu
        let b_unblinded = BJBMuSig2User::compute_nonce_coeff_generic(&run.x, &run.nonce_aggs, &run.msg);
        assert_ne!(r2.b, b_unblinded);

        // R' = prod_t R'_t^{b^(t-1)}
        assert_eq!(r2.blinded_nonces.len(), nonce_count);
        assert_eq!(r2.r_prime, combine_nonces(&r2.blinded_nonces, &r2.b));

        // Sign_2 and per-signer partial signature check
        let witness = run.witness.clone();
        let mut partials = Vec::new();
        for (i, s) in run.signers.iter_mut().enumerate() {
            let s_i = s.sign2(&run.nonce_aggs, &r2.b, &r2.c, native_verifier(&witness)).unwrap();
            let a_i = compute_key_agg_coeff(&run.pks, &run.pks[i]);
            assert!(
                verify_partial_signature(&run.pks[i], &a_i, &run.all_nonces[i], &r2.b, &r2.c, &s_i),
                "partial signature of signer {} is invalid", i
            );
            // a wrong partial signature does not pass the check
            assert!(!verify_partial_signature(
                &run.pks[i], &a_i, &run.all_nonces[i], &r2.b, &r2.c, &(s_i + BJBFr::from(1u64))));
            assert!(!s.has_open_session());
            partials.push(s_i);
        }

        // U2: g^s = R X^c, then unblind
        let s = aggregate_signatures(&partials);
        assert!(verify_aggregate_response(&run.x, &r2.r, &r2.c, &s));
        let s_final = run.user.check_and_unblind(&run.x, &r2, &s).unwrap();
        assert!(verify_signature(&run.x, &r2.r_prime, &s_final, &run.msg), "final signature invalid");

        // U2 rejects a bad aggregate
        assert!(run.user.check_and_unblind(&run.x, &r2, &(s + BJBFr::from(1u64))).is_err());
    }

    #[test]
    fn test_protocol_native_2_nonces() {
        run_protocol_native(2);
    }

    #[test]
    fn test_protocol_native_4_nonces() {
        run_protocol_native(4);
    }

    // ------------------------------------------------------------------
    // Negative tests (native relation check in place of the NIZK)
    // ------------------------------------------------------------------

    #[test]
    fn test_wrong_b_is_rejected() {
        for nonce_count in [2, 4] {
            let mut run = run_until_round2(2, nonce_count, 7);
            let wrong_b = run.round2.b + BN254Fr::from(1u64);
            let witness = run.witness.clone();
            for s in run.signers.iter_mut() {
                assert_rejected(
                    s.sign2(&run.nonce_aggs, &wrong_b, &run.round2.c, native_verifier(&witness)),
                    "verification FAILED");
            }
        }
    }

    #[test]
    fn test_wrong_c_is_rejected() {
        for nonce_count in [2, 4] {
            let mut run = run_until_round2(2, nonce_count, 7);
            let wrong_c = run.round2.c + BN254Fr::from(1u64);
            let witness = run.witness.clone();
            for s in run.signers.iter_mut() {
                assert_rejected(
                    s.sign2(&run.nonce_aggs, &run.round2.b, &wrong_c, native_verifier(&witness)),
                    "verification FAILED");
            }
        }
    }

    /// c must be the canonical representative: c + q (same value mod q) is rejected.
    #[test]
    fn test_non_canonical_c_is_rejected() {
        let run = run_until_round2(2, 4, 7);
        let q = BN254Fr::from_le_bytes_mod_order(&BJBFr::MODULUS.to_bytes_le());
        let mut statement = run.public_inputs.clone();
        statement.c = run.round2.c + q;
        assert_eq!(bn254_to_bjb(&statement.c), bn254_to_bjb(&run.round2.c));
        assert!(!check_relation_native(&statement, &run.witness));
    }

    #[test]
    fn test_wrong_nonces_are_rejected() {
        let mut run = run_until_round2(2, 4, 7);
        let witness = run.witness.clone();
        // a different valid point in place of R_2
        let mut nonce_aggs = run.nonce_aggs.clone();
        nonce_aggs[1] = aggregate_nonces(&[nonce_aggs[1], to_affine(&generator())]);
        assert_rejected(
            run.signers[0].sign2(&nonce_aggs, &run.round2.b, &run.round2.c, native_verifier(&witness)),
            "verification FAILED");
        // a point that is not on the curve
        let mut nonce_aggs = run.nonce_aggs.clone();
        nonce_aggs[0] = EdwardsAffine::new_unchecked(BN254Fr::from(1u64), BN254Fr::from(2u64));
        assert_rejected(
            run.signers[1].sign2(&nonce_aggs, &run.round2.b, &run.round2.c, native_verifier(&witness)),
            "not a valid group element");
    }

    /// The commitment is fixed in round 1. A proof about another commitment
    /// (another message, chosen after seeing the nonces) is rejected, because
    /// the signer puts the STORED C into the statement.
    #[test]
    fn test_changed_commitment_is_rejected() {
        for nonce_count in [2, 4] {
            let mut run = run_until_round2(2, nonce_count, 7);

            // Second commitment, never sent to the signers, against the same nonces
            let mut rng = test_rng();
            let mut user_b = BJBMuSig2User::new_with_nonce_count(&setup_encryption_key(), nonce_count);
            let witness_data_b = vec![BN254Fr::from(8u64)];
            let msg_b = PoseidonHasher::new().hash(&witness_data_b);
            let (c0_b, cmsg_b) = user_b.encrypt_message(&mut rng, &msg_b);
            let r2_b = user_b.compute_challenge(&run.x, &run.nonce_aggs, &msg_b);
            let (pi_b, witness_b) = user_b.prepare_proof_inputs_generic(
                &run.x, &run.nonce_aggs, &r2_b.b, &r2_b.c, &cmsg_b, &c0_b, &witness_data_b);
            // ... a valid statement/witness pair on its own
            assert!(check_relation_native(&pi_b, &witness_b));

            for s in run.signers.iter_mut() {
                assert_rejected(
                    s.sign2(&run.nonce_aggs, &r2_b.b, &r2_b.c, native_verifier(&witness_b)),
                    "verification FAILED");
            }
        }
    }

    /// Changing only Cmsg between the two rounds is rejected as well.
    #[test]
    fn test_tampered_cmsg_is_rejected() {
        let mut rng = test_rng();
        let nonce_count = 4;
        let (mut signers, _pks, x) = make_signers(&mut rng, 2, nonce_count);
        let mut user = BJBMuSig2User::new_with_nonce_count(&setup_encryption_key(), nonce_count);
        let witness_data = vec![BN254Fr::from(9u64)];
        let msg = PoseidonHasher::new().hash(&witness_data);
        let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);

        // the signers receive a different Cmsg in round 1
        let other_cmsg = cmsg + BN254Fr::from(1u64);
        let all_nonces: Vec<Vec<EdwardsAffine>> = signers.iter_mut()
            .map(|s| s.sign1(&mut rng, &c0, &other_cmsg).unwrap())
            .collect();
        let nonce_aggs = aggregate_all(&all_nonces, nonce_count);
        let r2 = user.compute_challenge(&x, &nonce_aggs, &msg);
        let (pi, witness) = user.prepare_proof_inputs_generic(
            &x, &nonce_aggs, &r2.b, &r2.c, &cmsg, &c0, &witness_data);
        assert!(check_relation_native(&pi, &witness));
        for s in signers.iter_mut() {
            assert_rejected(
                s.sign2(&nonce_aggs, &r2.b, &r2.c, native_verifier(&witness)),
                "verification FAILED");
        }
    }

    /// One Sign_2 per session, after a successful first request ...
    #[test]
    fn test_second_sign2_on_same_session_is_rejected() {
        for nonce_count in [2, 4] {
            let mut run = run_until_round2(2, nonce_count, 7);
            let witness = run.witness.clone();
            for s in run.signers.iter_mut() {
                s.sign2(&run.nonce_aggs, &run.round2.b, &run.round2.c, native_verifier(&witness))
                    .expect("first Sign_2 must succeed");
                assert_rejected(
                    s.sign2(&run.nonce_aggs, &run.round2.b, &run.round2.c, native_verifier(&witness)),
                    "No open signing session");
            }
        }
    }

    /// ... and after a rejected one (the nonces are gone either way).
    #[test]
    fn test_session_is_closed_after_rejected_sign2() {
        let mut run = run_until_round2(2, 4, 7);
        let witness = run.witness.clone();
        let wrong_c = run.round2.c + BN254Fr::from(1u64);
        let s = &mut run.signers[0];
        assert_rejected(
            s.sign2(&run.nonce_aggs, &run.round2.b, &wrong_c, native_verifier(&witness)),
            "verification FAILED");
        assert!(!s.has_open_session());
        assert_rejected(
            s.sign2(&run.nonce_aggs, &run.round2.b, &run.round2.c, native_verifier(&witness)),
            "No open signing session");
    }

    #[test]
    fn test_sign2_without_session_is_rejected() {
        let run = run_until_round2(2, 4, 7);
        let mut rng = test_rng();
        let (mut fresh, _, _) = make_signers(&mut rng, 1, 4);
        assert!(fresh[0].build_statement(&run.nonce_aggs, &run.round2.b, &run.round2.c).is_err());
        assert_rejected(
            fresh[0].sign2(&run.nonce_aggs, &run.round2.b, &run.round2.c, native_verifier(&run.witness)),
            "No open signing session");
    }

    /// partial_sign consumes the nonces: it cannot be called twice per session.
    #[test]
    fn test_partial_sign_consumes_nonces() {
        let mut run = run_until_round2(2, 4, 7);
        let s = &mut run.signers[0];
        assert!(s.has_open_session());
        s.partial_sign(&run.round2.b, &run.round2.c).expect("first use");
        assert!(!s.has_open_session());
        let other_c = run.round2.c + BN254Fr::from(1u64);
        assert_rejected(s.partial_sign(&run.round2.b, &other_c), "No open signing session");
    }

    #[test]
    fn test_sign1_rejects_invalid_c0() {
        let mut rng = test_rng();
        let (mut signers, _, _) = make_signers(&mut rng, 1, 4);
        let off_curve = EdwardsAffine::new_unchecked(BN254Fr::from(1u64), BN254Fr::from(2u64));
        assert!(signers[0].sign1(&mut rng, &off_curve, &BN254Fr::from(1u64)).is_err());
        assert!(!signers[0].has_open_session());
    }

    /// The signer uses its own ek: a statement proved for another key is rejected.
    #[test]
    fn test_wrong_encryption_key_is_rejected() {
        let mut rng = test_rng();
        let nonce_count = 4;
        let (mut signers, _pks, x) = make_signers(&mut rng, 2, nonce_count);
        let other_ek = to_affine(&scalar_mul(&BJBFr::from(12345u64), &generator()));
        let mut user = BJBMuSig2User::new_with_nonce_count(&other_ek, nonce_count);
        let witness_data = vec![BN254Fr::from(9u64)];
        let msg = PoseidonHasher::new().hash(&witness_data);
        let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);
        let all_nonces: Vec<Vec<EdwardsAffine>> = signers.iter_mut()
            .map(|s| s.sign1(&mut rng, &c0, &cmsg).unwrap())
            .collect();
        let nonce_aggs = aggregate_all(&all_nonces, nonce_count);
        let r2 = user.compute_challenge(&x, &nonce_aggs, &msg);
        let (pi, witness) = user.prepare_proof_inputs_generic(
            &x, &nonce_aggs, &r2.b, &r2.c, &cmsg, &c0, &witness_data);
        assert!(check_relation_native(&pi, &witness));
        assert_rejected(
            signers[0].sign2(&nonce_aggs, &r2.b, &r2.c, native_verifier(&witness)),
            "verification FAILED");
    }

    // ------------------------------------------------------------------
    // End-to-end with the real Groth16 NIZK (needs compiled circuits)
    // ------------------------------------------------------------------

    fn run_protocol_with_nizk(nonce_count: usize) {
        use crate::nizk;
        let base_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();

        // One-time Groth16 setup; prove() and verify() use only these keys.
        nizk::init_circuit_with_nonce_count(base_path, nonce_count).expect("circuit setup failed");

        // ---- honest run
        let mut run = run_until_round2(3, nonce_count, 12345);
        let r2 = run.round2.clone();
        let (proof, circuit_inputs, metrics) =
            nizk::prove(base_path, &run.public_inputs, &run.witness).expect("prove failed");
        println!("{}-nonce circuit: {} constraints, {} public inputs (incl. the constant 1)",
                 nonce_count, metrics.num_constraints, metrics.num_public_inputs);

        // Rust public-input order == circuit public-signal order
        assert_eq!(circuit_inputs, run.public_inputs.to_vec());
        assert_eq!(circuit_inputs.len(), 2 * nonce_count + 9);

        let verify = |statement: &BJBPublicInputs| -> Result<bool, String> {
            nizk::verify_with_nonce_count(&statement.to_vec(), &proof, nonce_count)
                .map(|(valid, _)| valid)
                .map_err(|e| e.to_string())
        };

        let mut partials = Vec::new();
        for (i, s) in run.signers.iter_mut().enumerate() {
            let s_i = s.sign2(&run.nonce_aggs, &r2.b, &r2.c, verify).unwrap();
            let a_i = compute_key_agg_coeff(&run.pks, &run.pks[i]);
            assert!(verify_partial_signature(&run.pks[i], &a_i, &run.all_nonces[i], &r2.b, &r2.c, &s_i));
            // second S2 on the same session
            assert_rejected(s.sign2(&run.nonce_aggs, &r2.b, &r2.c, verify), "No open signing session");
            partials.push(s_i);
        }
        let s = aggregate_signatures(&partials);
        let s_final = run.user.check_and_unblind(&run.x, &r2, &s).unwrap();
        assert!(verify_signature(&run.x, &r2.r_prime, &s_final, &run.msg));

        // ---- a valid proof does not verify against a statement with another b, c or C
        let mut run = run_until_round2(2, nonce_count, 777);
        let r2 = run.round2.clone();
        let (proof, _, _) = nizk::prove(base_path, &run.public_inputs, &run.witness).expect("prove failed");
        let verify = |statement: &BJBPublicInputs| -> Result<bool, String> {
            nizk::verify_with_nonce_count(&statement.to_vec(), &proof, nonce_count)
                .map(|(valid, _)| valid)
                .map_err(|e| e.to_string())
        };
        let one = BN254Fr::from(1u64);
        assert_rejected(run.signers[0].sign2(&run.nonce_aggs, &(r2.b + one), &r2.c, verify), "verification FAILED");
        assert_rejected(run.signers[1].sign2(&run.nonce_aggs, &r2.b, &(r2.c + one), verify), "verification FAILED");
        // changed C: a signer that stored another Cmsg in round 1
        let mut rng = test_rng();
        let c0 = EdwardsAffine::new_unchecked(run.public_inputs.c0.x, run.public_inputs.c0.y);
        run.signers[0].sign1(&mut rng, &c0, &(run.public_inputs.cmsg + one)).unwrap();
        assert_rejected(run.signers[0].sign2(&run.nonce_aggs, &r2.b, &r2.c, verify), "verification FAILED");

        // ---- the prover cannot produce a proof for a false statement
        let mut bad = run.public_inputs.clone();
        bad.c = r2.c + one;
        assert!(nizk::prove(base_path, &bad, &run.witness).is_err(), "wrong c must not be provable");
        let mut bad = run.public_inputs.clone();
        bad.b = r2.b + one;
        assert!(nizk::prove(base_path, &bad, &run.witness).is_err(), "wrong b must not be provable");
        let mut bad = run.public_inputs.clone();
        bad.cmsg = bad.cmsg + one;
        assert!(nizk::prove(base_path, &bad, &run.witness).is_err(), "wrong Cmsg must not be provable");
        // c + q is the same value mod q but not canonical
        let q = BN254Fr::from_le_bytes_mod_order(&BJBFr::MODULUS.to_bytes_le());
        let mut bad = run.public_inputs.clone();
        bad.c = r2.c + q;
        assert!(nizk::prove(base_path, &bad, &run.witness).is_err(), "non-canonical c must not be provable");
    }

    // ark-circom's witness calculator needs a Tokio runtime (as in the e2e binary)
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the compiled 2-nonce BJB circuit (see README); run with --release -- --ignored"]
    async fn test_protocol_with_nizk_2_nonces() {
        run_protocol_with_nizk(2);
    }

    // ark-circom's witness calculator needs a Tokio runtime (as in the e2e binary)
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the compiled 4-nonce BJB circuit (see README); run with --release -- --ignored"]
    async fn test_protocol_with_nizk_4_nonces() {
        run_protocol_with_nizk(4);
    }
}
