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


pub struct BJBMuSig2Signer {
    sk: BJBFr,
    pk: EdwardsProjective,
    nonces: Vec<BJBFr>,
    key_agg_coeff: Option<BN254Fr>,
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
    }

    /// Generate nonces for signing round. Returns Vec of nonce public points.
    pub fn generate_nonces<R: Rng>(&mut self, rng: &mut R) -> Vec<EdwardsAffine> {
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
    pub fn partial_sign(&self, b: &BN254Fr, c: &BN254Fr) -> BJBFr {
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
    /// Quotient hint for the circuit's mod-q check
    pub k_hint: BN254Fr,
}

/// The party requesting blind signatures
pub struct BJBMuSig2User {
    /// Decryption key (BJB scalar) - future use
    #[allow(dead_code)]
    dk: BJBFr,
    /// Encryption key (public)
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
    pub fn new<R: Rng>(rng: &mut R) -> Self {
        Self::new_with_nonce_count(rng, 2)
    }

    pub fn new_with_nonce_count<R: Rng>(rng: &mut R, nonce_count: usize) -> Self {
        assert!(nonce_count == 2 || nonce_count == 4, "nonce_count must be 2 or 4");
        let dk = BJBFr::rand(rng);
        let ek = scalar_mul(&dk, &generator());
        Self {
            dk,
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
    /// (circomlib form), computes the blinded nonces, b, R, R', c and the k-hint,
    /// and stores the effective blinding factor alpha for unblinding.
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
        let k_hint = compute_k_hint(&c_prime, &beta);
        let c = add_mod_bjb_order(&c_prime, &beta);

        BJBUserRound2 { blinded_nonces, b, r, r_prime, c, k_hint }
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
    ) -> (BJBPublicInputs, BJBWitness) {
        self.prepare_proof_inputs_generic(
            x, &[*r1, *r2], r, b, c, cmsg, c0, witness_data, k_hint,
        )
    }

    /// Prepare public inputs and witness for NIZK proof (generic nonce count).
    /// `nonce_aggs` are the UNBLINDED aggregated nonces R_1..R_nu.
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
        };

        (public_inputs, witness)
    }

    /// Unblind the signature: s' = s + alpha, alpha = sum alpha_t b^(t-1)
    pub fn unblind_signature(&self, s: &BJBFr) -> BJBFr {
        let alpha = self.alpha_eff.expect("Must call compute_challenge first");
        *s + alpha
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

    /// Full signing flow without the NIZK (revised blinded-nonce construction):
    /// the final (R', s') must verify as a plain Schnorr signature under X.
    fn run_protocol_without_nizk(nonce_count: usize) {
        let mut rng = test_rng();
        let n_signers = 3;

        let mut signers: Vec<BJBMuSig2Signer> = (0..n_signers)
            .map(|_| BJBMuSig2Signer::new_with_nonce_count(&mut rng, nonce_count))
            .collect();
        let pks: Vec<EdwardsAffine> = signers.iter().map(|s| s.public_key()).collect();
        for s in signers.iter_mut() {
            s.set_key_agg_coeff(&pks);
        }
        let x = aggregate_public_keys(&pks);

        let mut user = BJBMuSig2User::new_with_nonce_count(&mut rng, nonce_count);
        let msg = PoseidonHasher::new().hash(&[BN254Fr::from(12345u64)]);
        let (_c0, _cmsg) = user.encrypt_message(&mut rng, &msg);

        let all_nonces: Vec<Vec<EdwardsAffine>> =
            signers.iter_mut().map(|s| s.generate_nonces(&mut rng)).collect();
        let nonce_aggs: Vec<EdwardsAffine> = (0..nonce_count)
            .map(|l| aggregate_nonces(&all_nonces.iter().map(|n| n[l]).collect::<Vec<_>>()))
            .collect();

        let r2 = user.compute_challenge(&x, &nonce_aggs, &msg);

        // b is computed from the blinded nonces, not from R_1..R_nu
        let b_unblinded = BJBMuSig2User::compute_nonce_coeff_generic(&x, &nonce_aggs, &msg);
        assert_ne!(r2.b, b_unblinded);

        // Signers: s_i = c a_i x_i + sum r_{i,t} b^(t-1);  aggregate s satisfies g^s = R X^c
        let partials: Vec<BJBFr> = signers.iter().map(|s| s.partial_sign(&r2.b, &r2.c)).collect();
        let s = aggregate_signatures(&partials);
        let lhs = scalar_mul(&s, &generator());
        let rhs = point_add(
            &EdwardsProjective::from(circ_to_ark(&r2.r)),
            &scalar_mul_bn254(&r2.c, &EdwardsProjective::from(circ_to_ark(&x))),
        );
        assert_eq!(lhs, rhs, "aggregate partial signature check g^s = R X^c failed");

        let s_final = user.unblind_signature(&s);
        assert!(verify_signature(&x, &r2.r_prime, &s_final, &msg), "final signature invalid");
    }

    #[test]
    fn test_protocol_without_nizk_2_nonces() {
        run_protocol_without_nizk(2);
    }

    #[test]
    fn test_protocol_without_nizk_4_nonces() {
        run_protocol_without_nizk(4);
    }
}
