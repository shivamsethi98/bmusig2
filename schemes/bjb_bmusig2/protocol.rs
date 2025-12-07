//! BJB_BMuSig2 Protocol Implementation
//!
//! Optimized for Baby Jubjub curve using arkworks:
//! - Projective coordinates for computation (faster)
//! - Affine only for final output/hashing
//! - MSM via Pippenger's algorithm (automatic)
//! - Parallel operations via rayon
//!
//! # Field Types
//! 
//! BJB has two field types that we must carefully distinguish:
//! 
//! - `Fq` = `ark_bn254::Fr` = BN254 scalar field = BJB base field (point coordinates)
//!   - Used in circuit arithmetic
//!   - Used in Poseidon hashing (inputs and outputs)
//!   - Point coordinates (x, y) live in this field
//! 
//! - `Fr` = `ark_ed_on_bn254::Fr` = BJB scalar field (251-bit subgroup order)
//!   - Used for private keys, nonces
//!   - Used in curve scalar multiplication
//!
//! Convention in this module:
//! - `BN254Fr` = circuit/hash field
//! - `BJBFr` = curve scalar field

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

/// Add two BN254 field elements and reduce modulo BJB scalar order
/// This matches the circuit's add_mod_q computation exactly
/// 
/// The circuit does: (a + b) mod q_bjb where q_bjb = 2736030358979909402780800718157159386076813972158567259200215660948447373041
/// We must compute the same thing in Rust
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

/// Compute k_hint for the circuit's verify_c_mod_q
/// k_hint = (hash_out + beta) / q_bjb  (integer division)
/// 
/// This is needed because the circuit verifies: hash_out + beta = k*q + c
/// where the computation can overflow the BN254 field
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

// ============================================================================
// Curve Operations - Circomlib/Arkworks Isomorphism
// ============================================================================
//
// CRITICAL: Circomlib and arkworks use ISOMORPHIC but differently parameterized curves!
//
// Circomlib Baby JubJub:  168700*x² + y² = 1 + 168696*x²y²  (a=168700, d=168696)
// Arkworks ed_on_bn254:   x² + y² = 1 + d'*x²y²           (a=1, d'=168696/168700)
//
// The curves are isomorphic via: x_ark = sqrt(168700) * x_circ, y_ark = y_circ
//
// To use arkworks for scalar multiplication with circomlib circuit verification:
// 1. Convert circomlib point to arkworks form
// 2. Do scalar multiplication with arkworks (fast!)
// 3. Convert result back to circomlib form for circuit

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

/// Scalar multiplication with BJB scalar, returning result in CIRCOMLIB form
/// This is what you want for circuit verification!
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

// ============================================================================
// BJB MuSig2 Signer
// ============================================================================

// ============================================================================
// Key Aggregation Coefficients (MuSig2 style)
// ============================================================================

/// Compute key aggregation coefficient a_i = H_agg(K, X_i)
/// This prevents rogue-key attacks in the plain public-key model
/// 
/// Paper formula: a_i := H_agg(K, X_i) where K is the set of all public keys
/// The hash includes all public keys to bind the coefficient to the signing set
pub fn compute_key_agg_coeff(all_pks: &[EdwardsAffine], pk_i: &EdwardsAffine) -> BN254Fr {
    use crate::poseidon::PoseidonHasher;
    
    // H_agg(K, X_i) = Poseidon(X_1.x, X_1.y, ..., X_n.x, X_n.y, X_i.x, X_i.y)
    // For efficiency, we hash: Poseidon(hash_of_all_pks, X_i.x, X_i.y)
    let hasher = PoseidonHasher::new();
    
    // First, hash all public keys together to get a commitment to K
    // We use a chain: h0 = Poseidon(X_1.x, X_1.y), h1 = Poseidon(h0, X_2.x), etc.
    let mut k_hash = BN254Fr::from(0u64);
    for pk in all_pks {
        k_hash = hasher.hash3(&k_hash, &pk.x, &pk.y);
    }
    
    // Then hash with this specific public key: a_i = Poseidon(K_hash, X_i.x, X_i.y)
    hasher.hash3(&k_hash, &pk_i.x, &pk_i.y)
}

/// Compute all key aggregation coefficients for a set of public keys
/// Returns coefficients in the same order as input public keys
pub fn compute_all_key_agg_coeffs(all_pks: &[EdwardsAffine]) -> Vec<BN254Fr> {
    all_pks.iter()
        .map(|pk| compute_key_agg_coeff(all_pks, pk))
        .collect()
}

/// Aggregate public keys with MuSig2 coefficients: X = Σ a_i * X_i
/// This is the correct aggregation that prevents rogue-key attacks
pub fn aggregate_public_keys_musig2(pks: &[EdwardsAffine]) -> EdwardsAffine {
    let coeffs = compute_all_key_agg_coeffs(pks);
    
    let sum: EdwardsProjective = pks.iter()
        .zip(coeffs.iter())
        .map(|(pk, a_i)| {
            // Convert pk to arkworks form, multiply by a_i
            let pk_ark = EdwardsProjective::from(circ_to_ark(pk));
            scalar_mul_bn254(a_i, &pk_ark)
        })
        .fold(EdwardsProjective::zero(), |acc, pk| acc + pk);
    
    to_affine(&sum)
}

// ============================================================================
// BJB MuSig2 Signer
// ============================================================================

/// Individual signer in the multi-signature scheme
pub struct BJBMuSig2Signer {
    /// Private signing key (BJB scalar)
    sk: BJBFr,
    /// Public key (cached)
    pk: EdwardsProjective,
    /// Nonce secrets for current session
    r1: Option<BJBFr>,
    r2: Option<BJBFr>,
    /// Key aggregation coefficient for current signing set (computed per session)
    key_agg_coeff: Option<BN254Fr>,
}

impl BJBMuSig2Signer {
    /// Create a new signer with random key
    pub fn new<R: Rng>(rng: &mut R) -> Self {
        let sk = BJBFr::rand(rng);
        let pk = scalar_mul(&sk, &generator());
        Self {
            sk,
            pk,
            r1: None,
            r2: None,
            key_agg_coeff: None,
        }
    }

    /// Create signer from existing secret key
    pub fn from_sk(sk: BJBFr) -> Self {
        let pk = scalar_mul(&sk, &generator());
        Self {
            sk,
            pk,
            r1: None,
            r2: None,
            key_agg_coeff: None,
        }
    }

    /// Get public key
    pub fn public_key(&self) -> EdwardsAffine {
        to_affine(&self.pk)
    }

    /// Set the key aggregation coefficient for this signing session
    /// Must be called before partial_sign() with the set of all public keys
    pub fn set_key_agg_coeff(&mut self, all_pks: &[EdwardsAffine]) {
        let my_pk = self.public_key();
        self.key_agg_coeff = Some(compute_key_agg_coeff(all_pks, &my_pk));
    }

    /// Generate nonces for signing round
    pub fn generate_nonces<R: Rng>(&mut self, rng: &mut R) -> (EdwardsAffine, EdwardsAffine) {
        let r1 = BJBFr::rand(rng);
        let r2 = BJBFr::rand(rng);
        
        let r1_point = scalar_mul(&r1, &generator());
        let r2_point = scalar_mul(&r2, &generator());
        
        self.r1 = Some(r1);
        self.r2 = Some(r2);
        
        (to_affine(&r1_point), to_affine(&r2_point))
    }

    /// Compute partial signature given b and c (as BN254 field elements from hash)
    /// Paper formula: s_i = r1_i + b * r2_i + c * a_i * x_i
    /// Returns BJB scalar that will be aggregated
    pub fn partial_sign(&self, b: &BN254Fr, c: &BN254Fr) -> BJBFr {
        let r1 = self.r1.expect("Must generate nonces first");
        let r2 = self.r2.expect("Must generate nonces first");
        let a_i = self.key_agg_coeff.expect("Must call set_key_agg_coeff first");
        
        // Convert b, c, a_i to BJB scalars
        let b_bjb = bn254_to_bjb(b);
        let c_bjb = bn254_to_bjb(c);
        let a_i_bjb = bn254_to_bjb(&a_i);
        
        // s_i = r1_i + b * r2_i + c * a_i * x_i (paper formula)
        let r_eff = r1 + (b_bjb * r2);
        r_eff + (c_bjb * a_i_bjb * self.sk)
    }
}

// ============================================================================
// BJB MuSig2 User
// ============================================================================

/// The party requesting blind signatures
pub struct BJBMuSig2User {
    /// Decryption key (BJB scalar) - kept for potential future use in message decryption
    #[allow(dead_code)]
    dk: BJBFr,
    /// Encryption key (public)
    ek: EdwardsProjective,
    /// Encryption randomness
    rho: Option<BJBFr>,
    /// Blinding factors (in BN254 field, from Poseidon hash)
    alpha: Option<BN254Fr>,
    beta: Option<BN254Fr>,
    msg_blind: Option<BN254Fr>,
}

impl BJBMuSig2User {
    /// Create new user with random encryption key
    pub fn new<R: Rng>(rng: &mut R) -> Self {
        let dk = BJBFr::rand(rng);
        let ek = scalar_mul(&dk, &generator());
        Self {
            dk,
            ek,
            rho: None,
            alpha: None,
            beta: None,
            msg_blind: None,
        }
    }

    /// Get encryption public key
    pub fn encryption_key(&self) -> EdwardsAffine {
        to_affine(&self.ek)
    }

    /// Get encryption randomness (for proof generation)
    pub fn get_rho(&self) -> Option<BJBFr> {
        self.rho
    }

    /// Get blinding factor alpha (for verification)
    pub fn get_alpha(&self) -> Option<BN254Fr> {
        self.alpha
    }

    /// Get blinding factor beta (for verification)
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
        
        // Derive blinding factors using PoseidonEx(2, 3)
        // Note: s_affine.x and s_affine.y are in BJB's Fq = BN254's Fr
        let poseidon_ex = PoseidonEx::new();
        let state = poseidon_ex.hash_2_3(&s_affine.x, &s_affine.y);
        
        // Circuit uses: alpha = out[0], beta = out[1], msg_blind = out[2]
        // Matching reference circuits (A2, A3) which use out[1] for beta
        let alpha = state[0];
        let beta = state[1];      // out[1] for beta (like reference circuits)
        let msg_blind = state[2]; // out[2] for msg_blind
        
        self.alpha = Some(alpha);
        self.beta = Some(beta);
        self.msg_blind = Some(msg_blind);
        
        // Encrypted message: Cmsg = msg + msg_blind
        let cmsg = *msg + msg_blind;
        
        (to_affine(&c0), cmsg)
    }

    /// Compute the nonce coefficient b = H_non(X, R1, R2, msg)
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

    /// Compute blinded challenge c = H(R', X, msg) + beta
    /// Where R' = R + alpha*G + beta*X
    /// Returns (c, k_hint) where k_hint = (hash + beta) / q for circuit verification
    pub fn compute_blinded_challenge_with_hint(
        &self,
        x: &EdwardsAffine,       // circomlib form
        r: &EdwardsAffine,       // circomlib form  
        msg: &BN254Fr,
    ) -> (BN254Fr, BN254Fr) {
        let alpha = self.alpha.expect("Must encrypt message first");
        let beta = self.beta.expect("Must encrypt message first");
        
        // R' = R + alpha*G + beta*X
        // Note: x, r are in circomlib form, must convert to arkworks for arithmetic
        let x_ark = circ_to_ark(x);
        let r_ark = circ_to_ark(r);
        
        // Note: alpha, beta are BN254Fr, need to convert for scalar mul
        let alpha_g = scalar_mul_bn254(&alpha, &generator());
        let beta_x = scalar_mul_bn254(&beta, &EdwardsProjective::from(x_ark));
        let r_proj = EdwardsProjective::from(r_ark);
        
        let r_prime = point_add(&point_add(&r_proj, &alpha_g), &beta_x);
        let r_prime_affine = to_affine(&r_prime);  // back to circomlib for hashing
        
        // c' = Poseidon(R'.x, X.x, msg)
        // Use circomlib-form coordinates for hash (x is already circomlib)
        let hasher = PoseidonHasher::new();
        let c_prime = hasher.hash3(&r_prime_affine.x, &x.x, msg);
        
        // Compute k_hint = (c' + beta) / q_bjb
        let k_hint = compute_k_hint(&c_prime, &beta);
        
        // c = c' + beta mod q_bjb (NOT mod BN254!)
        // The circuit computes (c' + beta) mod q_bjb using BigInt arithmetic
        // We must match this exactly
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
    ) -> (BJBPublicInputs, BJBWitness) {
        assert_eq!(witness_data.len(), 8, "Witness must have 8 elements");
        
        let ek = self.encryption_key();
        
        let public_inputs = BJBPublicInputs {
            x: BJBPoint::from_affine(x),
            r1: BJBPoint::from_affine(r1),
            r2: BJBPoint::from_affine(r2),
            r: BJBPoint::from_affine(r),
            b: *b,
            c: *c,
            cmsg: *cmsg,
            c0: BJBPoint::from_affine(c0),
            ek: BJBPoint::from_affine(&ek),
        };
        
        // rho needs to be converted to BN254Fr for circuit
        let rho = self.rho.expect("Must encrypt message first");
        let rho_bn254 = bjb_to_bn254(&rho);
        
        let witness = BJBWitness {
            rho: rho_bn254,
            witness: witness_data.to_vec(),
            k_hint: *k_hint,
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

// ============================================================================
// Aggregation Functions
// ============================================================================

/// Aggregate public keys with MuSig2 coefficients: X = Σ a_i * X_i
/// This is the correct MuSig2-style aggregation that prevents rogue-key attacks
/// Input: circomlib-form points, Output: circomlib-form point
pub fn aggregate_public_keys(pks: &[EdwardsAffine]) -> EdwardsAffine {
    aggregate_public_keys_musig2(pks)
}

/// Simple sum of public keys (NO rogue-key protection - use only for testing)
/// Input: circomlib-form points, Output: circomlib-form point
#[allow(dead_code)]
pub fn aggregate_public_keys_simple(pks: &[EdwardsAffine]) -> EdwardsAffine {
    let sum: EdwardsProjective = pks.iter()
        .map(|pk| EdwardsProjective::from(circ_to_ark(pk)))
        .fold(EdwardsProjective::zero(), |acc, pk| acc + pk);
    to_affine(&sum)
}

/// Aggregate nonces
/// Input: circomlib-form points, Output: circomlib-form point
pub fn aggregate_nonces(nonces: &[EdwardsAffine]) -> EdwardsAffine {
    // Convert to arkworks form, aggregate, convert back
    let sum: EdwardsProjective = nonces.iter()
        .map(|n| EdwardsProjective::from(circ_to_ark(n)))
        .fold(EdwardsProjective::zero(), |acc, n| acc + n);
    to_affine(&sum)
}

/// Aggregate partial signatures (simple sum in BJB scalar field)
pub fn aggregate_signatures(sigs: &[BJBFr]) -> BJBFr {
    sigs.iter().fold(BJBFr::zero(), |acc, s| acc + s)
}

/// Verify a Schnorr signature (R, s) on message m with public key X
/// Points x and r should be in CIRCOMLIB form (for Poseidon hashing compatibility)
pub fn verify_signature(
    x: &EdwardsAffine,      // circomlib form
    r: &EdwardsAffine,      // circomlib form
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
}
