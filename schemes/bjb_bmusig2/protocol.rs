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
use ark_ec::{CurveGroup, PrimeGroup};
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

// ============================================================================
// Curve Operations
// ============================================================================

/// Baby Jubjub generator point
pub fn generator() -> EdwardsProjective {
    EdwardsProjective::generator()
}

/// Scalar multiplication with BJB scalar: scalar * point
#[inline]
pub fn scalar_mul(scalar: &BJBFr, point: &EdwardsProjective) -> EdwardsProjective {
    *point * *scalar
}

/// Scalar multiplication with BN254 scalar (converts to BJB scalar first)
#[inline]
pub fn scalar_mul_bn254(scalar: &BN254Fr, point: &EdwardsProjective) -> EdwardsProjective {
    let bjb_scalar = bn254_to_bjb(scalar);
    *point * bjb_scalar
}

/// Point addition (projective for speed)
#[inline]
pub fn point_add(a: &EdwardsProjective, b: &EdwardsProjective) -> EdwardsProjective {
    *a + *b
}

/// Convert projective to affine (do this only at the end!)
#[inline]
pub fn to_affine(p: &EdwardsProjective) -> EdwardsAffine {
    p.into_affine()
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
        }
    }

    /// Get public key
    pub fn public_key(&self) -> EdwardsAffine {
        to_affine(&self.pk)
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
    /// Returns BJB scalar that will be aggregated
    pub fn partial_sign(&self, b: &BN254Fr, c: &BN254Fr) -> BJBFr {
        let r1 = self.r1.expect("Must generate nonces first");
        let r2 = self.r2.expect("Must generate nonces first");
        
        // Convert b, c to BJB scalars
        let b_bjb = bn254_to_bjb(b);
        let c_bjb = bn254_to_bjb(c);
        
        // s_i = r1_i + b * r2_i + c * sk_i
        let r_eff = r1 + (b_bjb * r2);
        r_eff + (c_bjb * self.sk)
    }
}

// ============================================================================
// BJB MuSig2 User
// ============================================================================

/// The party requesting blind signatures
pub struct BJBMuSig2User {
    /// Decryption key (BJB scalar)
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
        let [alpha, beta, msg_blind] = poseidon_ex.hash_2_3(&s_affine.x, &s_affine.y);
        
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
    pub fn compute_blinded_challenge(
        &self,
        x: &EdwardsAffine,
        r: &EdwardsAffine,
        msg: &BN254Fr,
    ) -> BN254Fr {
        let alpha = self.alpha.expect("Must encrypt message first");
        let beta = self.beta.expect("Must encrypt message first");
        
        // R' = R + alpha*G + beta*X
        // Note: alpha, beta are BN254Fr, need to convert for scalar mul
        let alpha_g = scalar_mul_bn254(&alpha, &generator());
        let beta_x = scalar_mul_bn254(&beta, &EdwardsProjective::from(*x));
        let r_proj = EdwardsProjective::from(*r);
        
        let r_prime = point_add(&point_add(&r_proj, &alpha_g), &beta_x);
        let r_prime_affine = to_affine(&r_prime);
        
        // c' = Poseidon(R'.x, X.x, msg)
        let hasher = PoseidonHasher::new();
        let c_prime = hasher.hash3(&r_prime_affine.x, &x.x, msg);
        
        // c = c' + beta (mod BN254 order is automatic)
        c_prime + beta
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
        assert_eq!(witness_data.len(), 8, "Witness must have 8 elements");
        
        let ek = self.encryption_key();
        
        let public_inputs = BJBPublicInputs {
            x: BJBPoint::from_affine(x),
            r1: BJBPoint::from_affine(r1),
            r2: BJBPoint::from_affine(r2),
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
        };
        
        (public_inputs, witness)
    }

    /// Unblind the signature: s' = s - alpha
    pub fn unblind_signature(&self, s: &BJBFr) -> BJBFr {
        let alpha = self.alpha.expect("Must encrypt message first");
        let alpha_bjb = bn254_to_bjb(&alpha);
        *s - alpha_bjb
    }
}

// ============================================================================
// Aggregation Functions
// ============================================================================

/// Aggregate public keys (simple sum for MuSig2)
pub fn aggregate_public_keys(pks: &[EdwardsAffine]) -> EdwardsAffine {
    let sum: EdwardsProjective = pks.iter()
        .map(|pk| EdwardsProjective::from(*pk))
        .fold(EdwardsProjective::zero(), |acc, pk| acc + pk);
    to_affine(&sum)
}

/// Aggregate nonces
pub fn aggregate_nonces(nonces: &[EdwardsAffine]) -> EdwardsAffine {
    let sum: EdwardsProjective = nonces.iter()
        .map(|n| EdwardsProjective::from(*n))
        .fold(EdwardsProjective::zero(), |acc, n| acc + n);
    to_affine(&sum)
}

/// Aggregate partial signatures (simple sum in BJB scalar field)
pub fn aggregate_signatures(sigs: &[BJBFr]) -> BJBFr {
    sigs.iter().fold(BJBFr::zero(), |acc, s| acc + s)
}

/// Verify a Schnorr signature (R, s) on message m with public key X
pub fn verify_signature(
    x: &EdwardsAffine,
    r: &EdwardsAffine,
    s: &BJBFr,
    msg: &BN254Fr,
) -> bool {
    let hasher = PoseidonHasher::new();
    
    // c = H(R.x, X.x, msg)
    let c = hasher.hash3(&r.x, &x.x, msg);
    let c_bjb = bn254_to_bjb(&c);
    
    // Verify: s*G == R + c*X
    let s_g = scalar_mul(s, &generator());
    let c_x = scalar_mul(&c_bjb, &EdwardsProjective::from(*x));
    let rhs = point_add(&EdwardsProjective::from(*r), &c_x);
    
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
