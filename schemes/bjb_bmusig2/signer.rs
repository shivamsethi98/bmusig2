//! BJB MuSig2 Signer Implementation
//!
//! This module implements the signer side of the BMuSig2 protocol.

use ark_ed_on_bn254::EdwardsAffine;
use rand::Rng;

use crate::protocol::{BJBFr, BN254Fr, BJBMuSig2Signer as SignerCore};

/// Signer state for BMuSig2 protocol
pub struct Signer {
    core: SignerCore,
    /// Current round nonces (R1, R2)
    current_nonces: Option<(EdwardsAffine, EdwardsAffine)>,
}

impl Signer {
    /// Create new signer with random key
    pub fn new<R: Rng>(rng: &mut R) -> Self {
        Self {
            core: SignerCore::new(rng),
            current_nonces: None,
        }
    }

    /// Create signer from secret key
    pub fn from_sk(sk: BJBFr) -> Self {
        Self {
            core: SignerCore::from_sk(sk),
            current_nonces: None,
        }
    }

    /// Get public key
    pub fn public_key(&self) -> EdwardsAffine {
        self.core.public_key()
    }

    /// Round 1: Generate and return nonces (R1_i, R2_i)
    pub fn round1<R: Rng>(&mut self, rng: &mut R) -> (EdwardsAffine, EdwardsAffine) {
        let nonces = self.core.generate_nonces(rng);
        self.current_nonces = Some(nonces);
        nonces
    }

    /// Round 2: Receive blinded challenge and produce partial signature
    /// b and c are in BN254 field (hash outputs)
    pub fn round2(&self, b: &BN254Fr, c: &BN254Fr) -> BJBFr {
        self.core.partial_sign(b, c)
    }

    /// Clear session state
    pub fn clear_session(&mut self) {
        self.current_nonces = None;
    }
}
