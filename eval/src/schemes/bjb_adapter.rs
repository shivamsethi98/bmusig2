//! BJB_BMuSig2 Adapter for Evaluation
//!
//! Wraps the BJB_BMuSig2 protocol for benchmarking.

use std::path::PathBuf;
use anyhow::{Result, Context};
use ark_ff::{PrimeField, BigInteger};
use ark_ed_on_bn254::EdwardsProjective;
use ark_std::test_rng;

use bjb_bmusig2::protocol::{
    BJBFr, BN254Fr, bn254_to_bjb, bjb_to_bn254, circ_to_ark,
    BJBMuSig2Signer, BJBMuSig2User,
    aggregate_public_keys, aggregate_nonces,
    scalar_mul, point_add, to_affine, verify_signature,
};
use bjb_bmusig2::poseidon::PoseidonHasher;
use bjb_bmusig2::nizk::{self, BJBPoint, BJBPublicInputs, BJBWitness};

use super::{EvaluatedScheme, SignatureOutput, VerifyData};

/// BJB_BMuSig2 evaluation adapter
pub struct BJBMuSig2Eval {
    /// Number of signers
    num_signers: usize,
    /// Signers
    signers: Vec<BJBMuSig2Signer>,
    /// User
    user: Option<BJBMuSig2User>,
    /// Aggregated public key
    x_agg: Option<ark_ed_on_bn254::EdwardsAffine>,
    /// Base path for circuit files
    base_path: PathBuf,
    /// Whether circuit is initialized
    circuit_initialized: bool,
    /// Last signature output (for verification)
    last_signature: Option<SignatureOutputInternal>,
}

/// Internal signature representation
struct SignatureOutputInternal {
    r_prime: ark_ed_on_bn254::EdwardsAffine,
    s: BJBFr,
    x_agg: ark_ed_on_bn254::EdwardsAffine,
    msg: BN254Fr,
}

impl BJBMuSig2Eval {
    /// Create new evaluator
    pub fn new() -> Self {
        // Determine base path for circuit files
        let base_path = std::env::current_dir()
            .expect("Failed to get current directory");
        
        Self {
            num_signers: 0,
            signers: Vec::new(),
            user: None,
            x_agg: None,
            base_path,
            circuit_initialized: false,
            last_signature: None,
        }
    }
    
    /// Set custom base path for circuit files
    pub fn with_base_path(mut self, path: PathBuf) -> Self {
        self.base_path = path;
        self
    }
    
    /// Initialize the Groth16 circuit (one-time setup)
    fn ensure_circuit_initialized(&mut self) -> Result<()> {
        if !self.circuit_initialized && !nizk::is_initialized() {
            nizk::init_circuit(&self.base_path)
                .context("Failed to initialize BJB circuit")?;
            self.circuit_initialized = true;
        }
        Ok(())
    }
}

impl Default for BJBMuSig2Eval {
    fn default() -> Self {
        Self::new()
    }
}

impl EvaluatedScheme for BJBMuSig2Eval {
    fn name(&self) -> &'static str {
        "bjb_bmusig2"
    }
    
    fn setup(&mut self, num_signers: usize) -> Result<()> {
        self.num_signers = num_signers;
        
        // Initialize circuit once
        self.ensure_circuit_initialized()?;
        
        let mut rng = test_rng();
        
        // Create signers
        self.signers = (0..num_signers)
            .map(|_| BJBMuSig2Signer::new(&mut rng))
            .collect();
        
        // Get public keys and aggregate
        let public_keys: Vec<_> = self.signers.iter().map(|s| s.public_key()).collect();
        self.x_agg = Some(aggregate_public_keys(&public_keys));
        
        // Set key aggregation coefficients
        for signer in self.signers.iter_mut() {
            signer.set_key_agg_coeff(&public_keys);
        }
        
        // Create user
        self.user = Some(BJBMuSig2User::new(&mut rng));
        
        Ok(())
    }
    
    fn issue(&mut self, message: &[u8]) -> Result<SignatureOutput> {
        let mut rng = test_rng();
        
        let user = self.user.as_mut().context("Setup not called")?;
        let x_agg = self.x_agg.context("Setup not called")?;
        
        // ========================================
        // Round 1: Nonce generation
        // ========================================
        let nonces: Vec<_> = self.signers.iter_mut()
            .map(|s| s.generate_nonces(&mut rng))
            .collect();
        
        let r1s: Vec<_> = nonces.iter().map(|(r1, _)| *r1).collect();
        let r2s: Vec<_> = nonces.iter().map(|(_, r2)| *r2).collect();
        let r1_agg = aggregate_nonces(&r1s);
        let r2_agg = aggregate_nonces(&r2s);
        
        // ========================================
        // User: Prepare message and encrypt
        // ========================================
        
        // Create witness data (8 elements) from message
        let hasher = PoseidonHasher::new();
        let witness_data: Vec<BN254Fr> = if message.len() >= 8 * 32 {
            // Parse as field elements
            (0..8).map(|i| {
                let start = i * 32;
                let end = start + 32;
                BN254Fr::from_le_bytes_mod_order(&message[start..end])
            }).collect()
        } else {
            // Pad with hash of message
            let mut extended = vec![0u8; 256];
            extended[..message.len()].copy_from_slice(message);
            (0..8).map(|i| {
                let start = i * 32;
                let end = start + 32;
                BN254Fr::from_le_bytes_mod_order(&extended[start..end])
            }).collect()
        };
        
        let msg = hasher.hash(&witness_data);
        
        // Encrypt message
        let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);
        
        // Compute nonce coefficient b
        let b = BJBMuSig2User::compute_nonce_coeff(&x_agg, &r1_agg, &r2_agg, &msg);
        
        // Compute effective R = R1 + b*R2
        let b_bjb = bn254_to_bjb(&b);
        let r1_proj = EdwardsProjective::from(circ_to_ark(&r1_agg));
        let r2_proj = EdwardsProjective::from(circ_to_ark(&r2_agg));
        let b_r2 = scalar_mul(&b_bjb, &r2_proj);
        let r_eff = point_add(&r1_proj, &b_r2);
        let r_eff_affine = to_affine(&r_eff);
        
        // Compute blinded challenge
        let (c, k_hint) = user.compute_blinded_challenge_with_hint(&x_agg, &r_eff_affine, &msg);
        
        // ========================================
        // NIZK Proof Generation
        // ========================================
        let ek = user.encryption_key();
        
        let public_inputs = BJBPublicInputs {
            x: BJBPoint::from_affine(&x_agg),
            r1: BJBPoint::from_affine(&r1_agg),
            r2: BJBPoint::from_affine(&r2_agg),
            r: BJBPoint::from_affine(&r_eff_affine),
            b,
            c,
            cmsg,
            c0: BJBPoint::from_affine(&c0),
            ek: BJBPoint::from_affine(&ek),
        };
        
        let rho = user.get_rho().context("rho not set")?;
        let rho_bn254 = bjb_to_bn254(&rho);
        
        let witness = BJBWitness {
            rho: rho_bn254,
            witness: witness_data.clone(),
            k_hint,
        };
        
        // Generate proof
        let (proof, _circuit_inputs) = nizk::prove(&self.base_path, &public_inputs, &witness)
            .context("Proof generation failed")?;
        
        // ========================================
        // Round 2: Partial signatures
        // ========================================
        let partial_sigs: Vec<BJBFr> = self.signers.iter()
            .map(|s| s.partial_sign(&b, &c))
            .collect();
        
        // Aggregate and unblind
        let s_blinded = bjb_bmusig2::protocol::aggregate_signatures(&partial_sigs);
        let s = user.unblind_signature(&s_blinded);
        
        // Compute final R' = R + alpha*G + beta*X for verification
        let alpha = user.get_alpha().context("alpha not set")?;
        let beta = user.get_beta().context("beta not set")?;
        let alpha_bjb = bn254_to_bjb(&alpha);
        let beta_bjb = bn254_to_bjb(&beta);
        
        let alpha_g = scalar_mul(&alpha_bjb, &bjb_bmusig2::protocol::generator());
        let beta_x = scalar_mul(&beta_bjb, &EdwardsProjective::from(circ_to_ark(&x_agg)));
        let r_prime = point_add(&point_add(&r_eff, &alpha_g), &beta_x);
        let r_prime_affine = to_affine(&r_prime);
        
        // Store for later verification
        self.last_signature = Some(SignatureOutputInternal {
            r_prime: r_prime_affine,
            s,
            x_agg,
            msg,
        });
        
        // Serialize signature
        let proof_bytes = proof.to_bytes().context("Proof serialization failed")?;
        let mut signature = Vec::new();
        
        // Format: R'.x (32) || R'.y (32) || s (32) || proof
        let r_x_bytes = r_prime_affine.x.into_bigint().to_bytes_le();
        let r_y_bytes = r_prime_affine.y.into_bigint().to_bytes_le();
        let s_bytes = s.into_bigint().to_bytes_le();
        
        signature.extend_from_slice(&r_x_bytes[..32]);
        signature.extend_from_slice(&r_y_bytes[..32]);
        signature.extend_from_slice(&s_bytes[..32]);
        signature.extend_from_slice(&proof_bytes);
        
        // Prepare verify data for on-chain
        let mut agg_pk_x = [0u8; 32];
        let mut agg_pk_y = [0u8; 32];
        let mut agg_nonce_x = [0u8; 32];
        let mut agg_nonce_y = [0u8; 32];
        let mut s_arr = [0u8; 32];
        let mut challenge = [0u8; 32];
        
        agg_pk_x.copy_from_slice(&x_agg.x.into_bigint().to_bytes_le()[..32]);
        agg_pk_y.copy_from_slice(&x_agg.y.into_bigint().to_bytes_le()[..32]);
        agg_nonce_x.copy_from_slice(&r_prime_affine.x.into_bigint().to_bytes_le()[..32]);
        agg_nonce_y.copy_from_slice(&r_prime_affine.y.into_bigint().to_bytes_le()[..32]);
        s_arr.copy_from_slice(&s_bytes[..32]);
        
        // Challenge for on-chain verification
        let hasher = PoseidonHasher::new();
        let c_prime = hasher.hash3(&r_prime_affine.x, &x_agg.x, &msg);
        challenge.copy_from_slice(&c_prime.into_bigint().to_bytes_le()[..32]);
        
        Ok(SignatureOutput {
            signature,
            verify_data: VerifyData::BMuSig2 {
                agg_pk_x,
                agg_pk_y,
                agg_nonce_x,
                agg_nonce_y,
                s: s_arr,
                challenge,
            },
        })
    }
    
    fn verify_offchain(&self, _message: &[u8], _signature: &SignatureOutput) -> Result<bool> {
        let internal = self.last_signature.as_ref()
            .context("No signature to verify")?;
        
        Ok(verify_signature(
            &internal.x_agg,
            &internal.r_prime,
            &internal.s,
            &internal.msg,
        ))
    }
    
    fn get_verify_data(&self, signature: &SignatureOutput) -> VerifyData {
        signature.verify_data.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_bjb_adapter_basic() {
        let mut eval = BJBMuSig2Eval::new();
        eval.setup(3).expect("Setup failed");
        
        let message = b"Test message for BJB BMuSig2";
        let output = eval.issue(message).expect("Issue failed");
        
        assert!(!output.signature.is_empty());
        
        let valid = eval.verify_offchain(message, &output).expect("Verify failed");
        assert!(valid, "Signature should be valid");
    }
}
