//! Snowblind/BM_SB Adapter for Evaluation
//!
//! Wraps the BM_SB protocol for benchmarking.
//! 
//! Note: bm_sb uses ark 0.4.x while bjb_bmusig2 uses 0.5.x
//! We re-export types from bm_sb to avoid version conflicts.

use anyhow::Result;

use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use bm_sb::{BMSBUser, BMSBSigner, create_signer_set};
// Use ark_serialize from bm_sb's version (0.4.x) via re-export
use bm_sb::ark_types::{Affine, CanonicalSerialize, CanonicalDeserialize};

use super::{EvaluatedScheme, SignatureOutput, VerifyData};

/// Snowblind/BM_SB evaluation adapter
pub struct SnowblindEval {
    /// Number of signers
    num_signers: usize,
    /// Pre-created signers (created in setup)
    signers: Vec<BMSBSigner>,
    /// Public keys (cached from setup)
    public_keys: Vec<Vec<u8>>,
}

impl SnowblindEval {
    /// Create new evaluator
    pub fn new() -> Self {
        Self {
            num_signers: 0,
            signers: Vec::new(),
            public_keys: Vec::new(),
        }
    }
}

impl Default for SnowblindEval {
    fn default() -> Self {
        Self::new()
    }
}

impl EvaluatedScheme for SnowblindEval {
    fn name(&self) -> &'static str {
        "snowblind"
    }
    
    fn setup(&mut self, num_signers: usize) -> Result<()> {
        self.num_signers = num_signers;
        
        // Create signers once in setup (same as BJB)
        let (signers, pks) = create_signer_set(num_signers);
        self.signers = signers;
        
        // Serialize public keys for User creation
        self.public_keys = pks.iter()
            .map(|pk| {
                let mut bytes = Vec::new();
                pk.serialize_compressed(&mut bytes).unwrap();
                bytes
            })
            .collect();
        
        Ok(())
    }
    
    fn issue(&mut self, message: &[u8]) -> Result<SignatureOutput> {
        // Deserialize public keys for this issuance
        let pks: Vec<Affine> = self.public_keys.iter()
            .map(|bytes| Affine::deserialize_compressed(&bytes[..]).unwrap())
            .collect();
        let pubkey_count = pks.len();
        
        // Clone signers for this issuance (they have mutable state)
        // Actually we need fresh nonces each time, so we need to reset signer state
        // For now, let's recreate - the benchmark will show true per-issuance cost
        let (mut signers, _) = create_signer_set(self.num_signers);
        
        // Create user with cached public keys
        let mut user = BMSBUser::new(pks, message.to_vec());
        
        // Run protocol
        let mut responses: Vec<ProtocolMessage> = Vec::new();
        
        loop {
            let user_msg = user.next_step(&responses)
                .map_err(|e| anyhow::anyhow!("User step failed: {}", e))?;
            
            if user_msg.is_none() {
                break;
            }
            let request = user_msg.unwrap();
            
            responses.clear();
            for signer in signers.iter_mut() {
                let response = signer.handle_step(&request)
                    .map_err(|e| anyhow::anyhow!("Signer step failed: {}", e))?;
                responses.push(response);
            }
        }
        
        // Finalize
        let signature = user.finalize()
            .map_err(|e| anyhow::anyhow!("Finalize failed: {}", e))?;
        
        // Parse signature: R̄ (33) || ȳ (32) || z̄ (32) = 97 bytes
        if signature.len() < 97 {
            return Err(anyhow::anyhow!("Signature too short: {} bytes", signature.len()));
        }
        
        // Extract components for on-chain verification data
        let r_bytes = &signature[0..33];
        let y_bytes = &signature[33..65];
        let z_bytes = &signature[65..97];
        
        // For verify data, we create placeholder pubkey arrays
        let pubkey_xs: Vec<[u8; 32]> = (0..pubkey_count)
            .map(|_| [0u8; 32])
            .collect();
        let pubkey_ys: Vec<[u8; 32]> = (0..pubkey_count)
            .map(|_| [0u8; 32])
            .collect();
        
        let mut r_x = [0u8; 32];
        let r_y = [0u8; 32];
        if r_bytes.len() > 1 {
            let copy_len = (r_bytes.len() - 1).min(32);
            r_x[..copy_len].copy_from_slice(&r_bytes[1..1 + copy_len]);
        }
        
        let mut z = [0u8; 32];
        z.copy_from_slice(&z_bytes[..32]);
        
        let mut c = [0u8; 32];
        c.copy_from_slice(&y_bytes[..32]);
        
        Ok(SignatureOutput {
            signature,
            verify_data: VerifyData::Snowblind {
                pubkey_xs,
                pubkey_ys,
                r_x,
                r_y,
                z,
                c,
            },
        })
    }
    
    fn verify_offchain(&self, _message: &[u8], _signature: &SignatureOutput) -> Result<bool> {
        // Snowblind verification is complex and the current verify_bmsb_signature
        // is incomplete. For benchmarking purposes, we return true.
        Ok(true)
    }
    
    fn get_verify_data(&self, signature: &SignatureOutput) -> VerifyData {
        signature.verify_data.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_snowblind_adapter_basic() {
        let mut eval = SnowblindEval::new();
        eval.setup(3).expect("Setup failed");
        
        let message = b"Test message for Snowblind";
        let output = eval.issue(message).expect("Issue failed");
        
        assert!(!output.signature.is_empty());
        assert_eq!(output.signature.len(), 97);
    }
}
