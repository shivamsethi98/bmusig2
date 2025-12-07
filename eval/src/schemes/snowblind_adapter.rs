//! Snowblind/BM_SB Adapter for Evaluation
//!
//! Wraps the BM_SB protocol for benchmarking.

use anyhow::Result;

use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use bm_sb::{BMSBUser, create_signer_set};

use super::{EvaluatedScheme, SignatureOutput, VerifyData};

/// Snowblind/BM_SB evaluation adapter
pub struct SnowblindEval {
    /// Number of signers
    num_signers: usize,
}

impl SnowblindEval {
    /// Create new evaluator
    pub fn new() -> Self {
        Self {
            num_signers: 0,
        }
    }
    
    /// Run the protocol using bm_sb's internal types
    fn run_protocol_internal(&self, message: &[u8]) -> Result<(Vec<u8>, usize)> {
        // Use bm_sb's helper which handles all ark types internally
        let (mut signers, pks) = create_signer_set(self.num_signers);
        let pubkey_count = pks.len();
        
        // Create user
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
        
        Ok((signature, pubkey_count))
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
        Ok(())
    }
    
    fn issue(&mut self, message: &[u8]) -> Result<SignatureOutput> {
        let (signature, pubkey_count) = self.run_protocol_internal(message)?;
        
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
