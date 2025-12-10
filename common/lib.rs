//! Common traits for blind signature protocols

use serde::{Deserialize, Serialize};

/// Protocol message wrapper for multi-round protocols
#[derive(Clone, Serialize, Deserialize, Debug)]
pub enum ProtocolMessage {
    Init(Vec<u8>),       // Start of protocol (with commitment C)
    Round1(Vec<u8>),     // Byte payload for Round 1
    Round2(Vec<u8>),     // Byte payload for Round 2
    Round3(Vec<u8>),     // Byte payload for Round 3
    None,                // No message (or waiting)
}

/// Trait for blind protocol user (requester side)
pub trait BlindProtocolUser: Send + Sync {
    /// Returns None if protocol is finished, or the next message to send to signers
    fn next_step(&mut self, signer_responses: &[ProtocolMessage]) 
        -> Result<Option<ProtocolMessage>, String>;
    
    /// Returns the final signature if finished
    fn finalize(&self) -> Result<Vec<u8>, String>;
}

/// Trait for blind protocol signer
pub trait BlindProtocolSigner: Send + Sync {
    /// Handle a protocol step and return response
    fn handle_step(&mut self, msg: &ProtocolMessage) 
        -> Result<ProtocolMessage, String>;
}