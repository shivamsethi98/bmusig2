pub mod encryption;
pub mod musig;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

// Enum to wrap messages for any round
#[derive(Clone, Serialize, Deserialize, Debug)]
pub enum ProtocolMessage {
    Init(Vec<u8>),       // Start of protocol (with commitment C)
    Round1(Vec<u8>),     // Byte payload for Round 1
    Round2(Vec<u8>),     // Byte payload for Round 2
    Round3(Vec<u8>),     // Byte payload for Round 3
    None,                // No message (or waiting)
}

#[async_trait]
pub trait BlindProtocolUser: Send + Sync {
    // Returns None if protocol is finished, or the next message to send to signers
    fn next_step(&mut self, signer_responses: &[ProtocolMessage]) 
        -> Result<Option<ProtocolMessage>, String>;
    
    // Returns the final signature if finished
    fn finalize(&self) -> Result<Vec<u8>, String>;
}

#[async_trait]
pub trait BlindProtocolSigner: Send + Sync {
    fn handle_step(&mut self, msg: &ProtocolMessage) 
        -> Result<ProtocolMessage, String>;
}