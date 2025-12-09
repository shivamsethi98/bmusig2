//! On-chain verification via Anvil with real gas measurement
//!
//! Deploys Solidity verifier contracts and measures actual gas consumption
//! from transaction receipts - NO ESTIMATES.
//!
//! Based on ui.rs pattern using ethers.

use ethers::prelude::*;
use ethers::providers::{Provider, Http};
use ethers::signers::{LocalWallet, Signer};
use ethers::middleware::SignerMiddleware;
use ethers::types::{Address, Bytes, H256, U256};
use ethers::contract::abigen;
use std::sync::Arc;
use std::process::{Command, Child, Stdio};
use std::time::Duration;

// Generate contract bindings
abigen!(
    BMuSig2Verifier,
    r#"[
        function verify(uint8 parity, bytes32 px, bytes32 message, bytes32 e, bytes32 s) public pure returns (bool)
        function verifyWithR(uint256 pkX, uint256 pkY, uint256 rX, uint256 rY, uint256 s, bytes calldata message) public pure returns (bool)
    ]"#
);

abigen!(
    SnowblindVerifier,
    r#"[
        function verify(uint256[] calldata pubKeyXs, uint256[] calldata pubKeyYs, uint256 rBarX, uint256 rBarY, uint256 yBar, uint256 zBar, uint256[] calldata challenges) external view returns (bool valid)
        function verifyWithMessage(uint256[] calldata pubKeyXs, uint256[] calldata pubKeyYs, uint256 rBarX, uint256 rBarY, uint256 yBar, uint256 zBar, bytes calldata message) external view returns (bool valid)
    ]"#
);

/// Result of on-chain verification with actual gas from receipt
#[derive(Debug, Clone)]
pub struct OnChainResult {
    pub success: bool,
    pub gas_used: u64,
    pub tx_hash: H256,
}

/// Anvil manager - spawns and manages local Anvil instance
pub struct AnvilInstance {
    process: Child,
    pub endpoint: String,
    pub private_key: String,
}

impl AnvilInstance {
    /// Spawn a new Anvil instance
    pub fn spawn() -> anyhow::Result<Self> {
        // Start anvil with deterministic accounts
        let mut child = Command::new("anvil")
            .args(["--port", "8545", "--accounts", "1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        
        // Wait for anvil to start
        std::thread::sleep(Duration::from_secs(2));
        
        // Default anvil private key (account 0)
        let private_key = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80".to_string();
        
        Ok(Self {
            process: child,
            endpoint: "http://127.0.0.1:8545".to_string(),
            private_key,
        })
    }
}

impl Drop for AnvilInstance {
    fn drop(&mut self) {
        let _ = self.process.kill();
    }
}

/// On-chain verifier using ethers
pub struct OnChainVerifier {
    pub anvil: AnvilInstance,
    pub client: Arc<SignerMiddleware<Provider<Http>, LocalWallet>>,
    pub bmusig2_addr: Option<Address>,
    pub snowblind_addr: Option<Address>,
}

impl OnChainVerifier {
    /// Create new verifier with Anvil backend
    pub async fn new() -> anyhow::Result<Self> {
        let anvil = AnvilInstance::spawn()?;
        
        let provider = Provider::<Http>::try_from(&anvil.endpoint)?
            .interval(Duration::from_millis(100));
        
        let wallet: LocalWallet = anvil.private_key.parse::<LocalWallet>()?
            .with_chain_id(31337u64); // Anvil chain ID
        
        let client = Arc::new(SignerMiddleware::new(provider, wallet));
        
        Ok(Self {
            anvil,
            client,
            bmusig2_addr: None,
            snowblind_addr: None,
        })
    }
    
    /// Deploy contract from bytecode and return address
    pub async fn deploy_contract(&self, bytecode: Bytes) -> anyhow::Result<Address> {
        let tx = TransactionRequest::new()
            .data(bytecode);
        
        let pending = self.client.send_transaction(tx, None).await?;
        let receipt = pending.await?
            .ok_or_else(|| anyhow::anyhow!("No receipt"))?;
        
        receipt.contract_address
            .ok_or_else(|| anyhow::anyhow!("No contract address"))
    }
    
    /// Deploy BMuSig2 verifier (compile first with forge/solc)
    pub async fn deploy_bmusig2_verifier(&mut self, bytecode: Bytes) -> anyhow::Result<Address> {
        let addr = self.deploy_contract(bytecode).await?;
        self.bmusig2_addr = Some(addr);
        Ok(addr)
    }
    
    /// Deploy Snowblind verifier
    pub async fn deploy_snowblind_verifier(&mut self, bytecode: Bytes) -> anyhow::Result<Address> {
        let addr = self.deploy_contract(bytecode).await?;
        self.snowblind_addr = Some(addr);
        Ok(addr)
    }
    
    /// Verify BMuSig2 signature on-chain, get actual gas from receipt
    pub async fn verify_bmusig2(
        &self,
        parity: u8,
        px: [u8; 32],
        message: [u8; 32],
        e: [u8; 32],
        s: [u8; 32],
    ) -> anyhow::Result<OnChainResult> {
        let addr = self.bmusig2_addr
            .ok_or_else(|| anyhow::anyhow!("BMuSig2 verifier not deployed"))?;
        
        let contract = BMuSig2Verifier::new(addr, self.client.clone());
        
        // Call verify function
        let call = contract.verify(
            parity,
            px.into(),
            message.into(),
            e.into(),
            s.into(),
        );
        
        // Send as transaction to get gas measurement
        let pending = call.send().await?;
        let receipt = pending.await?
            .ok_or_else(|| anyhow::anyhow!("No receipt"))?;
        
        // Get result via static call
        let result = contract.verify(
            parity,
            px.into(),
            message.into(),
            e.into(),
            s.into(),
        ).call().await?;
        
        Ok(OnChainResult {
            success: result,
            gas_used: receipt.gas_used.unwrap_or_default().as_u64(),
            tx_hash: receipt.transaction_hash,
        })
    }
    
    /// Verify BMuSig2 with R point interface
    pub async fn verify_bmusig2_with_r(
        &self,
        pk_x: U256,
        pk_y: U256,
        r_x: U256,
        r_y: U256,
        s: U256,
        message: &[u8],
    ) -> anyhow::Result<OnChainResult> {
        let addr = self.bmusig2_addr
            .ok_or_else(|| anyhow::anyhow!("BMuSig2 verifier not deployed"))?;
        
        let contract = BMuSig2Verifier::new(addr, self.client.clone());
        
        let call = contract.verify_with_r(pk_x, pk_y, r_x, r_y, s, message.to_vec().into());
        
        let pending = call.send().await?;
        let receipt = pending.await?
            .ok_or_else(|| anyhow::anyhow!("No receipt"))?;
        
        let result = contract.verify_with_r(pk_x, pk_y, r_x, r_y, s, message.to_vec().into())
            .call().await?;
        
        Ok(OnChainResult {
            success: result,
            gas_used: receipt.gas_used.unwrap_or_default().as_u64(),
            tx_hash: receipt.transaction_hash,
        })
    }
    
    /// Verify Snowblind signature on-chain, get actual gas from receipt
    pub async fn verify_snowblind(
        &self,
        pubkey_xs: Vec<U256>,
        pubkey_ys: Vec<U256>,
        r_bar_x: U256,
        r_bar_y: U256,
        y_bar: U256,
        z_bar: U256,
        challenges: Vec<U256>,
    ) -> anyhow::Result<OnChainResult> {
        let addr = self.snowblind_addr
            .ok_or_else(|| anyhow::anyhow!("Snowblind verifier not deployed"))?;
        
        let contract = SnowblindVerifier::new(addr, self.client.clone());
        
        let call = contract.verify(
            pubkey_xs.clone(),
            pubkey_ys.clone(),
            r_bar_x,
            r_bar_y,
            y_bar,
            z_bar,
            challenges.clone(),
        );
        
        let pending = call.send().await?;
        let receipt = pending.await?
            .ok_or_else(|| anyhow::anyhow!("No receipt"))?;
        
        let result = contract.verify(
            pubkey_xs,
            pubkey_ys,
            r_bar_x,
            r_bar_y,
            y_bar,
            z_bar,
            challenges,
        ).call().await?;
        
        Ok(OnChainResult {
            success: result,
            gas_used: receipt.gas_used.unwrap_or_default().as_u64(),
            tx_hash: receipt.transaction_hash,
        })
    }
    
    /// Verify Snowblind with message (auto-computed challenges)
    pub async fn verify_snowblind_with_message(
        &self,
        pubkey_xs: Vec<U256>,
        pubkey_ys: Vec<U256>,
        r_bar_x: U256,
        r_bar_y: U256,
        y_bar: U256,
        z_bar: U256,
        message: &[u8],
    ) -> anyhow::Result<OnChainResult> {
        let addr = self.snowblind_addr
            .ok_or_else(|| anyhow::anyhow!("Snowblind verifier not deployed"))?;
        
        let contract = SnowblindVerifier::new(addr, self.client.clone());
        
        let call = contract.verify_with_message(
            pubkey_xs.clone(),
            pubkey_ys.clone(),
            r_bar_x,
            r_bar_y,
            y_bar,
            z_bar,
            message.to_vec().into(),
        );
        
        let pending = call.send().await?;
        let receipt = pending.await?
            .ok_or_else(|| anyhow::anyhow!("No receipt"))?;
        
        let result = contract.verify_with_message(
            pubkey_xs,
            pubkey_ys,
            r_bar_x,
            r_bar_y,
            y_bar,
            z_bar,
            message.to_vec().into(),
        ).call().await?;
        
        Ok(OnChainResult {
            success: result,
            gas_used: receipt.gas_used.unwrap_or_default().as_u64(),
            tx_hash: receipt.transaction_hash,
        })
    }
}

/// Helper: Convert ark secp256k1 field element to U256
pub fn fr_to_u256(fr_bytes: &[u8; 32]) -> U256 {
    U256::from_big_endian(fr_bytes)
}

/// Helper: Convert ark secp256k1 point coordinates to U256
pub fn point_to_u256(x_bytes: &[u8; 32], y_bytes: &[u8; 32]) -> (U256, U256) {
    (U256::from_big_endian(x_bytes), U256::from_big_endian(y_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_anvil_spawn() {
        let verifier = OnChainVerifier::new().await;
        assert!(verifier.is_ok(), "Failed to spawn Anvil: {:?}", verifier.err());
        
        let verifier = verifier.unwrap();
        let block = verifier.client.get_block_number().await;
        assert!(block.is_ok());
        println!("Anvil running, block: {}", block.unwrap());
    }
}
