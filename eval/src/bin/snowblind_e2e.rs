//! End-to-end test for Snowblind on-chain verification
//!
//! This test:
//! 1. Runs the BM_SB (Snowblind) protocol to generate a signature
//! 2. Deploys SnowblindVerifierReal contract to Anvil
//! 3. Calls verify() and measures actual gas from receipt

use ethers::prelude::*;
use ethers::providers::{Provider, Http};
use ethers::signers::{LocalWallet, Signer};
use ethers::middleware::SignerMiddleware;
use ethers::types::{Bytes, U256};
use ethers::contract::abigen;
use std::sync::Arc;
use std::process::{Command, Child, Stdio};
use std::time::Duration;

use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use bm_sb::{BMSBUser, BMSBSigner, create_signer_set};
// Use ONLY bm_sb's ark types to avoid version conflicts
use bm_sb::ark_types::{Affine, Fr, CanonicalSerialize, CanonicalDeserialize, AffineRepr, CurveGroup, Projective};

abigen!(
    SnowblindVerifier,
    r#"[
        function verify(uint256[] calldata pubKeyXs, uint256[] calldata pubKeyYs, uint256 rBarX, uint256 rBarY, uint256 yBar, uint256 zBar, bytes calldata message) external view returns (bool valid)
    ]"#
);

/// Spawn Anvil and return the process + endpoint
fn spawn_anvil() -> anyhow::Result<(Child, String)> {
    let child = Command::new("anvil")
        .args(["--port", "8546", "--accounts", "1", "--silent"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    
    // Wait for anvil to start
    std::thread::sleep(Duration::from_secs(2));
    
    Ok((child, "http://127.0.0.1:8546".to_string()))
}

/// Extract bytecode from forge JSON output
fn extract_bytecode(json_str: &str) -> anyhow::Result<Bytes> {
    let v: serde_json::Value = serde_json::from_str(json_str)?;
    let bytecode_str = v["bytecode"]["object"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("No bytecode found"))?;
    
    // Remove 0x prefix if present
    let hex_str = bytecode_str.strip_prefix("0x").unwrap_or(bytecode_str);
    let bytes = hex::decode(hex_str)?;
    Ok(Bytes::from(bytes))
}

/// Convert ark Fr to U256 (big-endian)
fn fr_to_u256(fr: &Fr) -> U256 {
    let mut bytes = Vec::new();
    fr.serialize_compressed(&mut bytes).unwrap();
    // ark serializes in little-endian, reverse for big-endian
    bytes.reverse();
    U256::from_big_endian(&bytes)
}

/// Convert ark Affine point to (U256, U256) coordinates
fn point_to_u256(point: &Affine) -> (U256, U256) {
    // x() and y() return Option, unwrap them
    let x = point.x().expect("point at infinity");
    let y = point.y().expect("point at infinity");
    
    let mut x_bytes = Vec::new();
    let mut y_bytes = Vec::new();
    x.serialize_compressed(&mut x_bytes).unwrap();
    y.serialize_compressed(&mut y_bytes).unwrap();
    
    // Reverse for big-endian
    x_bytes.reverse();
    y_bytes.reverse();
    
    (U256::from_big_endian(&x_bytes), U256::from_big_endian(&y_bytes))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    println!("🧪 Snowblind End-to-End On-Chain Verification Test\n");
    
    // Get number of signers from command line (default: 3)
    let num_signers: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    
    // ========== Step 1: Run Snowblind protocol ==========
    println!("📝 Step 1: Running Snowblind (BM_SB) protocol...");
    
    let message = b"Test message for Snowblind E2E";
    
    // Create signers
    let (mut signers, pubkeys) = create_signer_set(num_signers);
    println!("   Created {} signers", num_signers);
    
    // Create user
    let mut user = BMSBUser::new(pubkeys.clone(), message.to_vec());
    
    // Run protocol
    let mut responses: Vec<ProtocolMessage> = Vec::new();
    let start = std::time::Instant::now();
    
    loop {
        let user_msg = user.next_step(&responses).map_err(|e| anyhow::anyhow!(e))?;
        if user_msg.is_none() {
            break;
        }
        let request = user_msg.unwrap();
        
        responses.clear();
        for signer in signers.iter_mut() {
            let response = signer.handle_step(&request).map_err(|e| anyhow::anyhow!(e))?;
            responses.push(response);
        }
    }
    
    // Finalize
    let signature = user.finalize().map_err(|e| anyhow::anyhow!(e))?;
    let issuance_time = start.elapsed();
    
    println!("   ✅ Protocol complete in {:?}", issuance_time);
    println!("   Signature size: {} bytes", signature.len());
    
    // Parse signature components: R̄ (33) || ȳ (32) || z̄ (32)
    if signature.len() < 97 {
        return Err(anyhow::anyhow!("Signature too short"));
    }
    
    // Decompress R̄ point
    let r_bar: Projective = CanonicalDeserialize::deserialize_compressed(&signature[0..33])?;
    let r_bar_affine: Affine = r_bar.into_affine();
    let (r_bar_x, r_bar_y) = point_to_u256(&r_bar_affine);
    
    // Parse ȳ and z̄
    let y_bar: Fr = CanonicalDeserialize::deserialize_compressed(&signature[33..65])?;
    let z_bar: Fr = CanonicalDeserialize::deserialize_compressed(&signature[65..97])?;
    
    let y_bar_u256 = fr_to_u256(&y_bar);
    let z_bar_u256 = fr_to_u256(&z_bar);
    
    println!("\n   Signature components:");
    println!("   R̄.x = 0x{:064x}", r_bar_x);
    println!("   R̄.y = 0x{:064x}", r_bar_y);
    println!("   ȳ   = 0x{:064x}", y_bar_u256);
    println!("   z̄   = 0x{:064x}", z_bar_u256);
    
    // Extract public key coordinates
    let mut pk_xs: Vec<U256> = Vec::new();
    let mut pk_ys: Vec<U256> = Vec::new();
    for pk in &pubkeys {
        let (x, y) = point_to_u256(pk);
        pk_xs.push(x);
        pk_ys.push(y);
    }
    
    // ========== Step 2: Start Anvil and deploy contract ==========
    println!("\n🔧 Step 2: Starting Anvil and deploying contract...");
    
    let (mut anvil_process, endpoint) = spawn_anvil()?;
    println!("   Anvil running at {}", endpoint);
    
    // Setup provider and wallet
    let provider = Provider::<Http>::try_from(&endpoint)?
        .interval(Duration::from_millis(100));
    
    // Anvil default private key (account 0)
    let private_key = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    let wallet: LocalWallet = private_key.parse::<LocalWallet>()?
        .with_chain_id(31337u64);
    
    let client = Arc::new(SignerMiddleware::new(provider.clone(), wallet));
    
    // Get workspace root for contract paths
    let workspace_root = std::env::current_dir()?
        .to_string_lossy()
        .to_string();
    
    // Read and deploy contract bytecode
    let contract_path = format!("{}/contracts/out/SnowblindVerifierReal.sol/SnowblindVerifierReal.json", workspace_root);
    let contract_json = std::fs::read_to_string(&contract_path)
        .map_err(|e| anyhow::anyhow!("Failed to read contract at {}: {}", contract_path, e))?;
    let bytecode = extract_bytecode(&contract_json)?;
    println!("   Contract bytecode: {} bytes", bytecode.len());
    
    let deploy_tx = TransactionRequest::new().data(bytecode);
    let pending = client.send_transaction(deploy_tx, None).await?;
    let deploy_receipt = pending.await?.ok_or_else(|| anyhow::anyhow!("No deploy receipt"))?;
    
    let contract_addr = deploy_receipt.contract_address
        .ok_or_else(|| anyhow::anyhow!("No contract address"))?;
    let deploy_gas = deploy_receipt.gas_used.unwrap_or_default();
    
    println!("   ✅ Contract deployed at: {:?}", contract_addr);
    println!("   Deploy gas: {}", deploy_gas);
    
    // ========== Step 3: Call verifyWithMessage ==========
    println!("\n🔍 Step 3: Calling on-chain verification...");
    
    let contract = SnowblindVerifier::new(contract_addr, client.clone());
    
    // First do a static call to check if it would succeed
    let result = contract.verify(
        pk_xs.clone(),
        pk_ys.clone(),
        r_bar_x,
        r_bar_y,
        y_bar_u256,
        z_bar_u256,
        message.to_vec().into(),
    ).call().await;
    
    println!("   Static call result: {:?}", result);
    
    // Now send as transaction to measure gas
    let call = contract.verify(
        pk_xs.clone(),
        pk_ys.clone(),
        r_bar_x,
        r_bar_y,
        y_bar_u256,
        z_bar_u256,
        message.to_vec().into(),
    );
    
    let pending = call.send().await?;
    let receipt = pending.await?.ok_or_else(|| anyhow::anyhow!("No receipt"))?;
    
    let gas_used = receipt.gas_used.unwrap_or_default().as_u64();
    
    println!("\n📊 RESULTS:");
    println!("   ════════════════════════════════════════");
    println!("   Scheme:           Snowblind (BM_SB)");
    println!("   Signers:          {}", num_signers);
    println!("   Issuance time:    {:?}", issuance_time);
    println!("   Signature bytes:  {}", signature.len());
    println!("   Deploy gas:       {}", deploy_gas);
    println!("   Verify gas:       {} ⬅️ ACTUAL FROM RECEIPT", gas_used);
    println!("   TX hash:          {:?}", receipt.transaction_hash);
    println!("   ════════════════════════════════════════\n");
    
    // Cleanup
    let _ = anvil_process.kill();
    
    Ok(())
}
