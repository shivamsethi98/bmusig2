//! End-to-end test for Snowblind with gas-optimized ecrecover verifier
//!
//! This test compares:
//! 1. Original SnowblindVerifierReal (~2.3M gas for 3 signers)
//! 2. Optimized SnowblindVerifierOptimized using ecrecover trick
//!
//! The optimized verifier requires witness points computed off-chain:
//! - (gzX, gzY): g^z̄
//! - (hyX, hyY): h^ȳ
//! - (pkExpX[i], pkExpY[i]): pk_i^{c̄_i + ȳ³} for each signer

use ethers::prelude::*;
use ethers::providers::{Provider, Http};
use ethers::signers::{LocalWallet, Signer};
use ethers::middleware::SignerMiddleware;
use ethers::types::{Bytes, U256};
use ethers::contract::abigen;
use tiny_keccak::{Keccak, Hasher};
use std::sync::Arc;
use std::process::{Command, Child, Stdio};
use std::time::Duration;

use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use bm_sb::{BMSBUser, BMSBSigner, create_signer_set};
use bm_sb::ark_types::{Affine, Fr, CanonicalSerialize, CanonicalDeserialize, AffineRepr, CurveGroup, Projective, PrimeField, Group, Zero};

// Original verifier ABI
abigen!(
    SnowblindVerifierReal,
    r#"[
        function verify(uint256[] calldata pubKeyXs, uint256[] calldata pubKeyYs, uint256 rBarX, uint256 rBarY, uint256 yBar, uint256 zBar, uint256[] calldata challenges) external view returns (bool valid)
        function verifyWithChallengeComputation(uint256[] calldata pubKeyXs, uint256[] calldata pubKeyYs, uint256 rBarX, uint256 rBarY, uint256 yBar, uint256 zBar, bytes calldata message) external view returns (bool valid)
    ]"#
);

// Optimized verifier ABI
abigen!(
    SnowblindVerifierOptimized,
    r#"[
        function verify(uint256[] calldata pubKeyXs, uint256[] calldata pubKeyYs, uint256 rBarX, uint256 rBarY, uint256 yBar, uint256 zBar, uint256[] calldata challenges, uint256[2] calldata gzWitness, uint256[2] calldata hyWitness, uint256[] calldata pkExpWitnessesX, uint256[] calldata pkExpWitnessesY) external view returns (bool valid)
        function estimateGas(uint256 n) external pure returns (uint256)
        function getGeneratorH() external view returns (uint256, uint256)
    ]"#
);

/// Spawn Anvil and return the process + endpoint
fn spawn_anvil() -> anyhow::Result<(Child, String)> {
    let child = Command::new("anvil")
        .args(["--port", "8549", "--accounts", "1", "--silent"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    
    std::thread::sleep(Duration::from_secs(2));
    Ok((child, "http://127.0.0.1:8549".to_string()))
}

/// Extract bytecode from forge JSON output
fn extract_bytecode(json_str: &str) -> anyhow::Result<Bytes> {
    let v: serde_json::Value = serde_json::from_str(json_str)?;
    let bytecode_str = v["bytecode"]["object"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("No bytecode found"))?;
    
    let hex_str = bytecode_str.strip_prefix("0x").unwrap_or(bytecode_str);
    let bytes = hex::decode(hex_str)?;
    Ok(Bytes::from(bytes))
}

/// Convert ark Fr to U256 (big-endian)
fn fr_to_u256(fr: &Fr) -> U256 {
    let mut bytes = Vec::new();
    fr.serialize_compressed(&mut bytes).unwrap();
    bytes.reverse();
    U256::from_big_endian(&bytes)
}

/// Convert ark Affine point to (U256, U256) coordinates
fn point_to_u256(point: &Affine) -> (U256, U256) {
    let x = point.x().expect("point at infinity");
    let y = point.y().expect("point at infinity");
    
    let mut x_bytes = Vec::new();
    let mut y_bytes = Vec::new();
    x.serialize_compressed(&mut x_bytes).unwrap();
    y.serialize_compressed(&mut y_bytes).unwrap();
    
    x_bytes.reverse();
    y_bytes.reverse();
    
    (U256::from_big_endian(&x_bytes), U256::from_big_endian(&y_bytes))
}

/// Get H = 2*G (secondary generator)
fn get_generator_h() -> Projective {
    Projective::generator().double()
}

/// Convert Fq field element to big-endian bytes
fn fq_to_be_bytes(fq: &ark_secp256k1::Fq) -> [u8; 32] {
    let mut bytes = Vec::new();
    fq.serialize_compressed(&mut bytes).unwrap();
    bytes.reverse(); // Convert to big-endian
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    arr
}

/// Compute per-signer challenge: c̄_i = H_sig(K̄, pk_i, R̄, m)
/// Matches the Solidity implementation
fn compute_challenge_per_signer(
    all_pubkeys: &[Affine],
    pk_i: &Affine,
    r_bar: &Projective,
    msg: &[u8],
) -> Fr {
    // Compute K̄ = Σ pk_j
    let mut k_bar = Projective::zero();
    for pk in all_pubkeys {
        k_bar += pk.into_group();
    }
    let k_bar_affine = k_bar.into_affine();
    let r_bar_affine = r_bar.into_affine();
    
    // keccak256(abi.encodePacked("BM_SB/Sig", kBarX, kBarY, pkX, pkY, rBarX, rBarY, message))
    let mut keccak = Keccak::v256();
    
    keccak.update(b"BM_SB/Sig");
    keccak.update(&fq_to_be_bytes(k_bar_affine.x().unwrap()));
    keccak.update(&fq_to_be_bytes(k_bar_affine.y().unwrap()));
    keccak.update(&fq_to_be_bytes(pk_i.x().unwrap()));
    keccak.update(&fq_to_be_bytes(pk_i.y().unwrap()));
    keccak.update(&fq_to_be_bytes(r_bar_affine.x().unwrap()));
    keccak.update(&fq_to_be_bytes(r_bar_affine.y().unwrap()));
    keccak.update(msg);
    
    let mut result = [0u8; 32];
    keccak.finalize(&mut result);
    Fr::from_be_bytes_mod_order(&result)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    println!("🧪 Snowblind: Original vs Optimized Verifier Comparison\n");
    
    let num_signers: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    
    // ========== Step 1: Run Snowblind protocol ==========
    println!("📝 Step 1: Running Snowblind (BM_SB) protocol...");
    
    let message = b"Test message for Snowblind Optimized E2E";
    
    let (mut signers, pubkeys) = create_signer_set(num_signers);
    println!("   Created {} signers", num_signers);
    
    let mut user = BMSBUser::new(pubkeys.clone(), message.to_vec());
    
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
    
    let signature = user.finalize().map_err(|e| anyhow::anyhow!(e))?;
    let issuance_time = start.elapsed();
    
    println!("   ✅ Protocol complete in {:?}", issuance_time);
    
    // Parse signature: R̄ (33) || ȳ (32) || z̄ (32)
    let r_bar: Projective = CanonicalDeserialize::deserialize_compressed(&signature[0..33])?;
    let r_bar_affine: Affine = r_bar.into_affine();
    let (r_bar_x, r_bar_y) = point_to_u256(&r_bar_affine);
    
    let y_bar: Fr = CanonicalDeserialize::deserialize_compressed(&signature[33..65])?;
    let z_bar: Fr = CanonicalDeserialize::deserialize_compressed(&signature[65..97])?;
    
    let y_bar_u256 = fr_to_u256(&y_bar);
    let z_bar_u256 = fr_to_u256(&z_bar);
    
    // Extract public key coordinates
    let mut pk_xs: Vec<U256> = Vec::new();
    let mut pk_ys: Vec<U256> = Vec::new();
    for pk in &pubkeys {
        let (x, y) = point_to_u256(pk);
        pk_xs.push(x);
        pk_ys.push(y);
    }
    
    // ========== Compute witness points for optimized verifier ==========
    println!("\n🔢 Computing witness points for optimized verifier...");
    
    let g = Projective::generator();
    let h = get_generator_h();
    
    // Witness 1: g^z̄
    let gz = g * z_bar;
    let gz_affine = gz.into_affine();
    let (gz_x, gz_y) = point_to_u256(&gz_affine);
    
    // Witness 2: h^ȳ
    let hy = h * y_bar;
    let hy_affine = hy.into_affine();
    let (hy_x, hy_y) = point_to_u256(&hy_affine);
    
    // Compute ȳ³
    let y_bar_cubed = y_bar * y_bar * y_bar;
    
    // Compute per-signer challenges and witnesses
    let mut challenges: Vec<U256> = Vec::new();
    let mut pk_exp_witnesses_x: Vec<U256> = Vec::new();
    let mut pk_exp_witnesses_y: Vec<U256> = Vec::new();
    
    for pk in &pubkeys {
        // c̄_i = H_sig(K̄, pk_i, R̄, m)
        let c_bar_i = compute_challenge_per_signer(&pubkeys, pk, &r_bar, message);
        challenges.push(fr_to_u256(&c_bar_i));
        
        // exponent = c̄_i + ȳ³
        let exponent = c_bar_i + y_bar_cubed;
        
        // witness = pk_i^exponent
        let pk_exp = pk.into_group() * exponent;
        let pk_exp_affine = pk_exp.into_affine();
        let (pk_exp_x, pk_exp_y) = point_to_u256(&pk_exp_affine);
        pk_exp_witnesses_x.push(pk_exp_x);
        pk_exp_witnesses_y.push(pk_exp_y);
    }
    
    println!("   g^z̄  = (0x{:064x}, ...)", gz_x);
    println!("   h^ȳ  = (0x{:064x}, ...)", hy_x);
    println!("   Computed {} pk^exp witnesses", pubkeys.len());
    
    // ========== Step 2: Start Anvil and deploy contracts ==========
    println!("\n🔧 Step 2: Starting Anvil and deploying contracts...");
    
    let (mut anvil_process, endpoint) = spawn_anvil()?;
    println!("   Anvil running at {}", endpoint);
    
    let provider = Provider::<Http>::try_from(&endpoint)?
        .interval(Duration::from_millis(100));
    
    let private_key = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    let wallet: LocalWallet = private_key.parse::<LocalWallet>()?
        .with_chain_id(31337u64);
    
    let client = Arc::new(SignerMiddleware::new(provider.clone(), wallet));
    
    // Get workspace root for contract paths
    let workspace_root = std::env::current_dir()?
        .to_string_lossy()
        .to_string();
    
    // Deploy original verifier
    let original_path = format!("{}/contracts/out/SnowblindVerifierReal.sol/SnowblindVerifierReal.json", workspace_root);
    let original_json = std::fs::read_to_string(&original_path)
        .map_err(|e| anyhow::anyhow!("Failed to read contract at {}: {}", original_path, e))?;
    let original_bytecode = extract_bytecode(&original_json)?;
    
    let deploy_tx = TransactionRequest::new().data(original_bytecode);
    let pending = client.send_transaction(deploy_tx, None).await?;
    let deploy_receipt = pending.await?.ok_or_else(|| anyhow::anyhow!("No deploy receipt"))?;
    let original_addr = deploy_receipt.contract_address.unwrap();
    let original_deploy_gas = deploy_receipt.gas_used.unwrap_or_default();
    println!("   ✅ Original verifier deployed: {:?} ({} gas)", original_addr, original_deploy_gas);
    
    // Deploy optimized verifier
    let optimized_path = format!("{}/contracts/out/SnowblindVerifierOptimized.sol/SnowblindVerifierOptimized.json", workspace_root);
    let optimized_json = std::fs::read_to_string(&optimized_path)
        .map_err(|e| anyhow::anyhow!("Failed to read contract at {}: {}", optimized_path, e))?;
    let optimized_bytecode = extract_bytecode(&optimized_json)?;
    
    let deploy_tx = TransactionRequest::new().data(optimized_bytecode);
    let pending = client.send_transaction(deploy_tx, None).await?;
    let deploy_receipt = pending.await?.ok_or_else(|| anyhow::anyhow!("No deploy receipt"))?;
    let optimized_addr = deploy_receipt.contract_address.unwrap();
    let optimized_deploy_gas = deploy_receipt.gas_used.unwrap_or_default();
    println!("   ✅ Optimized verifier deployed: {:?} ({} gas)", optimized_addr, optimized_deploy_gas);
    
    // ========== Step 3: Verify with original contract ==========
    println!("\n🔍 Step 3: Verifying with ORIGINAL contract...");
    
    let original_contract = SnowblindVerifierReal::new(original_addr, client.clone());
    
    let result = original_contract.verify(
        pk_xs.clone(),
        pk_ys.clone(),
        r_bar_x,
        r_bar_y,
        y_bar_u256,
        z_bar_u256,
        challenges.clone(),
    ).call().await;
    println!("   Static call result: {:?}", result);
    
    let call = original_contract.verify(
        pk_xs.clone(),
        pk_ys.clone(),
        r_bar_x,
        r_bar_y,
        y_bar_u256,
        z_bar_u256,
        challenges.clone(),
    );
    let pending = call.send().await?;
    let receipt = pending.await?.ok_or_else(|| anyhow::anyhow!("No receipt"))?;
    let original_gas = receipt.gas_used.unwrap_or_default().as_u64();
    println!("   Gas used: {} ⬅️ Original (pure Solidity EC ops)", original_gas);
    
    // ========== Step 4: Verify with optimized contract ==========
    println!("\n🔍 Step 4: Verifying with OPTIMIZED contract (ecrecover)...");
    
    let optimized_contract = SnowblindVerifierOptimized::new(optimized_addr, client.clone());
    
    let result = optimized_contract.verify(
        pk_xs.clone(),
        pk_ys.clone(),
        r_bar_x,
        r_bar_y,
        y_bar_u256,
        z_bar_u256,
        challenges.clone(),
        [gz_x, gz_y],
        [hy_x, hy_y],
        pk_exp_witnesses_x.clone(),
        pk_exp_witnesses_y.clone(),
    ).call().await;
    println!("   Static call result: {:?}", result);
    
    let call = optimized_contract.verify(
        pk_xs.clone(),
        pk_ys.clone(),
        r_bar_x,
        r_bar_y,
        y_bar_u256,
        z_bar_u256,
        challenges.clone(),
        [gz_x, gz_y],
        [hy_x, hy_y],
        pk_exp_witnesses_x.clone(),
        pk_exp_witnesses_y.clone(),
    );
    let pending = call.send().await?;
    let receipt = pending.await?.ok_or_else(|| anyhow::anyhow!("No receipt"))?;
    let optimized_gas = receipt.gas_used.unwrap_or_default().as_u64();
    println!("   Gas used: {} ⬅️ Optimized (ecrecover trick)", optimized_gas);
    
    // ========== Summary ==========
    let savings = if original_gas > optimized_gas {
        ((original_gas - optimized_gas) as f64 / original_gas as f64 * 100.0) as u64
    } else { 0 };
    
    println!("\n📊 COMPARISON RESULTS:");
    println!("   ════════════════════════════════════════════════════════");
    println!("   Scheme:              Snowblind (BM_SB)");
    println!("   Signers:             {}", num_signers);
    println!("   Issuance time:       {:?}", issuance_time);
    println!("   ────────────────────────────────────────────────────────");
    println!("   Original Verifier:");
    println!("     Deploy gas:        {}", original_deploy_gas);
    println!("     Verify gas:        {}", original_gas);
    println!("   ────────────────────────────────────────────────────────");
    println!("   Optimized Verifier (ecrecover):");
    println!("     Deploy gas:        {}", optimized_deploy_gas);
    println!("     Verify gas:        {}", optimized_gas);
    println!("   ────────────────────────────────────────────────────────");
    println!("   🚀 Gas Savings:      {}% ({} -> {} gas)", savings, original_gas, optimized_gas);
    println!("   ════════════════════════════════════════════════════════\n");
    
    // Cleanup
    let _ = anvil_process.kill();
    
    Ok(())
}
