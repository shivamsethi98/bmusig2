//! End-to-end test for BMuSig2 (Spartan) with gas-optimized ecrecover verifier
//!
//! This test compares:
//! 1. Original BMuSig2SpartanVerifier (~1M gas)
//! 2. Optimized BMuSig2SpartanVerifierOptimized (~20K gas) using ecrecover trick
//!
//! The optimized verifier requires witness points computed off-chain:
//! - (sG_x, sG_y): s' * G
//! - (cX_x, cX_y): c' * X_agg
//!
//! These are verified on-chain via ecrecover (~3K gas each) instead of 
//! computing full EC multiplications (~300K gas each).

use ethers::prelude::*;
use ethers::providers::{Provider, Http};
use ethers::signers::{LocalWallet, Signer};
use ethers::middleware::SignerMiddleware;
use ethers::types::{Bytes, U256};
use ethers::contract::abigen;
use sha2::{Sha256, Digest};
use std::sync::Arc;
use std::process::{Command, Child, Stdio};
use std::time::Duration;

use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use bmusig_spartan::{BMuSig2Signer, BMuSig2User, init_circuit, is_initialized, compute_msg_hash};
use bmusig_spartan::ark_types::{
    Fr, Affine, Projective, Fq,
    CanonicalSerialize, CanonicalDeserialize,
    AffineRepr, CurveGroup,
    PrimeField, UniformRand, Zero
};
use rand::rngs::OsRng;

// Original verifier ABI
abigen!(
    BMuSig2SpartanVerifier,
    r#"[
        function verify(uint256 xAggX, uint256 xAggY, uint256 rPrimeX, uint256 rPrimeY, uint256 sPrime, uint256 msgHash) external pure returns (bool valid)
        function verifyWithCircuitGenerator(uint256 xAggX, uint256 xAggY, uint256 rPrimeX, uint256 rPrimeY, uint256 sPrime, uint256 msgHash) external pure returns (bool valid)
        function computeCircuitChallenge(uint256 rPrimeX, uint256 xAggX, uint256 msgHash) external pure returns (uint256 challenge)
    ]"#
);

// Optimized verifier ABI (with witness inputs)
abigen!(
    BMuSig2SpartanVerifierOptimized,
    r#"[
        function verify(uint256 xAggX, uint256 xAggY, uint256 rPrimeX, uint256 rPrimeY, uint256 sPrime, uint256 msgHash, uint256 sGx, uint256 sGy, uint256 cXx, uint256 cXy) external pure returns (bool valid)
        function verifyWithCircuitGenerator(uint256 xAggX, uint256 xAggY, uint256 rPrimeX, uint256 rPrimeY, uint256 sPrime, uint256 msgHash, uint256 sGx, uint256 sGy, uint256 cXx, uint256 cXy) external pure returns (bool valid)
        function computeCircuitChallenge(uint256 rPrimeX, uint256 xAggX, uint256 msgHash) external pure returns (uint256 challenge)
        function estimateGas() external pure returns (uint256)
    ]"#
);

/// Get the circuit generator point (must match the protocol)
fn circuit_generator() -> Projective {
    use num_bigint::BigUint;
    use num_traits::Num;
    
    const CIRCUIT_GX: &str = "65485170049033141755572552932091555440395722142984193594072873483228125624049";
    const CIRCUIT_GY: &str = "73163377763031141032501259779738441094247887834941211187427503803434828368457";
    
    let gx_int = BigUint::from_str_radix(CIRCUIT_GX, 10).unwrap();
    let gy_int = BigUint::from_str_radix(CIRCUIT_GY, 10).unwrap();
    
    let gx_bytes = gx_int.to_bytes_le();
    let gy_bytes = gy_int.to_bytes_le();
    
    let mut gx_arr = [0u8; 32];
    let mut gy_arr = [0u8; 32];
    gx_arr[..gx_bytes.len().min(32)].copy_from_slice(&gx_bytes[..gx_bytes.len().min(32)]);
    gy_arr[..gy_bytes.len().min(32)].copy_from_slice(&gy_bytes[..gy_bytes.len().min(32)]);
    
    let gx = Fq::from_le_bytes_mod_order(&gx_arr);
    let gy = Fq::from_le_bytes_mod_order(&gy_arr);
    
    Affine::new(gx, gy).into()
}

/// Spawn Anvil and return the process + endpoint
fn spawn_anvil() -> anyhow::Result<(Child, String)> {
    let child = Command::new("anvil")
        .args(["--port", "8548", "--accounts", "1", "--silent"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    
    std::thread::sleep(Duration::from_secs(2));
    Ok((child, "http://127.0.0.1:8548".to_string()))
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

/// Compute key aggregation coefficient: a_i = H_agg(L, X_i)
fn compute_key_agg_coef(all_keys: &[Affine], key_i: &Affine) -> Fr {
    fn ark_to_bytes<T: CanonicalSerialize>(val: &T) -> Vec<u8> {
        let mut buf = Vec::new();
        val.serialize_compressed(&mut buf).unwrap();
        buf
    }
    
    let mut hasher = Sha256::new();
    hasher.update(b"BMuSig2/KeyAgg");
    for key in all_keys {
        hasher.update(&ark_to_bytes(key));
    }
    hasher.update(b"||");
    hasher.update(&ark_to_bytes(key_i));
    
    let result = hasher.finalize();
    Fr::from_be_bytes_mod_order(&result)
}

/// Compute aggregated public key: X_agg = Σ a_i * X_i
fn compute_agg_pubkey(pubkeys: &[Affine]) -> Projective {
    let mut agg = Projective::zero();
    for pk in pubkeys {
        let a_i = compute_key_agg_coef(pubkeys, pk);
        agg += pk.into_group() * a_i;
    }
    agg
}

/// Create signers with random keys
fn create_signer_set(num_signers: usize) -> (Vec<BMuSig2Signer>, Vec<Affine>) {
    let mut rng = OsRng;
    let g = circuit_generator();
    
    let sks: Vec<Fr> = (0..num_signers)
        .map(|_| Fr::rand(&mut rng))
        .collect();
    
    let pks: Vec<Affine> = sks.iter()
        .map(|sk| (g * sk).into_affine())
        .collect();
    
    let mut signers: Vec<BMuSig2Signer> = sks.iter()
        .map(|sk| BMuSig2Signer::new(*sk))
        .collect();
    
    for signer in &mut signers {
        signer.set_key_agg_coef(&pks);
    }
    
    (signers, pks)
}

/// Compute circuit-compatible challenge (matches Solidity computeCircuitChallenge)
fn compute_circuit_challenge(r_prime_x: &Fq, x_agg_x: &Fq, msg_hash: &[u8; 32]) -> Fr {
    use sha2::{Sha256, Digest};
    
    // Convert Fq to bytes (little-endian)
    fn fq_to_le_bytes(f: &Fq) -> [u8; 32] {
        let mut bytes = Vec::new();
        f.serialize_compressed(&mut bytes).unwrap();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        arr
    }
    
    // Reverse bits within a byte (Circom Num2Bits encoding)
    fn reverse_bits(b: u8) -> u8 {
        let mut result = 0u8;
        for i in 0..8 {
            if (b >> i) & 1 == 1 {
                result |= 1 << (7 - i);
            }
        }
        result
    }
    
    // Encode value in Circom style
    fn encode_circom_style(value: &[u8; 32]) -> [u8; 32] {
        let mut encoded = [0u8; 32];
        for i in 0..32 {
            encoded[i] = reverse_bits(value[i]);
        }
        encoded
    }
    
    // Decode SHA256 output using Bits2Num logic
    fn decode_circom_style(hash: &[u8; 32]) -> [u8; 32] {
        let mut result = [0u8; 32];
        for byte_idx in 0..32 {
            let b = hash[byte_idx];
            for bit_in_byte in 0..8 {
                let global_bit = byte_idx * 8 + bit_in_byte;
                let bit_value = (b >> (7 - bit_in_byte)) & 1;
                if bit_value == 1 {
                    let result_byte_idx = global_bit / 8;
                    let result_bit_idx = global_bit % 8;
                    result[result_byte_idx] |= 1 << result_bit_idx;
                }
            }
        }
        result
    }
    
    let r_bytes = fq_to_le_bytes(r_prime_x);
    let x_bytes = fq_to_le_bytes(x_agg_x);
    
    // Build preimage
    let mut preimage = [0u8; 96];
    preimage[0..32].copy_from_slice(&encode_circom_style(&r_bytes));
    preimage[32..64].copy_from_slice(&encode_circom_style(&x_bytes));
    preimage[64..96].copy_from_slice(&encode_circom_style(msg_hash));
    
    // SHA256
    let mut hasher = Sha256::new();
    hasher.update(&preimage);
    let hash_result: [u8; 32] = hasher.finalize().into();
    
    // Decode and convert to Fr
    let decoded = decode_circom_style(&hash_result);
    Fr::from_le_bytes_mod_order(&decoded)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    println!("🧪 BMuSig2 Spartan: Original vs Optimized Verifier Comparison\n");
    
    let num_signers: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    
    let workspace_root = std::env::current_dir()?
        .to_string_lossy()
        .to_string();
    
    // ========== Step 0: Initialize Spartan circuit ==========
    println!("⚡ Step 0: Initializing Spartan circuit...");
    let init_start = std::time::Instant::now();
    
    if !is_initialized() {
        init_circuit(&workspace_root).map_err(|e| anyhow::anyhow!("Circuit init failed: {}", e))?;
    }
    let init_time = init_start.elapsed();
    println!("   Circuit initialized in {:?}", init_time);
    
    // ========== Step 1: Run BMuSig2 protocol ==========
    println!("\n📝 Step 1: Running BMuSig2 (Spartan) protocol...");
    
    let message = b"Test message for BMuSig2 Optimized E2E";
    
    let (mut signers, pubkeys) = create_signer_set(num_signers);
    println!("   Created {} signers", num_signers);
    
    let x_agg = compute_agg_pubkey(&pubkeys);
    let x_agg_affine = x_agg.into_affine();
    let (x_agg_x, x_agg_y) = point_to_u256(&x_agg_affine);
    
    let mut user = BMuSig2User::with_workspace(pubkeys.clone(), message.to_vec(), workspace_root.clone());
    
    let mut responses: Vec<ProtocolMessage> = Vec::new();
    let start = std::time::Instant::now();
    
    // Protocol steps
    let user_msg = user.next_step(&responses).map_err(|e| anyhow::anyhow!(e))?;
    let init_msg = user_msg.ok_or_else(|| anyhow::anyhow!("Expected Init message"))?;
    
    responses.clear();
    for signer in signers.iter_mut() {
        let response = signer.handle_step(&init_msg).map_err(|e| anyhow::anyhow!(e))?;
        responses.push(response);
    }
    
    println!("   Generating Spartan NIZK proof...");
    let proof_start = std::time::Instant::now();
    let user_msg = user.next_step(&responses).map_err(|e| anyhow::anyhow!(e))?;
    let challenge_msg = user_msg.ok_or_else(|| anyhow::anyhow!("Expected challenge message"))?;
    let proof_time = proof_start.elapsed();
    println!("   ⚡ Proof generation: {:?}", proof_time);
    
    responses.clear();
    for signer in signers.iter_mut() {
        let response = signer.handle_step(&challenge_msg).map_err(|e| anyhow::anyhow!(e))?;
        responses.push(response);
    }
    
    let _ = user.next_step(&responses).map_err(|e| anyhow::anyhow!(e))?;
    let signature = user.finalize().map_err(|e| anyhow::anyhow!(e))?;
    let issuance_time = start.elapsed();
    
    println!("   ✅ Protocol complete in {:?}", issuance_time);
    
    // Parse signature
    let r_prime: Projective = CanonicalDeserialize::deserialize_compressed(&signature[0..33])?;
    let r_prime_affine: Affine = r_prime.into_affine();
    let (r_x, r_y) = point_to_u256(&r_prime_affine);
    
    let s_prime: Fr = CanonicalDeserialize::deserialize_compressed(&signature[33..65])?;
    let s_u256 = fr_to_u256(&s_prime);
    
    // ========== Compute witness points for optimized verifier ==========
    println!("\n🔢 Computing witness points for optimized verifier...");
    
    // Get msg_hash
    let msg_hash = compute_msg_hash(message);
    let msg_hash_u256 = U256::from_little_endian(&msg_hash);
    
    // Compute challenge c' using circuit-compatible method
    let r_prime_x_fq = r_prime_affine.x().unwrap();
    let x_agg_x_fq = x_agg_affine.x().unwrap();
    let c_prime = compute_circuit_challenge(&r_prime_x_fq, &x_agg_x_fq, &msg_hash);
    
    // Compute witness: s' * G (using circuit generator)
    let g = circuit_generator();
    let s_g = g * s_prime;
    let s_g_affine = s_g.into_affine();
    let (sg_x, sg_y) = point_to_u256(&s_g_affine);
    
    // Compute witness: c' * X_agg
    let c_x_agg = x_agg * c_prime;
    let c_x_agg_affine = c_x_agg.into_affine();
    let (cx_x, cx_y) = point_to_u256(&c_x_agg_affine);
    
    println!("   s'*G    = (0x{:064x}, ...)", sg_x);
    println!("   c'*X    = (0x{:064x}, ...)", cx_x);
    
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
    
    // Deploy original verifier
    let original_path = format!("{}/contracts/out/BMuSig2SpartanVerifier.sol/BMuSig2SpartanVerifier.json", workspace_root);
    let original_json = std::fs::read_to_string(&original_path)?;
    let original_bytecode = extract_bytecode(&original_json)?;
    
    let deploy_tx = TransactionRequest::new().data(original_bytecode);
    let pending = client.send_transaction(deploy_tx, None).await?;
    let deploy_receipt = pending.await?.ok_or_else(|| anyhow::anyhow!("No deploy receipt"))?;
    let original_addr = deploy_receipt.contract_address.unwrap();
    let original_deploy_gas = deploy_receipt.gas_used.unwrap_or_default();
    println!("   ✅ Original verifier deployed: {:?} ({} gas)", original_addr, original_deploy_gas);
    
    // Deploy optimized verifier
    let optimized_path = format!("{}/contracts/out/BMuSig2SpartanVerifierOptimized.sol/BMuSig2SpartanVerifierOptimized.json", workspace_root);
    let optimized_json = std::fs::read_to_string(&optimized_path)?;
    let optimized_bytecode = extract_bytecode(&optimized_json)?;
    
    let deploy_tx = TransactionRequest::new().data(optimized_bytecode);
    let pending = client.send_transaction(deploy_tx, None).await?;
    let deploy_receipt = pending.await?.ok_or_else(|| anyhow::anyhow!("No deploy receipt"))?;
    let optimized_addr = deploy_receipt.contract_address.unwrap();
    let optimized_deploy_gas = deploy_receipt.gas_used.unwrap_or_default();
    println!("   ✅ Optimized verifier deployed: {:?} ({} gas)", optimized_addr, optimized_deploy_gas);
    
    // ========== Step 3: Verify with original contract ==========
    println!("\n🔍 Step 3: Verifying with ORIGINAL contract...");
    
    let original_contract = BMuSig2SpartanVerifier::new(original_addr, client.clone());
    
    let result = original_contract.verify_with_circuit_generator(
        x_agg_x, x_agg_y,
        r_x, r_y,
        s_u256,
        msg_hash_u256,
    ).call().await;
    println!("   Static call result: {:?}", result);
    
    let call = original_contract.verify_with_circuit_generator(
        x_agg_x, x_agg_y,
        r_x, r_y,
        s_u256,
        msg_hash_u256,
    );
    let pending = call.send().await?;
    let receipt = pending.await?.ok_or_else(|| anyhow::anyhow!("No receipt"))?;
    let original_gas = receipt.gas_used.unwrap_or_default().as_u64();
    println!("   Gas used: {} ⬅️ Original (pure Solidity EC ops)", original_gas);
    
    // ========== Step 4: Verify with optimized contract ==========
    println!("\n🔍 Step 4: Verifying with OPTIMIZED contract (ecrecover)...");
    
    let optimized_contract = BMuSig2SpartanVerifierOptimized::new(optimized_addr, client.clone());
    
    let result = optimized_contract.verify_with_circuit_generator(
        x_agg_x, x_agg_y,
        r_x, r_y,
        s_u256,
        msg_hash_u256,
        sg_x, sg_y,
        cx_x, cx_y,
    ).call().await;
    println!("   Static call result: {:?}", result);
    
    let call = optimized_contract.verify_with_circuit_generator(
        x_agg_x, x_agg_y,
        r_x, r_y,
        s_u256,
        msg_hash_u256,
        sg_x, sg_y,
        cx_x, cx_y,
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
    println!("   Scheme:              BMuSig2 (Spartan NIZK)");
    println!("   Signers:             {}", num_signers);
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
