//! End-to-end gas benchmark for Snowblind (BM_SB) verification
//!
//! Verification equation: g^z̄ · h^ȳ = R̄ · Π(pk_i^{c̄_i + ȳ³})
//!
//! Uses ecrecover precompile for EC scalar multiplication verification.
//! Complexity: O(n) for n signers (no key aggregation)

use ethers::prelude::*;
use ethers::providers::{Provider, Http};
use ethers::signers::{LocalWallet, Signer};
use ethers::middleware::SignerMiddleware;
use ethers::types::{Bytes, U256};
use ethers::contract::abigen;
use sha2::{Sha256, Digest};
use std::sync::Arc;
use std::process::{Command, Child, Stdio};
use std::time::{Duration, Instant};

use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
use bm_sb::{BMSBUser, create_signer_set, verify_bmsb_signature};
use bm_sb::ark_types::{Affine, Fr, CanonicalSerialize, CanonicalDeserialize, AffineRepr, CurveGroup, Projective, PrimeField, PrimeGroup, Zero};

// Verifier ABI
abigen!(
    SnowblindVerifier,
    r#"[
        function verify(uint256[] calldata pubKeyXs, uint256[] calldata pubKeyYs, uint256 rBarX, uint256 rBarY, uint256 yBar, uint256 zBar, bytes calldata message, uint256[2] calldata gzWitness, uint256[2] calldata hyWitness, uint256[] calldata pkExpWitnessesX, uint256[] calldata pkExpWitnessesY) external view returns (bool valid)
    ]"#
);

/// Spawn Anvil with high gas limit
fn spawn_anvil() -> anyhow::Result<(Child, String)> {
    let child = Command::new("anvil")
        .args(["--port", "8549", "--accounts", "1", "--silent"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    
    std::thread::sleep(Duration::from_secs(2));
    Ok((child, "http://127.0.0.1:8549".to_string()))
}

fn extract_bytecode(json_str: &str) -> anyhow::Result<Bytes> {
    let v: serde_json::Value = serde_json::from_str(json_str)?;
    let bytecode_str = v["bytecode"]["object"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("No bytecode found"))?;
    let hex_str = bytecode_str.strip_prefix("0x").unwrap_or(bytecode_str);
    Ok(Bytes::from(hex::decode(hex_str)?))
}

fn fr_to_u256(fr: &Fr) -> U256 {
    let mut bytes = Vec::new();
    fr.serialize_compressed(&mut bytes).unwrap();
    bytes.reverse();
    U256::from_big_endian(&bytes)
}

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

fn fq_to_be_bytes(fq: &ark_secp256k1::Fq) -> [u8; 32] {
    let mut bytes = Vec::new();
    fq.serialize_compressed(&mut bytes).unwrap();
    bytes.reverse();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    arr
}

/// Get the domain separator: SHA256("DOMAIN_BM_SB")
/// Matches Python: self.domain = self.hash(b"DOMAIN_BM_SB")
fn get_domain_separator() -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"DOMAIN_BM_SB");
    hasher.finalize().into()
}

/// Compute per-signer challenge matching Python and Solidity
/// H_sig(pks, pk_i, m, R_bar) = SHA256(domain || pks || pk_i || m || R_bar) mod N
fn compute_challenge(all_pubkeys: &[Affine], pk_i: &Affine, r_bar: &Projective, msg: &[u8]) -> Fr {
    let domain = get_domain_separator();
    let r_bar_affine = r_bar.into_affine();
    
    let mut hasher = Sha256::new();
    
    // Domain separator (32 bytes - hash of "DOMAIN_BM_SB")
    hasher.update(&domain);
    
    // All public keys (full list, not aggregate)
    for pk in all_pubkeys {
        hasher.update(&fq_to_be_bytes(&pk.x().unwrap()));
        hasher.update(&fq_to_be_bytes(&pk.y().unwrap()));
    }
    
    // pk_i coordinates
    hasher.update(&fq_to_be_bytes(&pk_i.x().unwrap()));
    hasher.update(&fq_to_be_bytes(&pk_i.y().unwrap()));
    
    // Message
    hasher.update(msg);
    
    // R̄ coordinates
    hasher.update(&fq_to_be_bytes(&r_bar_affine.x().unwrap()));
    hasher.update(&fq_to_be_bytes(&r_bar_affine.y().unwrap()));
    
    let result: [u8; 32] = hasher.finalize().into();
    Fr::from_be_bytes_mod_order(&result)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let num_signers: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    
    let trials: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    
    println!("=== BM_SB (Snowblind) Benchmark ===\n");
    println!("Configuration: {} signers, {} trials", num_signers, trials);
    
    let mut total_issuance = Duration::new(0, 0);
    let mut total_verify = Duration::new(0, 0);
    
    let mut last_signature: Option<Vec<u8>> = None;
    let mut last_pubkeys: Option<Vec<Affine>> = None;
    let message = b"Snowblind benchmark message";
    
    for trial in 0..trials {
        if trials > 1 { println!("\nTrial {}/{}", trial + 1, trials); }
        
        // ========== Run protocol (Issuance) ==========
        let (mut signers, pubkeys) = create_signer_set(num_signers);
        let mut user = BMSBUser::new(pubkeys.clone(), message.to_vec());
        
        let mut responses: Vec<ProtocolMessage> = Vec::new();
        let issuance_start = Instant::now();
        
        loop {
            let user_msg = user.next_step(&responses).map_err(|e| anyhow::anyhow!(e))?;
            if user_msg.is_none() { break; }
            let request = user_msg.unwrap();
            
            responses.clear();
            for signer in signers.iter_mut() {
                responses.push(signer.handle_step(&request).map_err(|e| anyhow::anyhow!(e))?);
            }
        }
        
        let signature = user.finalize().map_err(|e| anyhow::anyhow!(e))?;
        let issuance_time = issuance_start.elapsed();
        total_issuance += issuance_time;
        
        // ========== Off-chain Verification ==========
        // Parse signature: R̄ (33) || ȳ (32) || z̄ (32)
        let r_bar: Projective = CanonicalDeserialize::deserialize_compressed(&signature[0..33])?;
        let y_bar: Fr = CanonicalDeserialize::deserialize_compressed(&signature[33..65])?;
        let z_bar: Fr = CanonicalDeserialize::deserialize_compressed(&signature[65..97])?;
        
        let verify_start = Instant::now();
        let valid = verify_bmsb_signature(&pubkeys, &y_bar, &r_bar, &z_bar, message);
        let verify_time = verify_start.elapsed();
        total_verify += verify_time;
        
        assert!(valid, "Signature verification failed!");
        
        last_signature = Some(signature);
        last_pubkeys = Some(pubkeys);
    }
    
    // ========== Print Timing Results ==========
    println!("\n📊 TIMING RESULTS (Snowblind/BM_SB) - Average over {} trials:", trials);
    println!("   ============================================");
    println!("   Issuance Time (Total):     {:?}", total_issuance / trials as u32);
    println!("   Verification Time (off-chain): {:?}", total_verify / trials as u32);
    
    // ========== On-chain verification (once, using last signature) ==========
    let signature = last_signature.unwrap();
    let pubkeys = last_pubkeys.unwrap();
    
    let r_bar: Projective = CanonicalDeserialize::deserialize_compressed(&signature[0..33])?;
    let y_bar: Fr = CanonicalDeserialize::deserialize_compressed(&signature[33..65])?;
    let z_bar: Fr = CanonicalDeserialize::deserialize_compressed(&signature[65..97])?;
    
    let r_bar_affine = r_bar.into_affine();
    let (r_bar_x, r_bar_y) = point_to_u256(&r_bar_affine);
    
    // Public keys
    let mut pk_xs: Vec<U256> = Vec::new();
    let mut pk_ys: Vec<U256> = Vec::new();
    for pk in &pubkeys {
        let (x, y) = point_to_u256(pk);
        pk_xs.push(x);
        pk_ys.push(y);
    }
    
    // Compute witnesses for ecMul verification
    let g = Projective::generator();
    let h = g * Fr::from(2u64);  // H = 2G
    
    let gz = g * z_bar;
    let hy = h * y_bar;
    let (gz_x, gz_y) = point_to_u256(&gz.into_affine());
    let (hy_x, hy_y) = point_to_u256(&hy.into_affine());
    
    let y_bar_cubed = y_bar * y_bar * y_bar;
    let mut pk_exp_x: Vec<U256> = Vec::new();
    let mut pk_exp_y: Vec<U256> = Vec::new();
    
    for pk in &pubkeys {
        let c_i = compute_challenge(&pubkeys, pk, &r_bar, message);
        let exp = c_i + y_bar_cubed;
        let pk_exp = pk.into_group() * exp;
        let (x, y) = point_to_u256(&pk_exp.into_affine());
        pk_exp_x.push(x);
        pk_exp_y.push(y);
    }
    
    // ========== Deploy and verify ==========
    println!("\n📋 ON-CHAIN VERIFICATION:");
    let (mut anvil, endpoint) = spawn_anvil()?;
    
    let provider = Provider::<Http>::try_from(&endpoint)?
        .interval(Duration::from_millis(100));
    let wallet: LocalWallet = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
        .parse::<LocalWallet>()?
        .with_chain_id(31337u64);
    let client = Arc::new(SignerMiddleware::new(provider, wallet));
    
    // Deploy
    let contract_path = format!("{}/contracts/out/SnowblindVerifier.sol/SnowblindVerifier.json",
        std::env::current_dir()?.to_string_lossy());
    
    let contract_json = std::fs::read_to_string(&contract_path)
        .map_err(|e| anyhow::anyhow!(
            "Failed to read contract at {}\nError: {}\nPlease run: cd contracts && forge build",
            contract_path, e
        ))?;
    
    let bytecode = extract_bytecode(&contract_json)?;
    
    let deploy_tx = TransactionRequest::new().data(bytecode).gas(30_000_000u64);
    let receipt = client.send_transaction(deploy_tx, None).await?.await?.unwrap();
    let contract_addr = receipt.contract_address.unwrap();
    let deploy_gas = receipt.gas_used.unwrap_or_default().as_u64();
    println!("   Deploy gas: {}", deploy_gas);
    
    // Verify
    let contract = SnowblindVerifier::new(contract_addr, client.clone());
    let message_bytes = Bytes::from(message.to_vec());
    
    let call = contract.verify(
        pk_xs, pk_ys,
        r_bar_x, r_bar_y,
        fr_to_u256(&y_bar), fr_to_u256(&z_bar),
        message_bytes,
        [gz_x, gz_y],
        [hy_x, hy_y],
        pk_exp_x, pk_exp_y,
    );
    
    let receipt = call.send().await?.await?.ok_or_else(|| anyhow::anyhow!("No receipt"))?;
    let verify_gas = receipt.gas_used.unwrap_or_default().as_u64();
    println!("   Verify gas: {} (O(n) complexity)", verify_gas);
    
    // Structured output for parsing by gas_benchmark
    let issuance_ms = (total_issuance / trials as u32).as_millis();
    let verify_us = (total_verify / trials as u32).as_micros();
    println!("\nTIME|snowblind|{}|issuance_ms|{}|verify_us|{}|gas_optimized|{}", 
             num_signers, issuance_ms, verify_us, verify_gas);
    
    println!("\n✅ Snowblind (BM_SB) benchmark complete!");
    
    let _ = anvil.kill();
    Ok(())
}
