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
use bmusig_spartan::{BMuSig2Signer, BMuSig2User, compute_msg_hash};
// Use ONLY bmusig_spartan's ark types to avoid version conflicts
use bmusig_spartan::ark_types::{
    Fr, Affine, Projective, Fq,
    CanonicalSerialize, CanonicalDeserialize,
    AffineRepr, CurveGroup,
    PrimeField, UniformRand, Zero
};
use rand::rngs::OsRng;


abigen!(
    BMuSig2SpartanVerifierOptimized,
    r#"[
        function verify(uint256 xAggX, uint256 xAggY, uint256 rPrimeX, uint256 rPrimeY, uint256 sPrime, uint256 msgHash, uint256 sGx, uint256 sGy, uint256 cXx, uint256 cXy) external pure returns (bool valid)
        function verifyWithCircuitGenerator(uint256 xAggX, uint256 xAggY, uint256 rPrimeX, uint256 rPrimeY, uint256 sPrime, uint256 msgHash, uint256 sGx, uint256 sGy, uint256 cXx, uint256 cXy) external pure returns (bool valid)
        function computeChallenge(uint256 rPrimeX, uint256 xAggX, uint256 msgHash) external pure returns (uint256 challenge)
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
        .args(["--port", "8547", "--accounts", "1", "--silent"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    
    // Wait for anvil to start
    std::thread::sleep(Duration::from_secs(2));
    
    Ok((child, "http://127.0.0.1:8547".to_string()))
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

/// Compute Circom-compatible challenge: c' = SHA256(R'.x || X.x || msgHash) mod N
/// This matches the contract's computeChallenge with Circom-style bit encoding
fn compute_challenge(r_prime: &Affine, x_agg: &Affine, msg_hash: &[u8; 32]) -> Fr {
    let r_x = r_prime.x().expect("R' at infinity");
    let x_x = x_agg.x().expect("X_agg at infinity");
    
    // Convert field elements to little-endian bytes
    let mut r_x_bytes = [0u8; 32];
    let mut x_x_bytes = [0u8; 32];
    
    let mut r_buf = Vec::new();
    let mut x_buf = Vec::new();
    r_x.serialize_compressed(&mut r_buf).unwrap();
    x_x.serialize_compressed(&mut x_buf).unwrap();
    
    r_x_bytes[..r_buf.len()].copy_from_slice(&r_buf);
    x_x_bytes[..x_buf.len()].copy_from_slice(&x_buf);
    
    // Reverse bits within each byte (Circom-style encoding)
    fn reverse_bits(b: u8) -> u8 {
        let mut result = 0u8;
        for i in 0..8 {
            if (b >> i) & 1 == 1 {
                result |= 1 << (7 - i);
            }
        }
        result
    }
    
    fn encode_circom_style(bytes: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = reverse_bits(bytes[i]);
        }
        out
    }
    
    // Create preimage with Circom-style encoding
    let mut preimage = [0u8; 96];
    preimage[0..32].copy_from_slice(&encode_circom_style(&r_x_bytes));
    preimage[32..64].copy_from_slice(&encode_circom_style(&x_x_bytes));
    preimage[64..96].copy_from_slice(&encode_circom_style(msg_hash));
    
    let hash_result = Sha256::digest(&preimage);
    
    // Decode from Circom style
    fn decode_circom_style(hash: &[u8; 32]) -> [u8; 32] {
        let mut result = [0u8; 32];
        for byte_idx in 0..32 {
            let b = hash[byte_idx];
            for bit_in_byte in 0..8 {
                let global_bit = byte_idx * 8 + bit_in_byte;
                let bit_value = (b >> (7 - bit_in_byte)) & 1;
                if bit_value == 1 {
                    result[global_bit / 8] |= 1 << (global_bit % 8);
                }
            }
        }
        result
    }
    
    let hash_bytes: [u8; 32] = hash_result.into();
    let decoded = decode_circom_style(&hash_bytes);
    
    // Convert to Fr (mod N) - little-endian
    Fr::from_le_bytes_mod_order(&decoded)
}

/// Create signers with random keys
fn create_signer_set(num_signers: usize, nonce_count: usize) -> (Vec<BMuSig2Signer>, Vec<Affine>) {
    let mut rng = OsRng;
    let g = circuit_generator();

    let sks: Vec<Fr> = (0..num_signers)
        .map(|_| Fr::rand(&mut rng))
        .collect();

    let pks: Vec<Affine> = sks.iter()
        .map(|sk| (g * sk).into_affine())
        .collect();

    let mut signers: Vec<BMuSig2Signer> = sks.iter()
        .map(|sk| BMuSig2Signer::new_with_nonce_count(*sk, nonce_count))
        .collect();

    // Set key aggregation coefficients
    for signer in &mut signers {
        signer.set_key_agg_coef(&pks);
    }

    (signers, pks)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    println!("🧪 BMuSig2 (Spartan) End-to-End On-Chain Verification Test\n");
    
    // Parse arguments: [num_signers] [trials] [nonces]   (nonces: 4 (default) or 2)
    let args: Vec<String> = std::env::args().collect();
    let num_signers: usize = if args.len() > 1 {
        args[1].parse().unwrap_or(10)
    } else {
        10
    };
    let trials: usize = if args.len() > 2 {
        args[2].parse().unwrap_or(1)
    } else {
        1
    };
    let nonce_count: usize = if args.len() > 3 {
        args[3].parse().unwrap_or(4)
    } else {
        4
    };
    assert!(nonce_count == 2 || nonce_count == 4, "nonce_count must be 2 or 4");

    println!("Configuration: {} signers, {} trials, {} nonces", num_signers, trials, nonce_count);
    
    // Get workspace root for circuit files (this is the repo root)
    let workspace_root = std::env::current_dir()?
        .to_string_lossy()
        .to_string();
    
    // ========== Step 0: Initialize Spartan circuit ==========
    println!("⚡ Step 0: Initializing Spartan circuit (one-time)...");
    let init_start: std::time::Instant = std::time::Instant::now();
    
    if !bmusig_spartan::is_initialized_for(nonce_count) {
        bmusig_spartan::init_circuit_with_nonce_count(&workspace_root, nonce_count)
            .map_err(|e| anyhow::anyhow!("Circuit init failed: {}", e))?;
    }
    let init_time = init_start.elapsed();
    println!("   Circuit initialized in {:?}", init_time);
    
    // ========== Step 1: Run BMuSig2 protocol (with trials) ==========
    println!("\n📝 Step 1: Running BMuSig2 (Spartan) protocol...");
    
    let message = b"Test message for BMuSig2 E2E";
    
    // Accumulators for timing across trials
    let mut total_issuance = std::time::Duration::new(0, 0);
    let mut total_proof_gen = std::time::Duration::new(0, 0);
    let mut total_circuit_load = std::time::Duration::new(0, 0);
    let mut total_proof_ver = std::time::Duration::new(0, 0);
    let mut total_offchain_verify = std::time::Duration::new(0, 0);
    
    // For final on-chain verification, we need to save the last trial's values
    let mut last_signature: Vec<u8> = Vec::new();
    let mut last_x_agg = Projective::zero();
    let mut last_x_agg_affine: Option<Affine> = None;
    
    for trial in 0..trials {
        if trials > 1 {
            println!("\n--- Trial {}/{} ---", trial + 1, trials);
        }
        
        // Create signers
        let (mut signers, pubkeys) = create_signer_set(num_signers, nonce_count);
        if trial == 0 {
            println!("   Created {} signers", num_signers);
        }
        
        // Compute aggregated public key
        let x_agg = compute_agg_pubkey(&pubkeys);
        let x_agg_affine = x_agg.into_affine();
        
        // Create user
        let mut user = BMuSig2User::with_workspace_and_nonce_count(pubkeys.clone(), message.to_vec(), workspace_root.clone(), nonce_count);
        
        // Run protocol
        let mut responses: Vec<ProtocolMessage> = Vec::new();
        let start = std::time::Instant::now();
        
        // Step 1: User Init
        let user_msg = user.next_step(&responses).map_err(|e| anyhow::anyhow!(e))?;
        let init_msg = user_msg.ok_or_else(|| anyhow::anyhow!("Expected Init message"))?;

        // Step 2: Signers respond with nonces
        responses.clear();
        for signer in signers.iter_mut() {
            let response = signer.handle_step(&init_msg).map_err(|e| anyhow::anyhow!(e))?;
            responses.push(response);
        }
        
        // Step 3: User computes challenge + NIZK proof (expensive!)
        if trial == 0 {
            println!("   Generating Spartan NIZK proof (this may take a while)...");
        }
        let user_msg = user.next_step(&responses).map_err(|e| anyhow::anyhow!(e))?;
        let challenge_msg = user_msg.ok_or_else(|| anyhow::anyhow!("Expected challenge message"))?;
        
        // Get accurate NIZK proof generation time from protocol internals
        let proof_time = user.get_proof_gen_time().unwrap_or_default();
        total_proof_gen += proof_time;
        let circuit_load_time = user.get_circuit_load_time().unwrap_or_default();
        total_circuit_load += circuit_load_time;
        
        // Step 4: Signers verify proof + generate partial signatures
        responses.clear();
        for signer in signers.iter_mut() {
            let response = signer.handle_step(&challenge_msg).map_err(|e| anyhow::anyhow!(e))?;
            let verify_time = signer.get_proof_ver_time().unwrap_or_default();
            total_proof_ver += verify_time;
            responses.push(response);
        }
        
        // Step 5: User finalizes
        let _ = user.next_step(&responses).map_err(|e| anyhow::anyhow!(e))?;
        
        // Get final signature
        let signature = user.finalize().map_err(|e| anyhow::anyhow!(e))?;
        let issuance_time = start.elapsed();
        total_issuance += issuance_time;
        println!("TRIAL|spartan|{}|{}|issuance_ms|{}|circuit_load_ms|{}|proof_gen_ms|{}",
                 num_signers, trial + 1, issuance_time.as_millis(),
                 circuit_load_time.as_millis(), proof_time.as_millis());
        
        if trial == 0 {
            println!("   ✅ Protocol complete in {:?}", issuance_time);
            println!("   Signature size: {} bytes", signature.len());
            
            // Measure message sizes (only first trial)
            if let ProtocolMessage::Init(commitment) = &init_msg {
                println!("   Init message size: {} bytes", commitment.len());
            }
            if let ProtocolMessage::Round1(payload) = &challenge_msg {
                println!("   Proof message size: {} bytes", payload.len());
            }
        }
        
        // Off-chain verification
        if signature.len() >= 65 {
            let r_prime: Projective = CanonicalDeserialize::deserialize_compressed(&signature[0..33])?;
            let s_prime: Fr = CanonicalDeserialize::deserialize_compressed(&signature[33..65])?;
            let msg_hash = compute_msg_hash(message);
            
            let offchain_verify_start = std::time::Instant::now();
            let offchain_valid = bmusig_spartan::verify_schnorr_signature(
                &r_prime,
                &s_prime,
                &x_agg,
                &msg_hash,
            );
            total_offchain_verify += offchain_verify_start.elapsed();
            
            if !offchain_valid {
                return Err(anyhow::anyhow!("Off-chain signature verification failed!"));
            }
        }
        
        // Save last trial's values for on-chain verification
        last_signature = signature;
        last_x_agg = x_agg;
        last_x_agg_affine = Some(x_agg_affine);
    }
    
    // Print timing averages
    println!("\n📊 TIMING RESULTS (Spartan) - Average over {} trials:", trials);
    println!("   ============================================");
    println!("   Issuance Time (Total):   {:?}", total_issuance / trials as u32);
    println!("      └─ Circuit Load (user): {:?}", total_circuit_load / trials as u32);
    println!("      └─ Proof Generation (witness + prove):  {:?}", total_proof_gen / trials as u32);
    println!("      └─ Proof Verification (per signer): {:?}", total_proof_ver / (trials * num_signers) as u32);
    println!("TIME|spartan|{}|issuance_ms|{}|circuit_load_ms|{}|proof_gen_ms|{}|proof_ver_ms|{}",
             num_signers,
             (total_issuance / trials as u32).as_millis(),
             (total_circuit_load / trials as u32).as_millis(),
             (total_proof_gen / trials as u32).as_millis(),
             (total_proof_ver / trials as u32).as_millis());
    println!("   Off-chain Verify Time:   {:?}", total_offchain_verify / trials as u32);
    
    // Parse last signature for on-chain verification
    let signature = last_signature;
    let x_agg = last_x_agg;
    let x_agg_affine = last_x_agg_affine.unwrap();
    let (x_agg_x, x_agg_y) = point_to_u256(&x_agg_affine);
    
    if signature.len() < 65 {
        return Err(anyhow::anyhow!("Signature too short: {} bytes", signature.len()));
    }
    
    // Decompress R' point
    let r_prime: Projective = CanonicalDeserialize::deserialize_compressed(&signature[0..33])?;
    let r_prime_affine: Affine = r_prime.into_affine();
    let (r_x, r_y) = point_to_u256(&r_prime_affine);
    
    // Parse s'
    let s_prime: Fr = CanonicalDeserialize::deserialize_compressed(&signature[33..65])?;
    let s_u256 = fr_to_u256(&s_prime);
    
    println!("\n   Signature components (last trial):");
    println!("   R'.x = 0x{:064x}", r_x);
    println!("   R'.y = 0x{:064x}", r_y);
    println!("   s'   = 0x{:064x}", s_u256);
    
    // ========== Step 2: Start Anvil and deploy contract ==========
    println!("\n🔧 Step 2: Starting Anvil and deploying contract...");
    
    let (mut anvil_process, endpoint) = spawn_anvil()?;
    println!("   Anvil running at {}", endpoint);
    
    // Setup provider and wallet
    let provider = Provider::<Http>::try_from(&endpoint)?
        .interval(Duration::from_millis(100));
    
    let private_key = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    let wallet: LocalWallet = private_key.parse::<LocalWallet>()?
        .with_chain_id(31337u64);
    
    let client = Arc::new(SignerMiddleware::new(provider.clone(), wallet));
    
    // Read and deploy contract bytecode - use workspace root to get absolute path
    let contract_path = format!("{}/contracts/out/BMuSig2Verifier.sol/BMuSig2SpartanVerifierOptimized.json", workspace_root);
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
    
    // ========== Step 3: Call on-chain verification ==========
    println!("\n🔍 Step 3: Calling on-chain verification (optimized ecrecover)...");
    
    // Compute msg_hash for on-chain verification
    let msg_hash = compute_msg_hash(message);
    let msg_hash_u256 = U256::from_little_endian(&msg_hash);
    
    println!("   msg_hash (LE): 0x{:064x}", msg_hash_u256);
    
    // Compute challenge c' matching Circom-style encoding
    let challenge = compute_challenge(&r_prime_affine, &x_agg_affine, &msg_hash);
    println!("   challenge c': 0x{:064x}", fr_to_u256(&challenge));
    
    // Compute witness points for ecrecover optimization
    let g = circuit_generator();
    let s_g: Projective = g * s_prime;  // s' * G
    let c_x: Projective = x_agg * challenge;  // c' * X_agg
    
    let s_g_affine = s_g.into_affine();
    let c_x_affine = c_x.into_affine();
    
    let (s_g_x, s_g_y) = point_to_u256(&s_g_affine);
    let (c_x_x, c_x_y) = point_to_u256(&c_x_affine);
    
    println!("   Witness s'*G: (0x{:064x}, 0x{:064x})", s_g_x, s_g_y);
    println!("   Witness c'*X: (0x{:064x}, 0x{:064x})", c_x_x, c_x_y);
    
    let contract = BMuSig2SpartanVerifierOptimized::new(contract_addr, client.clone());
    
    // Use verifyWithCircuitGenerator since BMuSig2 uses the circuit's generator point
    let verify_start = std::time::Instant::now();
    let result = contract.verify_with_circuit_generator(
        x_agg_x,
        x_agg_y,
        r_x,
        r_y,
        s_u256,
        msg_hash_u256,
        s_g_x,
        s_g_y,
        c_x_x,
        c_x_y,
    ).call().await;
    let verify_time = verify_start.elapsed();
    
    println!("   Static call result: {:?}", result);
    println!("   Verification Time: {:?}", verify_time);
    
    // Send as transaction to measure gas
    let call = contract.verify_with_circuit_generator(
        x_agg_x,
        x_agg_y,
        r_x,
        r_y,
        s_u256,
        msg_hash_u256,
        s_g_x,
        s_g_y,
        c_x_x,
        c_x_y,
    );
    
    let pending = call.send().await?;
    let receipt = pending.await?.ok_or_else(|| anyhow::anyhow!("No receipt"))?;
    
    let gas_used = receipt.gas_used.unwrap_or_default().as_u64();
    
    println!("\n📊 FINAL RESULTS (BMuSig2 Spartan):");
    println!("   ════════════════════════════════════════");
    println!("   Signers:             {}", num_signers);
    println!("   Trials:              {}", trials);
    println!("   Circuit init:        {:?}", init_time);
    println!("   Avg Issuance Time:   {:?}", total_issuance / trials as u32);
    println!("      └─ Proof Gen:     {:?}", total_proof_gen / trials as u32);
    println!("      └─ Proof Ver:     {:?} (per signer)", total_proof_ver / (trials * num_signers) as u32);
    println!("   Avg Off-chain Verify:{:?}", total_offchain_verify / trials as u32);
    println!("   Signature bytes:     {}", signature.len());
    println!("   Deploy gas:          {}", deploy_gas);
    println!("   Verify gas:          {} ⬅️ O(1) ecrecover!", gas_used);
    println!("   TX hash:             {:?}", receipt.transaction_hash);
    println!("   ════════════════════════════════════════");
    
    
    // Cleanup
    let _ = anvil_process.kill();
    
    Ok(())
}
