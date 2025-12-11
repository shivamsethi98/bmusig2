//! End-to-end gas benchmark for BJB BMuSig2 on-chain verification
//!
//! This test:
//! 1. Runs the BJB_BMuSig2 protocol to generate a blind multi-signature
//! 2. Generates a Groth16 proof of signature validity  
//! 3. Deploys BJBSigVerifier and measures verification gas
//!
//! Verification equation: s * G = R + c * X  where c = Poseidon(R.x, X.x, msg)
//! The proof is generated using circom/snarkjs and verified on-chain via BN254 precompiles.

use ethers::prelude::*;
use ethers::providers::{Provider, Http};
use ethers::signers::{LocalWallet, Signer};
use ethers::middleware::SignerMiddleware;
use ethers::types::{Bytes, U256};
use ethers::contract::abigen;
use std::sync::Arc;
use std::process::{Command, Child, Stdio};
use std::time::Duration;
use std::path::PathBuf;
use ark_std::test_rng;
use ark_ed_on_bn254::EdwardsProjective;
use ark_ff::{PrimeField, BigInteger};

use bjb_bmusig2::protocol::{
    BJBFr, BN254Fr, bn254_to_bjb, circ_to_ark,
    BJBMuSig2Signer, BJBMuSig2User,
    aggregate_public_keys, aggregate_nonces,
    scalar_mul, point_add, to_affine, generator,
};
use bjb_bmusig2::poseidon::PoseidonHasher;
use bjb_bmusig2::nizk::{self, BJBPoint, BJBPublicInputs, BJBWitness};

// BJBSigVerifier ABI - Groth16 verifier for BJB Schnorr signatures
abigen!(
    BJBSigVerifier,
    r#"[
        function verifyProof(uint256[2] calldata pA, uint256[2][2] calldata pB, uint256[2] calldata pC, uint256[3] calldata pubSignals) external view returns (bool)
        function verifySignature(uint256[2] calldata pA, uint256[2][2] calldata pB, uint256[2] calldata pC, uint256 aggPubKeyX, uint256 aggPubKeyY, uint256 msgHash) external view returns (bool)
    ]"#
);

/// Spawn Anvil with high gas limit
fn spawn_anvil() -> anyhow::Result<(Child, String)> {
    let child = Command::new("anvil")
        .args(["--port", "8550", "--accounts", "1", "--disable-block-gas-limit", "--silent"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    
    std::thread::sleep(Duration::from_secs(2));
    Ok((child, "http://127.0.0.1:8550".to_string()))
}

fn extract_bytecode(json_str: &str) -> anyhow::Result<Bytes> {
    let v: serde_json::Value = serde_json::from_str(json_str)?;
    let bytecode_str = v["bytecode"]["object"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("No bytecode found"))?;
    let hex_str = bytecode_str.strip_prefix("0x").unwrap_or(bytecode_str);
    Ok(Bytes::from(hex::decode(hex_str)?))
}

fn fr_to_u256(fr: &BN254Fr) -> U256 {
    let bytes = fr.into_bigint().to_bytes_be();
    U256::from_big_endian(&bytes)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let num_signers: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    
    eprintln!("BJB E2E Gas Benchmark: {} signers", num_signers);
    
    // Start Anvil early so it's ready by the time we need it
    eprintln!("   Starting Anvil...");
    let (mut anvil, endpoint) = spawn_anvil()?;
    
    // Base path for circuit files
    let base_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let mut rng = test_rng();

    // ========== Initialize blinding circuit ==========
    eprintln!("   Initializing blinding circuit...");
    if !nizk::is_initialized() {
        nizk::init_circuit(&base_path).expect("Failed to initialize circuit");
    }

    // ========== Run BMuSig2 protocol ==========
    let start = std::time::Instant::now();
    
    // Key generation
    let mut signers: Vec<BJBMuSig2Signer> = (0..num_signers)
        .map(|_| BJBMuSig2Signer::new(&mut rng))
        .collect();
    let public_keys: Vec<_> = signers.iter().map(|s| s.public_key()).collect();
    let x_agg = aggregate_public_keys(&public_keys);
    let mut user = BJBMuSig2User::new(&mut rng);
    let ek = user.encryption_key();

    // Round 1: Signers generate nonces
    let nonces: Vec<_> = signers.iter_mut()
        .map(|s| s.generate_nonces(&mut rng))
        .collect();
    let r1s: Vec<_> = nonces.iter().map(|(r1, _)| *r1).collect();
    let r2s: Vec<_> = nonces.iter().map(|(_, r2)| *r2).collect();
    let r1_agg = aggregate_nonces(&r1s);
    let r2_agg = aggregate_nonces(&r2s);

    // Message & Witness
    let witness_data: Vec<BN254Fr> = vec![BN254Fr::from(12345u64)];
    let hasher = PoseidonHasher::new();
    let msg = hasher.hash(&witness_data);

    // User computations
    let (c0, cmsg) = user.encrypt_message(&mut rng, &msg);
    let b = BJBMuSig2User::compute_nonce_coeff(&x_agg, &r1_agg, &r2_agg, &msg);
    
    // Effective R
    let b_bjb = bn254_to_bjb(&b);
    let r1_proj = EdwardsProjective::from(circ_to_ark(&r1_agg));
    let r2_proj = EdwardsProjective::from(circ_to_ark(&r2_agg));
    let b_r2 = scalar_mul(&b_bjb, &r2_proj);
    let r_eff = point_add(&r1_proj, &b_r2);
    let r_eff_affine = to_affine(&r_eff);
    
    let (c, k_hint) = user.compute_blinded_challenge_with_hint(&x_agg, &r_eff_affine, &msg);

    // Blinding proof (for signers to verify during issuance)
    let public_inputs = BJBPublicInputs {
        x: BJBPoint::from_affine(&x_agg),
        r1: BJBPoint::from_affine(&r1_agg),
        r2: BJBPoint::from_affine(&r2_agg),
        r: BJBPoint::from_affine(&r_eff_affine),
        b, c, cmsg,
        c0: BJBPoint::from_affine(&c0),
        ek: BJBPoint::from_affine(&ek),
    };
    let rho = user.get_rho().expect("rho set");
    let rho_bn254 = bjb_bmusig2::protocol::bjb_to_bn254(&rho);
    let witness = BJBWitness {
        rho: rho_bn254,
        witness: witness_data,
        k_hint,
    };
    let (proof, circuit_inputs) = nizk::prove(&base_path, &public_inputs, &witness)?;
    assert!(nizk::verify(&circuit_inputs, &proof)?);

    // Partial signatures
    for signer in signers.iter_mut() {
        signer.set_key_agg_coeff(&public_keys);
    }
    let partial_sigs: Vec<BJBFr> = signers.iter().map(|s| s.partial_sign(&b, &c)).collect();
    
    // User finalization
    let s_blinded = bjb_bmusig2::protocol::aggregate_signatures(&partial_sigs);
    let s = user.unblind_signature(&s_blinded);
    
    // Compute R' (blinded nonce)
    let alpha = user.get_alpha().unwrap();
    let beta = user.get_beta().unwrap();
    let alpha_bjb = bn254_to_bjb(&alpha);
    let beta_bjb = bn254_to_bjb(&beta);
    let alpha_g = scalar_mul(&alpha_bjb, &generator());
    let beta_x = scalar_mul(&beta_bjb, &EdwardsProjective::from(circ_to_ark(&x_agg)));
    let r_prime = point_add(&point_add(&r_eff, &alpha_g), &beta_x);
    let r_prime_affine = to_affine(&r_prime);

    let issuance_ms = start.elapsed().as_millis();
    eprintln!("   Protocol complete: {}ms", issuance_ms);

    // Verify signature off-chain first
    assert!(bjb_bmusig2::protocol::verify_signature(&x_agg, &r_prime_affine, &s, &msg));
    eprintln!("   Off-chain verification: PASSED");

    // ========== On-chain verification ==========
    // For on-chain, we need to generate a Groth16 proof of the signature verification
    // This uses the BJB_SigVerify circuit
    //
    // TODO: Integrate with ark-circom to generate proof for bjb_sig_verify.circom
    // For now, we'll just measure deployment and a dummy call
    
    let provider = Provider::<Http>::try_from(&endpoint)?
        .interval(Duration::from_millis(100));
    let wallet: LocalWallet = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
        .parse::<LocalWallet>()?
        .with_chain_id(31337u64);
    let client = Arc::new(SignerMiddleware::new(provider, wallet));

    // Deploy BJBSigVerifier
    let contract_path = format!("{}/contracts/out/BJBSigVerifier.sol/BJBSigVerifier.json",
        std::env::current_dir()?.to_string_lossy());
    let bytecode = extract_bytecode(&std::fs::read_to_string(&contract_path)?)?;
    
    let deploy_tx = TransactionRequest::new().data(bytecode).gas(30_000_000u64);
    let receipt = client.send_transaction(deploy_tx, None).await?.await?.unwrap();
    let contract_addr = receipt.contract_address.unwrap();
    let deploy_gas = receipt.gas_used.unwrap_or_default().as_u64();
    eprintln!("   Deploy gas: {}", deploy_gas);

    // Prepare public inputs for verifier
    // Public inputs: [Ax, Ay, M] (aggregated pubkey + message hash)
    let ax = fr_to_u256(&x_agg.x);
    let ay = fr_to_u256(&x_agg.y);
    let m = fr_to_u256(&msg);
    
    eprintln!("   Public inputs prepared:");
    eprintln!("      Ax: {}", ax);
    eprintln!("      Ay: {}", ay);
    eprintln!("      M:  {}", m);
    
    // NOTE: To complete on-chain verification, we need to:
    // 1. Generate witness for bjb_sig_verify.circom: {Ax, Ay, M, Rx, Ry, s}
    // 2. Generate Groth16 proof using snarkjs or ark-circom
    // 3. Call verifyProof with the proof and public inputs
    //
    // For now, output structured data for manual testing
    eprintln!("\n📊 BJB On-chain verification setup complete");
    eprintln!("   Contract deployed at: {:?}", contract_addr);
    eprintln!("   To generate proof, use snarkjs with:");
    eprintln!("   - Circuit: circom_circuits/BJB_SigVerify/bjb_sig_verify.circom");
    eprintln!("   - Zkey: circom_circuits/BJB_SigVerify/build/bjb_sig_verify_final.zkey");
    
    // Structured output
    println!("TIME|bjb|{}|issuance_ms|{}|deploy_gas|{}|verify_gas|TBD", 
             num_signers, issuance_ms, deploy_gas);
    
    let _ = anvil.kill();
    Ok(())
}
