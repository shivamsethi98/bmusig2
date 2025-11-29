//! BMuSig2 NIZK Proving Module
//!
//! This module integrates Spartan NIZK proving for the BMuSig2 blind signature scheme.
//! It uses the secq256k1 curve (twin of secp256k1) for efficient native field arithmetic.
//!
//! The circuit is loaded from the compiled bmusig2.r1cs file.
//! Witness generation uses the WASM witness calculator with real cryptographic inputs.
//!
//! Circuit Public Inputs (13 elements, order from main component declaration):
//!   X[2], R1[2], R2[2], b, c, C0[2], Cmsg, ek[2]
//!   (C0 comes before Cmsg per the public[] array in main)
//!
//! Circuit Private Inputs:
//!   rho, witness[8]

// The spartan crate exposes lib as "libspartan"
extern crate spartan as libspartan;

use libspartan::{Instance, NIZKGens, NIZK, InputsAssignment, VarsAssignment};
use circuit_reader::load_as_spartan_inst;
use merlin::Transcript;
use std::path::PathBuf;
use std::sync::OnceLock;
use serde::{Serialize, Deserialize};

use crate::witness::{self, CircuitInput};

/// Global circuit instance - loaded once and reused
static CIRCUIT_INSTANCE: OnceLock<Instance> = OnceLock::new();
static NIZK_GENS: OnceLock<NIZKGens> = OnceLock::new();

/// Path to compiled circuit files (relative to workspace root)
const R1CS_PATH: &str = "Blind-Schnorr-Signatures/BMuSig2/build/bmusig2.r1cs";
const WASM_PATH: &str = "Blind-Schnorr-Signatures/BMuSig2/build/bmusig2_js/bmusig2.wasm";

/// Number of public inputs in bmusig2 circuit (from main component):
/// X[2] + R1[2] + R2[2] + b + c + C0[2] + Cmsg + ek[2] = 2+2+2+1+1+2+1+2 = 13 inputs
const NUM_PUBLIC_INPUTS: usize = 13;

/// Serializable NIZK proof
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BMuSig2Proof {
    pub proof_bytes: Vec<u8>,
}

impl BMuSig2Proof {
    /// Create a proof from bytes
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self { proof_bytes: bytes }
    }
    
    /// Get the proof size in bytes
    pub fn size(&self) -> usize {
        self.proof_bytes.len()
    }
}

/// Witness for the BMuSig2 NIZK circuit (private inputs)
#[derive(Clone, Debug)]
pub struct BMuSig2Witness {
    /// Encryption randomness ρ
    pub rho: [u8; 32],
    /// Transaction data (8 elements, hashed inside circuit to get message)
    pub witness_data: [[u8; 32]; 8],
}

/// Public inputs for the BMuSig2 NIZK circuit
/// Order from main component: {public [X, R1, R2, b, c, C0, Cmsg, ek]}
/// Flattened: X[0], X[1], R1[0], R1[1], R2[0], R2[1], b, c, C0[0], C0[1], Cmsg, ek[0], ek[1]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BMuSig2PublicInputs {
    /// Aggregated public key X̃ = Σ aᵢXᵢ (x, y coordinates)
    pub x_agg: ([u8; 32], [u8; 32]),
    /// First aggregated nonce R1 (x, y coordinates)  
    pub r1: ([u8; 32], [u8; 32]),
    /// Second aggregated nonce R2 (x, y coordinates)
    pub r2: ([u8; 32], [u8; 32]),
    /// Nonce coefficient b = H_non(X, R1, R2, m)
    pub b: [u8; 32],
    /// Blinded challenge c
    pub c: [u8; 32],
    /// ElGamal C₀ = g^ρ (x, y coordinates) - NOTE: C0 before Cmsg!
    pub c0: ([u8; 32], [u8; 32]),
    /// Encrypted message component Cmsg = m + H(ek^ρ)[2]
    pub c_msg: [u8; 32],
    /// Encryption public key (x, y coordinates)
    pub ek: ([u8; 32], [u8; 32]),
}

/// Initialize the circuit from the compiled R1CS file
pub fn init_circuit(workspace_root: &str) -> Result<(), String> {
    let r1cs_path = PathBuf::from(workspace_root).join(R1CS_PATH);
    
    if !r1cs_path.exists() {
        return Err(format!(
            "Circuit R1CS file not found at {:?}. Run circom-secq to compile the circuit first.",
            r1cs_path
        ));
    }
    
    // Load the circuit as a Spartan instance using circuit_reader
    let inst = load_as_spartan_inst(r1cs_path, NUM_PUBLIC_INPUTS);
    
    // Get circuit parameters
    let num_cons = inst.inst.get_num_cons();
    let num_vars = inst.inst.get_num_vars();
    let num_inputs = inst.inst.get_num_inputs();
    
    println!("   Loaded R1CS: {} constraints, {} vars, {} inputs", 
             num_cons, num_vars, num_inputs);
    
    // Create NIZK generators
    let gens = NIZKGens::new(num_cons, num_vars, num_inputs);
    
    CIRCUIT_INSTANCE.set(inst).map_err(|_| "Circuit already initialized")?;
    NIZK_GENS.set(gens).map_err(|_| "Generators already initialized")?;
    
    Ok(())
}

/// Check if circuit is initialized
pub fn is_initialized() -> bool {
    CIRCUIT_INSTANCE.get().is_some()
}

/// Get circuit statistics
pub fn get_circuit_stats() -> Option<(usize, usize, usize)> {
    CIRCUIT_INSTANCE.get().map(|inst| {
        (
            inst.inst.get_num_cons(),
            inst.inst.get_num_vars(),
            inst.inst.get_num_inputs(),
        )
    })
}

/// Convert bytes to decimal string for circuit input
fn bytes_to_decimal(bytes: &[u8; 32]) -> String {
    use num_bigint::BigUint;
    BigUint::from_bytes_le(bytes).to_string()
}

/// Compute the witness using the WASM witness calculator
/// 
/// This runs the compiled circuit WASM to compute all intermediate values
/// from the public inputs and private witness.
fn compute_witness(
    workspace_root: &str,
    public_inputs: &BMuSig2PublicInputs,
    witness_data: &BMuSig2Witness,
) -> Result<Vec<[u8; 32]>, String> {
    let wasm_path = PathBuf::from(workspace_root).join(WASM_PATH);
    
    if !wasm_path.exists() {
        return Err(format!(
            "WASM witness calculator not found at {:?}. Compile the circuit first.",
            wasm_path
        ));
    }
    
    // Build circuit inputs matching the circuit signal names exactly
    let mut input = CircuitInput::new();
    
    // Public inputs: X[2], R1[2], R2[2], b, c, C0[2], Cmsg, ek[2]
    input.add_array("X", &[
        bytes_to_decimal(&public_inputs.x_agg.0),
        bytes_to_decimal(&public_inputs.x_agg.1),
    ]);
    input.add_array("R1", &[
        bytes_to_decimal(&public_inputs.r1.0),
        bytes_to_decimal(&public_inputs.r1.1),
    ]);
    input.add_array("R2", &[
        bytes_to_decimal(&public_inputs.r2.0),
        bytes_to_decimal(&public_inputs.r2.1),
    ]);
    input.add_signal("b", &bytes_to_decimal(&public_inputs.b));
    input.add_signal("c", &bytes_to_decimal(&public_inputs.c));
    input.add_array("C0", &[
        bytes_to_decimal(&public_inputs.c0.0),
        bytes_to_decimal(&public_inputs.c0.1),
    ]);
    input.add_signal("Cmsg", &bytes_to_decimal(&public_inputs.c_msg));
    input.add_array("ek", &[
        bytes_to_decimal(&public_inputs.ek.0),
        bytes_to_decimal(&public_inputs.ek.1),
    ]);
    
    // Private inputs: rho, witness[8]
    input.add_signal("rho", &bytes_to_decimal(&witness_data.rho));
    let witness_strs: Vec<String> = witness_data.witness_data.iter()
        .map(|w| bytes_to_decimal(w))
        .collect();
    input.add_array("witness", &witness_strs);
    
    // Debug: print key inputs
    eprintln!("DEBUG: Circuit inputs:");
    eprintln!("  X: [{}, {}]", bytes_to_decimal(&public_inputs.x_agg.0), bytes_to_decimal(&public_inputs.x_agg.1));
    eprintln!("  R1: [{}, {}]", bytes_to_decimal(&public_inputs.r1.0), bytes_to_decimal(&public_inputs.r1.1));
    eprintln!("  R2: [{}, {}]", bytes_to_decimal(&public_inputs.r2.0), bytes_to_decimal(&public_inputs.r2.1));
    eprintln!("  b: {}", bytes_to_decimal(&public_inputs.b));
    eprintln!("  c: {}", bytes_to_decimal(&public_inputs.c));
    eprintln!("  C0: [{}, {}]", bytes_to_decimal(&public_inputs.c0.0), bytes_to_decimal(&public_inputs.c0.1));
    eprintln!("  Cmsg: {}", bytes_to_decimal(&public_inputs.c_msg));
    eprintln!("  ek: [{}, {}]", bytes_to_decimal(&public_inputs.ek.0), bytes_to_decimal(&public_inputs.ek.1));
    eprintln!("  rho: {}", bytes_to_decimal(&witness_data.rho));
    eprintln!("  witness: {:?}", witness_strs);
    
    // Calculate witness using WASM
    let full_witness = witness::calculate_witness(&wasm_path, &input)
        .map_err(|e| format!("WASM witness calculation failed: {}", e))?;
    
    // The witness from WASM includes public inputs at the start
    // We need to extract just the variables (skip public inputs)
    // Spartan expects: vars assignment (without public inputs)
    if full_witness.len() > NUM_PUBLIC_INPUTS + 1 {
        // Skip element 0 (constant 1) and public inputs
        Ok(full_witness[NUM_PUBLIC_INPUTS + 1..].to_vec())
    } else {
        Err("Witness too short".to_string())
    }
}

/// Generate a BMuSig2 NIZK proof
pub fn prove(
    workspace_root: &str,
    public_inputs: &BMuSig2PublicInputs,
    witness: &BMuSig2Witness,
) -> Result<BMuSig2Proof, String> {
    let inst = CIRCUIT_INSTANCE.get()
        .ok_or("Circuit not initialized. Call init_circuit() first.")?;
    let gens = NIZK_GENS.get()
        .ok_or("Generators not initialized.")?;
    
    // Build public inputs array (13 field elements)
    // CRITICAL: Order must match circuit main component declaration:
    //   {public [X, R1, R2, b, c, C0, Cmsg, ek]}
    // Flattened: X[0], X[1], R1[0], R1[1], R2[0], R2[1], b, c, C0[0], C0[1], Cmsg, ek[0], ek[1]
    let mut pub_input_bytes: Vec<[u8; 32]> = Vec::new();
    pub_input_bytes.push(public_inputs.x_agg.0);
    pub_input_bytes.push(public_inputs.x_agg.1);
    pub_input_bytes.push(public_inputs.r1.0);
    pub_input_bytes.push(public_inputs.r1.1);
    pub_input_bytes.push(public_inputs.r2.0);
    pub_input_bytes.push(public_inputs.r2.1);
    pub_input_bytes.push(public_inputs.b);
    pub_input_bytes.push(public_inputs.c);
    pub_input_bytes.push(public_inputs.c0.0);    // C0 before Cmsg!
    pub_input_bytes.push(public_inputs.c0.1);
    pub_input_bytes.push(public_inputs.c_msg);
    pub_input_bytes.push(public_inputs.ek.0);
    pub_input_bytes.push(public_inputs.ek.1);
    
    let inputs = InputsAssignment::new(&pub_input_bytes)
        .map_err(|e| format!("Failed to create inputs assignment: {:?}", e))?;
    
    // Compute the full witness
    let witness_bytes = compute_witness(workspace_root, public_inputs, witness)?;
    
    let vars = VarsAssignment::new(&witness_bytes)
        .map_err(|e| format!("Failed to create vars assignment: {:?}", e))?;
    
    // Generate the proof
    let mut transcript = Transcript::new(b"BMuSig2");
    let proof = NIZK::prove(inst, vars, &inputs, gens, &mut transcript);
    
    // Serialize the proof
    let proof_bytes = bincode::serialize(&proof)
        .map_err(|e| format!("Failed to serialize proof: {:?}", e))?;
    
    Ok(BMuSig2Proof { proof_bytes })
}

/// Verify a BMuSig2 NIZK proof
pub fn verify(
    public_inputs: &BMuSig2PublicInputs,
    proof: &BMuSig2Proof,
) -> Result<bool, String> {
    let inst = CIRCUIT_INSTANCE.get()
        .ok_or("Circuit not initialized. Call init_circuit() first.")?;
    let gens = NIZK_GENS.get()
        .ok_or("Generators not initialized.")?;
    
    // Deserialize the proof
    let nizk_proof: NIZK = bincode::deserialize(&proof.proof_bytes)
        .map_err(|e| format!("Failed to deserialize proof: {:?}", e))?;
    
    // Build public inputs array (same order as prove)
    // CRITICAL: Order must match circuit main component declaration:
    //   {public [X, R1, R2, b, c, C0, Cmsg, ek]}
    let mut pub_input_bytes: Vec<[u8; 32]> = Vec::new();
    pub_input_bytes.push(public_inputs.x_agg.0);
    pub_input_bytes.push(public_inputs.x_agg.1);
    pub_input_bytes.push(public_inputs.r1.0);
    pub_input_bytes.push(public_inputs.r1.1);
    pub_input_bytes.push(public_inputs.r2.0);
    pub_input_bytes.push(public_inputs.r2.1);
    pub_input_bytes.push(public_inputs.b);
    pub_input_bytes.push(public_inputs.c);
    pub_input_bytes.push(public_inputs.c0.0);    // C0 before Cmsg!
    pub_input_bytes.push(public_inputs.c0.1);
    pub_input_bytes.push(public_inputs.c_msg);
    pub_input_bytes.push(public_inputs.ek.0);
    pub_input_bytes.push(public_inputs.ek.1);
    
    let inputs = InputsAssignment::new(&pub_input_bytes)
        .map_err(|e| format!("Failed to create inputs assignment: {:?}", e))?;
    
    // Verify the proof
    let mut transcript = Transcript::new(b"BMuSig2");
    match nizk_proof.verify(inst, &inputs, &mut transcript, gens) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// Convert an ark-secp256k1 field element to bytes (little-endian)
pub fn ark_fr_to_bytes(fr: &ark_secp256k1::Fr) -> [u8; 32] {
    use ark_ff::PrimeField;
    let mut bytes = [0u8; 32];
    let bigint = fr.into_bigint();
    for (i, limb) in bigint.0.iter().enumerate() {
        let limb_bytes = limb.to_le_bytes();
        bytes[i*8..(i+1)*8].copy_from_slice(&limb_bytes);
    }
    bytes
}

/// Convert an ark-secp256k1 affine point to (x, y) bytes (little-endian)
pub fn ark_point_to_bytes(p: &ark_secp256k1::Affine) -> ([u8; 32], [u8; 32]) {
    use ark_ff::PrimeField;
    use ark_ec::AffineRepr;
    
    let x = p.x();
    let y = p.y();
    
    let mut x_bytes = [0u8; 32];
    let mut y_bytes = [0u8; 32];
    
    if let Some(x_val) = x {
        let x_big = (*x_val).into_bigint();
        for (i, limb) in x_big.0.iter().enumerate() {
            let limb_bytes = limb.to_le_bytes();
            x_bytes[i*8..(i+1)*8].copy_from_slice(&limb_bytes);
        }
    }
    
    if let Some(y_val) = y {
        let y_big = (*y_val).into_bigint();
        for (i, limb) in y_big.0.iter().enumerate() {
            let limb_bytes = limb.to_le_bytes();
            y_bytes[i*8..(i+1)*8].copy_from_slice(&limb_bytes);
        }
    }
    
    (x_bytes, y_bytes)
}

/// Convert secq256k1 field element to bytes (for Poseidon output)
pub fn secq_fe_to_bytes(fe: &poseidon::poseidon_k256::FieldElement) -> [u8; 32] {
    use ff::PrimeField;
    let repr = fe.to_repr();
    let bytes: [u8; 32] = repr.into();
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_circuit_load() {
        // Get workspace root (go up from schemes/concurrent_schnorr)
        let workspace = std::env::current_dir()
            .unwrap()
            .parent().unwrap()
            .parent().unwrap()
            .to_string_lossy()
            .to_string();
        
        let r1cs_path = PathBuf::from(&workspace).join(R1CS_PATH);
        if r1cs_path.exists() {
            let result = init_circuit(&workspace);
            assert!(result.is_ok(), "Failed to load circuit: {:?}", result);
            assert!(is_initialized());
            
            if let Some((cons, vars, inputs)) = get_circuit_stats() {
                println!("Circuit: {} constraints, {} vars, {} inputs", cons, vars, inputs);
            }
        } else {
            println!("Skipping test: circuit not compiled at {:?}", r1cs_path);
        }
    }
}
