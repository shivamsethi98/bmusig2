use libspartan::{Instance, NIZKGens, NIZK, InputsAssignment, VarsAssignment};
use circuit_reader::load_as_spartan_inst;
use merlin::Transcript;
use std::path::PathBuf;
use std::sync::OnceLock;
use serde::{Serialize, Deserialize};

use crate::witness::{self, CircuitInput};

// 2-nonce circuit
static CIRCUIT_2: OnceLock<Instance> = OnceLock::new();
static GENS_2: OnceLock<NIZKGens> = OnceLock::new();

// 4-nonce circuit
static CIRCUIT_4: OnceLock<Instance> = OnceLock::new();
static GENS_4: OnceLock<NIZKGens> = OnceLock::new();

const R1CS_2: &str = "circom_circuits/BMuSig2_secp256k1/build/bmusig2_secp256k1.r1cs";
const WASM_2: &str = "circom_circuits/BMuSig2_secp256k1/build/bmusig2_secp256k1_js/bmusig2_secp256k1.wasm";
const R1CS_4: &str = "circom_circuits/BMuSig2_secp256k1/build_4nonce/bmusig2_secp256k1_4nonce.r1cs";
const WASM_4: &str = "circom_circuits/BMuSig2_secp256k1/build_4nonce/bmusig2_secp256k1_4nonce_js/bmusig2_secp256k1_4nonce.wasm";

/// 2-nonce: X[2] + R1[2] + R2[2] + b + c + Cmsg + C0[2] + ek[2] = 13
const NUM_PUB_2: usize = 13;
/// 4-nonce: X[2] + R1[2] + R2[2] + R3[2] + R4[2] + b + c + Cmsg + C0[2] + ek[2] = 17
const NUM_PUB_4: usize = 17;

/// Serializable NIZK proof
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BMuSig2Proof {
    pub proof_bytes: Vec<u8>,
}

impl BMuSig2Proof {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self { proof_bytes: bytes }
    }

    pub fn size(&self) -> usize {
        self.proof_bytes.len()
    }
}


#[derive(Clone, Debug)]
pub struct BMuSig2Witness {
    pub rho: [u8; 32],
    pub witness_data: [[u8; 32]; 1],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BMuSig2PublicInputs {
    pub x_agg: ([u8; 32], [u8; 32]),
    pub nonce_aggs: Vec<([u8; 32], [u8; 32])>,  // 2 or 4 entries
    pub b: [u8; 32],
    pub c: [u8; 32],
    pub c0: ([u8; 32], [u8; 32]),
    pub c_msg: [u8; 32],
    pub ek: ([u8; 32], [u8; 32]),
}

fn num_pub(nonce_count: usize) -> usize {
    match nonce_count {
        2 => NUM_PUB_2,
        4 => NUM_PUB_4,
        _ => panic!("nonce_count must be 2 or 4"),
    }
}

fn get_circuit(nonce_count: usize) -> (&'static OnceLock<Instance>, &'static OnceLock<NIZKGens>) {
    match nonce_count {
        2 => (&CIRCUIT_2, &GENS_2),
        4 => (&CIRCUIT_4, &GENS_4),
        _ => panic!("nonce_count must be 2 or 4"),
    }
}

fn get_paths(nonce_count: usize) -> (&'static str, &'static str) {
    match nonce_count {
        2 => (R1CS_2, WASM_2),
        4 => (R1CS_4, WASM_4),
        _ => panic!("nonce_count must be 2 or 4"),
    }
}

/// Initialize circuit for the given nonce count (2 or 4).
/// For backward compatibility, defaults to 2-nonce if called without nonce_count.
pub fn init_circuit(workspace_root: &str) -> Result<(), String> {
    init_circuit_with_nonce_count(workspace_root, 2)
}

pub fn init_circuit_with_nonce_count(workspace_root: &str, nonce_count: usize) -> Result<(), String> {
    let (r1cs_rel, _) = get_paths(nonce_count);
    let (circuit_lock, gens_lock) = get_circuit(nonce_count);
    let num_public = num_pub(nonce_count);

    let r1cs_path = PathBuf::from(workspace_root).join(r1cs_rel);

    if !r1cs_path.exists() {
        return Err(format!(
            "Circuit R1CS file not found at {:?}. Run circom-secq to compile the circuit first.",
            r1cs_path
        ));
    }

    // Already initialized?
    if circuit_lock.get().is_some() {
        return Ok(());
    }

    let inst = load_as_spartan_inst(r1cs_path, num_public);

    let num_cons = inst.inst.get_num_cons();
    let num_vars = inst.inst.get_num_vars();
    let num_inputs = inst.inst.get_num_inputs();

    println!("   Loaded {}-nonce R1CS: {} constraints, {} vars, {} inputs",
             nonce_count, num_cons, num_vars, num_inputs);

    let gens = NIZKGens::new(num_cons, num_vars, num_inputs);

    // Concurrent callers may race past the check above; both load the same
    // R1CS, so losing the race to another initializer is fine.
    let _ = circuit_lock.set(inst);
    let _ = gens_lock.set(gens);

    Ok(())
}

pub fn is_initialized() -> bool {
    CIRCUIT_2.get().is_some()
}

pub fn is_initialized_for(nonce_count: usize) -> bool {
    let (circuit_lock, _) = get_circuit(nonce_count);
    circuit_lock.get().is_some()
}

pub fn get_circuit_stats() -> Option<(usize, usize, usize)> {
    CIRCUIT_2.get().map(|inst| {
        (
            inst.inst.get_num_cons(),
            inst.inst.get_num_vars(),
            inst.inst.get_num_inputs(),
        )
    })
}


fn bytes_to_decimal(bytes: &[u8; 32]) -> String {
    use num_bigint::BigUint;
    BigUint::from_bytes_le(bytes).to_string()
}

/// Build the ordered public input bytes for the circuit.
/// 2-nonce order: X[0], X[1], R1[0], R1[1], R2[0], R2[1], b, c, Cmsg, C0[0], C0[1], ek[0], ek[1]
/// 4-nonce order: X[0], X[1], R1[0], R1[1], R2[0], R2[1], R3[0], R3[1], R4[0], R4[1], b, c, Cmsg, C0[0], C0[1], ek[0], ek[1]
fn build_pub_input_bytes(public_inputs: &BMuSig2PublicInputs) -> Vec<[u8; 32]> {
    let mut bytes: Vec<[u8; 32]> = Vec::new();
    bytes.push(public_inputs.x_agg.0);
    bytes.push(public_inputs.x_agg.1);
    for (rx, ry) in &public_inputs.nonce_aggs {
        bytes.push(*rx);
        bytes.push(*ry);
    }
    bytes.push(public_inputs.b);
    bytes.push(public_inputs.c);
    bytes.push(public_inputs.c_msg);    // Cmsg before C0 (matches circuit declaration order)
    bytes.push(public_inputs.c0.0);
    bytes.push(public_inputs.c0.1);
    bytes.push(public_inputs.ek.0);
    bytes.push(public_inputs.ek.1);
    bytes
}

fn compute_witness(
    workspace_root: &str,
    public_inputs: &BMuSig2PublicInputs,
    witness_data: &BMuSig2Witness,
    nonce_count: usize,
) -> Result<Vec<[u8; 32]>, String> {
    let (_, wasm_rel) = get_paths(nonce_count);
    let wasm_path = PathBuf::from(workspace_root).join(wasm_rel);
    let num_public = num_pub(nonce_count);

    if !wasm_path.exists() {
        return Err(format!(
            "WASM witness calculator not found at {:?}. Compile the circuit first.",
            wasm_path
        ));
    }

    let mut input = CircuitInput::new();

    // Public inputs
    input.add_array("X", &[
        bytes_to_decimal(&public_inputs.x_agg.0),
        bytes_to_decimal(&public_inputs.x_agg.1),
    ]);

    // Nonce arrays: R1, R2, and optionally R3, R4
    let nonce_names = ["R1", "R2", "R3", "R4"];
    for (i, (rx, ry)) in public_inputs.nonce_aggs.iter().enumerate() {
        input.add_array(nonce_names[i], &[
            bytes_to_decimal(rx),
            bytes_to_decimal(ry),
        ]);
    }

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

    // Private inputs
    input.add_signal("rho", &bytes_to_decimal(&witness_data.rho));
    let witness_strs: Vec<String> = witness_data.witness_data.iter()
        .map(|w| bytes_to_decimal(w))
        .collect();
    input.add_array("witness", &witness_strs);

    let full_witness = witness::calculate_witness(&wasm_path, &input)
        .map_err(|e| format!("WASM witness calculation failed: {}", e))?;

    if full_witness.len() > num_public + 1 {
        Ok(full_witness[num_public + 1..].to_vec())
    } else {
        Err("Witness too short".to_string())
    }
}

/// The prover's own copy of the circuit: the R1CS instance and the Spartan
/// generators. A user that asks for one token loads this from disk as part of
/// that issuance (see `load_prover_circuit`).
pub struct ProverCircuit {
    inst: Instance,
    gens: NIZKGens,
}

/// Load the circuit for the prover from disk. Unlike `init_circuit*`, which
/// fills the process-wide copy that long-running signers verify against,
/// nothing is cached here: every call reads the R1CS file again, the way a
/// freshly started client would.
pub fn load_prover_circuit(workspace_root: &str, nonce_count: usize) -> Result<ProverCircuit, String> {
    if nonce_count != 2 && nonce_count != 4 {
        return Err("nonce_count must be 2 or 4".to_string());
    }
    let (r1cs_rel, _) = get_paths(nonce_count);
    let r1cs_path = PathBuf::from(workspace_root).join(r1cs_rel);
    if !r1cs_path.exists() {
        return Err(format!(
            "Circuit R1CS file not found at {:?}. Run circom-secq to compile the circuit first.",
            r1cs_path
        ));
    }
    let inst = load_as_spartan_inst(r1cs_path, num_pub(nonce_count));
    let gens = NIZKGens::new(
        inst.inst.get_num_cons(),
        inst.inst.get_num_vars(),
        inst.inst.get_num_inputs(),
    );
    Ok(ProverCircuit { inst, gens })
}

/// Prove with the process-wide circuit set up by `init_circuit*`.
pub fn prove(
    workspace_root: &str,
    public_inputs: &BMuSig2PublicInputs,
    witness: &BMuSig2Witness,
    nonce_count: usize,
) -> Result<BMuSig2Proof, String> {
    let (circuit_lock, gens_lock) = get_circuit(nonce_count);
    let inst = circuit_lock.get()
        .ok_or("Circuit not initialized. Call init_circuit() first.")?;
    let gens = gens_lock.get()
        .ok_or("Generators not initialized.")?;
    prove_inner(inst, gens, workspace_root, public_inputs, witness, nonce_count)
}

/// Prove with a circuit the caller loaded with `load_prover_circuit`.
/// Covers witness generation and proving, not the circuit load.
pub fn prove_with_circuit(
    circuit: &ProverCircuit,
    workspace_root: &str,
    public_inputs: &BMuSig2PublicInputs,
    witness: &BMuSig2Witness,
    nonce_count: usize,
) -> Result<BMuSig2Proof, String> {
    prove_inner(&circuit.inst, &circuit.gens, workspace_root, public_inputs, witness, nonce_count)
}

fn prove_inner(
    inst: &Instance,
    gens: &NIZKGens,
    workspace_root: &str,
    public_inputs: &BMuSig2PublicInputs,
    witness: &BMuSig2Witness,
    nonce_count: usize,
) -> Result<BMuSig2Proof, String> {
    let pub_input_bytes = build_pub_input_bytes(public_inputs);

    let inputs = InputsAssignment::new(&pub_input_bytes)
        .map_err(|e| format!("Failed to create inputs assignment: {:?}", e))?;

    let witness_bytes = compute_witness(workspace_root, public_inputs, witness, nonce_count)?;

    let vars = VarsAssignment::new(&witness_bytes)
        .map_err(|e| format!("Failed to create vars assignment: {:?}", e))?;

    if !inst.is_sat(&vars, &inputs).unwrap_or(false) {
        return Err("Witness does not satisfy R1CS constraints!".to_string());
    }

    let mut transcript = Transcript::new(b"BMuSig2");
    let proof = NIZK::prove(inst, vars, &inputs, gens, &mut transcript);

    let proof_bytes = bincode::serialize(&proof)
        .map_err(|e| format!("Failed to serialize proof: {:?}", e))?;

    Ok(BMuSig2Proof { proof_bytes })
}

/// Upper bound on a serialized Spartan proof (real proofs are about 27 KB).
pub const MAX_PROOF_BYTES: usize = 1 << 20;

pub fn verify(
    public_inputs: &BMuSig2PublicInputs,
    proof: &BMuSig2Proof,
    nonce_count: usize,
) -> Result<bool, String> {
    let (circuit_lock, gens_lock) = get_circuit(nonce_count);
    let inst = circuit_lock.get()
        .ok_or("Circuit not initialized. Call init_circuit() first.")?;
    let gens = gens_lock.get()
        .ok_or("Generators not initialized.")?;

    // The proof comes from the user, so it is untrusted input: bound the
    // allocation done by the deserializer (length prefixes inside the proof
    // could otherwise request gigabytes) and reject oversized proofs early.
    if proof.proof_bytes.len() > MAX_PROOF_BYTES {
        return Ok(false);
    }
    use bincode::Options;
    let nizk_proof: NIZK = match bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .with_limit(MAX_PROOF_BYTES as u64)
        .deserialize(&proof.proof_bytes)
    {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };

    let pub_input_bytes = build_pub_input_bytes(public_inputs);

    let inputs = InputsAssignment::new(&pub_input_bytes)
        .map_err(|e| format!("Failed to create inputs assignment: {:?}", e))?;

    // Spartan's verifier uses assert_eq! on prover-controlled values (claimed
    // evaluation points, vector lengths), so a malformed proof panics instead
    // of returning an error. Treat a panic as a rejected proof so that a
    // malicious user cannot crash the signer.
    let mut transcript = Transcript::new(b"BMuSig2");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        nizk_proof.verify(inst, &inputs, &mut transcript, gens)
    }));
    match result {
        Ok(Ok(())) => Ok(true),
        Ok(Err(_)) | Err(_) => Ok(false),
    }
}

/// Convert an ark-secp256k1 field element to bytes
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

/// Convert an ark-secp256k1 affine point to (x, y) bytes
pub fn ark_point_to_bytes(p: &ark_secp256k1::Affine) -> ([u8; 32], [u8; 32]) {
    use ark_ff::PrimeField;
    use ark_ec::AffineRepr;

    let x = p.x();
    let y = p.y();

    let mut x_bytes = [0u8; 32];
    let mut y_bytes = [0u8; 32];

    if let Some(x_val) = x {
        let x_big = x_val.into_bigint();
        for (i, limb) in x_big.0.iter().enumerate() {
            let limb_bytes = limb.to_le_bytes();
            x_bytes[i*8..(i+1)*8].copy_from_slice(&limb_bytes);
        }
    }

    if let Some(y_val) = y {
        let y_big = y_val.into_bigint();
        for (i, limb) in y_big.0.iter().enumerate() {
            let limb_bytes = limb.to_le_bytes();
            y_bytes[i*8..(i+1)*8].copy_from_slice(&limb_bytes);
        }
    }

    (x_bytes, y_bytes)
}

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
        let workspace = std::env::current_dir()
            .unwrap()
            .parent().unwrap()
            .parent().unwrap()
            .to_string_lossy()
            .to_string();

        let r1cs_path = PathBuf::from(&workspace).join(R1CS_2);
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
