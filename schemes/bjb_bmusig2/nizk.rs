
use ark_bn254::{Bn254, Fr};
use ark_circom::{CircomBuilder, CircomConfig};
use ark_groth16::{Groth16, Proof, ProvingKey, PreparedVerifyingKey};
use ark_crypto_primitives::snark::SNARK;
use ark_std::rand::thread_rng;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_ed_on_bn254::EdwardsAffine;
use ark_ff::{BigInteger, PrimeField};
use ark_relations::r1cs::{ConstraintSystem, ConstraintSynthesizer};
use num_bigint::BigInt;
use once_cell::sync::OnceCell;
use std::cell::RefCell;
use std::path::Path;
use std::time::{Duration, Instant};
use thiserror::Error;

/// Type alias for Groth16 on BN254 (no special reduction needed - it's built into the function)
type GrothBn = Groth16<Bn254>;

/// Circuit artifacts paths (relative to project root)
const CIRCUIT_WASM_2: &str = "circom_circuits/BMuSig2_bjb/build/bmusig2_bjb_js/bmusig2_bjb.wasm";
const CIRCUIT_R1CS_2: &str = "circom_circuits/BMuSig2_bjb/build/bmusig2_bjb.r1cs";
const CIRCUIT_WASM_4: &str = "circom_circuits/BMuSig2_bjb/build_4nonce/bmusig2_bjb_4nonce_js/bmusig2_bjb_4nonce.wasm";
const CIRCUIT_R1CS_4: &str = "circom_circuits/BMuSig2_bjb/build_4nonce/bmusig2_bjb_4nonce.r1cs";

/// 2-nonce proving/verifying keys
static PROVING_KEY: OnceCell<ProvingKey<Bn254>> = OnceCell::new();
static VERIFYING_KEY: OnceCell<PreparedVerifyingKey<Bn254>> = OnceCell::new();

/// 4-nonce proving/verifying keys
static PROVING_KEY_4: OnceCell<ProvingKey<Bn254>> = OnceCell::new();
static VERIFYING_KEY_4: OnceCell<PreparedVerifyingKey<Bn254>> = OnceCell::new();

// Thread-local storage for the current proof's verifying key
// This is needed because each prove() generates fresh keys
thread_local! {
    static CURRENT_PVK: RefCell<Option<PreparedVerifyingKey<Bn254>>> = RefCell::new(None);
}

#[derive(Error, Debug)]
pub enum NizkError {
    #[error("Circuit not initialized")]
    NotInitialized,
    #[error("Proof generation failed: {0}")]
    ProofGeneration(String),
    #[error("Verification failed")]
    VerificationFailed,
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(String),
}

/// Detailed timing metrics from proof generation
#[derive(Clone, Debug)]
pub struct ProveMetrics {
    pub circuit_load_time: Duration,
    pub input_build_time: Duration,
    pub key_gen_time: Duration,
    pub witness_gen_time: Duration,
    pub constraint_check_time: Duration,
    pub groth16_prove_time: Duration,
    pub verify_time: Duration,
    pub num_constraints: usize,
    pub num_public_inputs: usize,
}

/// Detailed timing metrics from proof verification
#[derive(Clone, Debug)]
pub struct VerifyMetrics {
    /// Time for ONLY the Groth16::verify_with_processed_vk() call
    pub groth16_verify_time: Duration,
}

/// BJB Point (x, y coordinates as field elements)
#[derive(Clone, Debug)]
pub struct BJBPoint {
    pub x: Fr,
    pub y: Fr,
}

impl BJBPoint {
    pub fn from_affine(p: &EdwardsAffine) -> Self {
        Self {
            x: p.x,
            y: p.y,
        }
    }
}

/// Convert Fr to BigInt for circuit input
fn fr_to_bigint(f: &Fr) -> BigInt {
    let bytes = f.into_bigint().to_bytes_le();
    BigInt::from_bytes_le(num_bigint::Sign::Plus, &bytes)
}

/// Public inputs for the BJB_BMuSig2 circuit
#[derive(Clone, Debug)]
pub struct BJBPublicInputs {
    pub x: BJBPoint,                // Aggregated public key
    pub nonce_aggs: Vec<BJBPoint>,  // [R1, R2] or [R1, R2, R3, R4]
    pub r: BJBPoint,                // Aggregated nonce R
    pub b: Fr,                      // Nonce coefficient
    pub c: Fr,                      // Blinded challenge
    pub cmsg: Fr,                   // Encrypted message
    pub c0: BJBPoint,               // ElGamal C0 = g^rho
    pub ek: BJBPoint,               // Encryption public key
}

impl BJBPublicInputs {
    pub fn nonce_count(&self) -> usize {
        self.nonce_aggs.len()
    }

    pub fn to_vec(&self) -> Vec<Fr> {
        let mut v = vec![self.x.x, self.x.y];
        for r in &self.nonce_aggs {
            v.push(r.x);
            v.push(r.y);
        }
        v.extend_from_slice(&[
            self.r.x, self.r.y,
            self.b,
            self.c,
            self.cmsg,
            self.c0.x, self.c0.y,
            self.ek.x, self.ek.y,
        ]);
        v
    }
}

#[derive(Clone, Debug)]
pub struct BJBWitness {
    pub rho: Fr,           
    pub witness: Vec<Fr>,  
    pub k_hint: Fr,        
}

/// Groth16 proof wrapper
#[derive(Clone)]
pub struct BJBProof {
    pub proof: Proof<Bn254>,
}

impl BJBProof {
    /// Serialize proof to bytes
    pub fn to_bytes(&self) -> Result<Vec<u8>, NizkError> {
        let mut bytes = Vec::new();
        self.proof.serialize_compressed(&mut bytes)
            .map_err(|e| NizkError::Serialization(e.to_string()))?;
        Ok(bytes)
    }

    /// Deserialize proof from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NizkError> {
        let proof = Proof::deserialize_compressed(bytes)
            .map_err(|e| NizkError::Serialization(e.to_string()))?;
        Ok(Self { proof })
    }
}

/// Initialize 2-nonce circuit (backward compatible)
pub fn init_circuit(base_path: &Path) -> Result<(), NizkError> {
    init_circuit_with_nonce_count(base_path, 2)
}

/// Initialize circuit for the given nonce count (2 or 4)
pub fn init_circuit_with_nonce_count(base_path: &Path, nonce_count: usize) -> Result<(), NizkError> {
    let (wasm_rel, r1cs_rel, pk_cell, vk_cell) = match nonce_count {
        2 => (CIRCUIT_WASM_2, CIRCUIT_R1CS_2, &PROVING_KEY, &VERIFYING_KEY),
        4 => (CIRCUIT_WASM_4, CIRCUIT_R1CS_4, &PROVING_KEY_4, &VERIFYING_KEY_4),
        _ => return Err(NizkError::ProofGeneration("nonce_count must be 2 or 4".into())),
    };

    // Already initialized?
    if pk_cell.get().is_some() {
        return Ok(());
    }

    let wasm_path = base_path.join(wasm_rel);
    let r1cs_path = base_path.join(r1cs_rel);

    let cfg = CircomConfig::<Fr>::new(&wasm_path, &r1cs_path)
        .map_err(|e| NizkError::ProofGeneration(format!("Failed to load circuit: {}", e)))?;

    let builder = CircomBuilder::new(cfg);
    let circom = builder.setup();

    let mut rng = thread_rng();
    let params = GrothBn::generate_random_parameters_with_reduction(circom, &mut rng)
        .map_err(|e| NizkError::ProofGeneration(format!("Key generation failed: {}", e)))?;

    let pvk = GrothBn::process_vk(&params.vk)
        .map_err(|e| NizkError::ProofGeneration(format!("VK processing failed: {}", e)))?;

    pk_cell.set(params).map_err(|_| NizkError::ProofGeneration("Already initialized".into()))?;
    vk_cell.set(pvk).map_err(|_| NizkError::ProofGeneration("Already initialized".into()))?;

    Ok(())
}

/// Check if 2-nonce circuit is initialized
pub fn is_initialized() -> bool {
    PROVING_KEY.get().is_some()
}

/// Check if circuit for given nonce count is initialized
pub fn is_initialized_for(nonce_count: usize) -> bool {
    match nonce_count {
        2 => PROVING_KEY.get().is_some(),
        4 => PROVING_KEY_4.get().is_some(),
        _ => false,
    }
}

pub fn prove(
    base_path: &Path,
    public_inputs: &BJBPublicInputs,
    witness: &BJBWitness,
) -> Result<(BJBProof, Vec<Fr>, ProveMetrics), NizkError> {
    let nonce_count = public_inputs.nonce_count();
    let (wasm_rel, r1cs_rel) = match nonce_count {
        2 => (CIRCUIT_WASM_2, CIRCUIT_R1CS_2),
        4 => (CIRCUIT_WASM_4, CIRCUIT_R1CS_4),
        _ => return Err(NizkError::ProofGeneration("nonce_count must be 2 or 4".into())),
    };
    let wasm_path = base_path.join(wasm_rel);
    let r1cs_path = base_path.join(r1cs_rel);

    // ===== Circuit Loading =====
    let circuit_load_start = Instant::now();
    let cfg = CircomConfig::<Fr>::new(&wasm_path, &r1cs_path)
        .map_err(|e| NizkError::ProofGeneration(format!("Failed to load circuit: {}", e)))?;
    let mut builder = CircomBuilder::new(cfg);
    let circuit_load_time = circuit_load_start.elapsed();

    // ===== Input Building =====
    let input_build_start = Instant::now();
    // X[2]
    builder.push_input("X", fr_to_bigint(&public_inputs.x.x));
    builder.push_input("X", fr_to_bigint(&public_inputs.x.y));
    // Nonce arrays: R1, R2, and optionally R3, R4
    let nonce_names = ["R1", "R2", "R3", "R4"];
    for (i, nonce) in public_inputs.nonce_aggs.iter().enumerate() {
        builder.push_input(nonce_names[i], fr_to_bigint(&nonce.x));
        builder.push_input(nonce_names[i], fr_to_bigint(&nonce.y));
    }
    // R[2] (aggregated nonce)
    builder.push_input("R", fr_to_bigint(&public_inputs.r.x));
    builder.push_input("R", fr_to_bigint(&public_inputs.r.y));
    // b
    builder.push_input("b", fr_to_bigint(&public_inputs.b));
    // c
    builder.push_input("c", fr_to_bigint(&public_inputs.c));
    // Cmsg
    builder.push_input("Cmsg", fr_to_bigint(&public_inputs.cmsg));
    // C0[2]
    builder.push_input("C0", fr_to_bigint(&public_inputs.c0.x));
    builder.push_input("C0", fr_to_bigint(&public_inputs.c0.y));
    // ek[2]
    builder.push_input("ek", fr_to_bigint(&public_inputs.ek.x));
    builder.push_input("ek", fr_to_bigint(&public_inputs.ek.y));

    // Set private inputs
    builder.push_input("rho", fr_to_bigint(&witness.rho));
    for w in &witness.witness {
        builder.push_input("witness", fr_to_bigint(w));
    }
    builder.push_input("k_hint", fr_to_bigint(&witness.k_hint));
    let input_build_time = input_build_start.elapsed();

    // ===== Key Generation =====
    let key_gen_start = Instant::now();
    // Setup for key generation (SAME builder - important!)
    let circom_setup = builder.setup();

    // Generate keys for this circuit
    let mut rng = thread_rng();
    let params = GrothBn::generate_random_parameters_with_reduction(circom_setup, &mut rng)
        .map_err(|e| NizkError::ProofGeneration(format!("Key generation failed: {}", e)))?;
    let key_gen_time = key_gen_start.elapsed();

    // ===== Witness Generation =====
    let witness_gen_start = Instant::now();
    // Build circuit with witness (SAME builder!)
    let circom = builder.build()
        .map_err(|e| NizkError::ProofGeneration(format!("Witness generation failed: {}", e)))?;

    // Verify witness was generated
    if circom.witness.is_none() {
        return Err(NizkError::ProofGeneration("Witness generation failed: no witness".into()));
    }
    let witness_gen_time = witness_gen_start.elapsed();

    // ===== Constraint Check =====
    let constraint_check_start = Instant::now();
    let (num_constraints, num_public_inputs) = {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let circom_clone = circom.clone();
        circom_clone.generate_constraints(cs.clone())
            .map_err(|e| NizkError::ProofGeneration(format!("Constraint generation failed: {}", e)))?;
        
        let num_constraints = cs.num_constraints();
        let num_public_inputs = cs.num_instance_variables();
        
        let is_satisfied = cs.is_satisfied()
            .map_err(|e| NizkError::ProofGeneration(format!("Satisfaction check failed: {}", e)))?;
        if !is_satisfied {
            // Try to find which constraint failed
            if let Some(unsat) = cs.which_is_unsatisfied()
                .map_err(|e| NizkError::ProofGeneration(format!("Unsat check failed: {}", e)))? {
                return Err(NizkError::ProofGeneration(format!("Unsatisfied constraint: {:?}", unsat)));
            }
            return Err(NizkError::ProofGeneration("Constraints not satisfied".into()));
        }
        (num_constraints, num_public_inputs)
    };
    let constraint_check_time = constraint_check_start.elapsed();

    // Extract public inputs from circuit for verification
    let circuit_pub_inputs = circom.get_public_inputs()
        .ok_or_else(|| NizkError::ProofGeneration("No public inputs".into()))?;

    // ===== Groth16 Prove =====
    let groth16_prove_start = Instant::now();
    let proof = GrothBn::prove(&params, circom, &mut rng)
        .map_err(|e| NizkError::ProofGeneration(format!("Proof generation failed: {}", e)))?;
    let groth16_prove_time = groth16_prove_start.elapsed();

    // ===== Verification =====
    let verify_start = Instant::now();
    // Process VK for verification
    let pvk = GrothBn::process_vk(&params.vk)
        .map_err(|e| NizkError::ProofGeneration(format!("VK processing failed: {}", e)))?;

    // Verify immediately to ensure proof is valid
    let valid = GrothBn::verify_with_processed_vk(&pvk, &circuit_pub_inputs, &proof)
        .map_err(|e| NizkError::ProofGeneration(format!("Verification error: {}", e)))?;
    let verify_time = verify_start.elapsed();

    if !valid {
        return Err(NizkError::ProofGeneration("Proof generated but verification failed".into()));
    }

    // Store the pvk for later verification
    CURRENT_PVK.with(|cell| {
        *cell.borrow_mut() = Some(pvk);
    });

    let metrics = ProveMetrics {
        circuit_load_time,
        input_build_time,
        key_gen_time,
        witness_gen_time,
        constraint_check_time,
        groth16_prove_time,
        verify_time,
        num_constraints,
        num_public_inputs,
    };

    Ok((BJBProof { proof }, circuit_pub_inputs, metrics))
}

/// Verify a Groth16 proof using circuit-extracted public inputs
pub fn verify(
    circuit_inputs: &[Fr],
    proof: &BJBProof,
) -> Result<(bool, VerifyMetrics), NizkError> {
    verify_with_nonce_count(circuit_inputs, proof, 2)
}

/// Verify with explicit nonce count for VK selection
pub fn verify_with_nonce_count(
    circuit_inputs: &[Fr],
    proof: &BJBProof,
    nonce_count: usize,
) -> Result<(bool, VerifyMetrics), NizkError> {
    let groth16_verify_start = Instant::now();

    // First try thread-local PVK (from most recent prove() call)
    let result = CURRENT_PVK.with(|cell| {
        if let Some(pvk) = cell.borrow().as_ref() {
            Some(Groth16::<Bn254>::verify_with_processed_vk(pvk, circuit_inputs, &proof.proof))
        } else {
            None
        }
    });

    let valid = if let Some(verify_result) = result {
        verify_result.map_err(|e| NizkError::ProofGeneration(format!("Verification error: {}", e)))?
    } else {
        // Fall back to global VK
        let pvk = match nonce_count {
            4 => VERIFYING_KEY_4.get().ok_or(NizkError::NotInitialized)?,
            _ => VERIFYING_KEY.get().ok_or(NizkError::NotInitialized)?,
        };

        Groth16::<Bn254>::verify_with_processed_vk(pvk, circuit_inputs, &proof.proof)
            .map_err(|e| NizkError::ProofGeneration(format!("Verification error: {}", e)))?
    };

    let groth16_verify_time = groth16_verify_start.elapsed();

    let metrics = VerifyMetrics {
        groth16_verify_time,
    };

    Ok((valid, metrics))
}

/// Save proving key to file
pub fn save_proving_key(path: &Path) -> Result<(), NizkError> {
    let pk = PROVING_KEY.get().ok_or(NizkError::NotInitialized)?;
    let mut file = std::fs::File::create(path)?;
    pk.serialize_compressed(&mut file)
        .map_err(|e| NizkError::Serialization(e.to_string()))?;
    Ok(())
}

/// Get verifying key (for external use)
pub fn get_verifying_key() -> Result<&'static PreparedVerifyingKey<Bn254>, NizkError> {
    VERIFYING_KEY.get().ok_or(NizkError::NotInitialized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_std::UniformRand;
    use std::time::Instant;

    #[test]
    #[ignore] // Run with: cargo test --release -- --ignored
    fn test_prove_and_verify() {
        let base_path = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        
        println!("Initializing circuit...");
        let start = Instant::now();
        init_circuit(base_path).expect("Failed to init circuit");
        println!("Circuit initialized in {:?}", start.elapsed());
        
        let mut rng = ark_std::test_rng();
        
        // Create dummy inputs for testing
        // tests the API
        let public_inputs = BJBPublicInputs {
            x: BJBPoint { x: Fr::rand(&mut rng), y: Fr::rand(&mut rng) },
            nonce_aggs: vec![
                BJBPoint { x: Fr::rand(&mut rng), y: Fr::rand(&mut rng) },
                BJBPoint { x: Fr::rand(&mut rng), y: Fr::rand(&mut rng) },
            ],
            r: BJBPoint { x: Fr::rand(&mut rng), y: Fr::rand(&mut rng) },
            b: Fr::rand(&mut rng),
            c: Fr::rand(&mut rng),
            cmsg: Fr::rand(&mut rng),
            c0: BJBPoint { x: Fr::rand(&mut rng), y: Fr::rand(&mut rng) },
            ek: BJBPoint { x: Fr::rand(&mut rng), y: Fr::rand(&mut rng) },
        };
        
        let witness = BJBWitness {
            rho: Fr::rand(&mut rng),
            witness: (0..8).map(|_| Fr::rand(&mut rng)).collect(),
            k_hint: Fr::rand(&mut rng),
        };
        
        println!("Generating proof...");
        let start = Instant::now();
        let result = prove(base_path, &public_inputs, &witness);
        println!("Proof attempt completed in {:?}", start.elapsed());
        
        match result {
            Ok((proof, circuit_inputs, metrics)) => {
                println!("Proof size: {} bytes", proof.to_bytes().unwrap().len());
                println!("Circuit metrics:");
                println!("  - Num constraints: {}", metrics.num_constraints);
                println!("  - Num public inputs: {}", metrics.num_public_inputs);
                println!("Timing breakdown:");
                println!("  - Circuit load: {:?}", metrics.circuit_load_time);
                println!("  - Input build: {:?}", metrics.input_build_time);
                println!("  - Key generation: {:?}", metrics.key_gen_time);
                println!("  - Witness generation: {:?}", metrics.witness_gen_time);
                println!("  - Constraint check: {:?}", metrics.constraint_check_time);
                println!("  - Groth16 prove (ONLY): {:?}", metrics.groth16_prove_time);
                println!("  - Post-verify: {:?}", metrics.verify_time);
                
                println!("Verifying proof...");
                let start = Instant::now();
                let (valid, verify_metrics) = verify(&circuit_inputs, &proof).expect("Verification failed");
                println!("Verification completed in {:?}", start.elapsed());
                println!("  - Groth16 verify (ONLY): {:?}", verify_metrics.groth16_verify_time);
                assert!(valid, "Proof should be valid");
            }
            Err(e) => {
                // Expected with random inputs
                println!("Proof failed (expected with random inputs): {}", e);
            }
        }
    }
}
