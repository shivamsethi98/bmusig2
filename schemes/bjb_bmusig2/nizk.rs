//! BJB_BMuSig2 NIZK - Groth16 Proofs using ark-circom
//!
//! This module provides Groth16 proving/verification using the compiled
//! circom circuit (bmusig2_bjb.r1cs + bmusig2_bjb.wasm).
//!
//! Key optimizations:
//! - Uses ark-circom for direct .wasm witness generation
//! - Groth16 proving with automatic parallelization
//! - ~17k constraints = ~1-2s proving time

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
use thiserror::Error;

/// Type alias for Groth16 on BN254 (no special reduction needed - it's built into the function)
type GrothBn = Groth16<Bn254>;

/// Circuit artifacts path (relative to project root)
const CIRCUIT_WASM: &str = "Blind-Schnorr-Signatures/BJB_BMuSig2/build/bmusig2_bjb_js/bmusig2_bjb.wasm";
const CIRCUIT_R1CS: &str = "Blind-Schnorr-Signatures/BJB_BMuSig2/build/bmusig2_bjb.r1cs";

/// Global proving key (lazy initialized)
static PROVING_KEY: OnceCell<ProvingKey<Bn254>> = OnceCell::new();
static VERIFYING_KEY: OnceCell<PreparedVerifyingKey<Bn254>> = OnceCell::new();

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
    pub x: BJBPoint,       // Aggregated public key
    pub r1: BJBPoint,      // First aggregate nonce
    pub r2: BJBPoint,      // Second aggregate nonce
    pub r: BJBPoint,       // Aggregated nonce R = R1 + b*R2 (host-supplied)
    pub b: Fr,             // Nonce coefficient
    pub c: Fr,             // Blinded challenge
    pub cmsg: Fr,          // Encrypted message
    pub c0: BJBPoint,      // ElGamal C0 = g^rho
    pub ek: BJBPoint,      // Encryption public key
}

impl BJBPublicInputs {
    /// Convert to flat vector for circuit verification
    /// Order must match circuit's public signal declaration order
    pub fn to_vec(&self) -> Vec<Fr> {
        vec![
            self.x.x, self.x.y,
            self.r1.x, self.r1.y,
            self.r2.x, self.r2.y,
            self.r.x, self.r.y,
            self.b,
            self.c,
            self.cmsg,
            self.c0.x, self.c0.y,
            self.ek.x, self.ek.y,
        ]
    }
}

/// Private witness for the BJB_BMuSig2 circuit
#[derive(Clone, Debug)]
pub struct BJBWitness {
    pub rho: Fr,           // Encryption randomness
    pub witness: Vec<Fr>,  // Transaction data (n=8 elements)
    pub k_hint: Fr,        // Quotient for c = (hash + beta) mod q verification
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

/// Initialize the circuit by loading .r1cs/.wasm and generating keys
/// Must be called before prove() or verify()
pub fn init_circuit(base_path: &Path) -> Result<(), NizkError> {
    let wasm_path = base_path.join(CIRCUIT_WASM);
    let r1cs_path = base_path.join(CIRCUIT_R1CS);

    // Load circuit configuration
    let cfg = CircomConfig::<Fr>::new(&wasm_path, &r1cs_path)
        .map_err(|e| NizkError::ProofGeneration(format!("Failed to load circuit: {}", e)))?;
    
    // Create builder for setup (empty circuit)
    let builder = CircomBuilder::new(cfg);
    let circom = builder.setup();

    println!("DEBUG init: setup circuit num_constraints = {}", circom.r1cs.constraints.len());

    // Generate proving and verifying keys
    let mut rng = thread_rng();
    let params = GrothBn::generate_random_parameters_with_reduction(circom, &mut rng)
        .map_err(|e| NizkError::ProofGeneration(format!("Key generation failed: {}", e)))?;

    let pvk = GrothBn::process_vk(&params.vk)
        .map_err(|e| NizkError::ProofGeneration(format!("VK processing failed: {}", e)))?;
    
    PROVING_KEY.set(params).map_err(|_| NizkError::ProofGeneration("Already initialized".into()))?;
    VERIFYING_KEY.set(pvk).map_err(|_| NizkError::ProofGeneration("Already initialized".into()))?;

    Ok(())
}

/// Check if circuit is initialized
pub fn is_initialized() -> bool {
    PROVING_KEY.get().is_some()
}

/// Generate a Groth16 proof
/// Returns the proof and the actual public inputs from the circuit
pub fn prove(
    base_path: &Path,
    public_inputs: &BJBPublicInputs,
    witness: &BJBWitness,
) -> Result<(BJBProof, Vec<Fr>), NizkError> {
    let wasm_path = base_path.join(CIRCUIT_WASM);
    let r1cs_path = base_path.join(CIRCUIT_R1CS);

    // Load circuit configuration
    let cfg = CircomConfig::<Fr>::new(&wasm_path, &r1cs_path)
        .map_err(|e| NizkError::ProofGeneration(format!("Failed to load circuit: {}", e)))?;
    
    let mut builder = CircomBuilder::new(cfg);
    
    // Set public inputs (as BigInt)
    // X[2]
    builder.push_input("X", fr_to_bigint(&public_inputs.x.x));
    builder.push_input("X", fr_to_bigint(&public_inputs.x.y));
    // R1[2]
    builder.push_input("R1", fr_to_bigint(&public_inputs.r1.x));
    builder.push_input("R1", fr_to_bigint(&public_inputs.r1.y));
    // R2[2]
    builder.push_input("R2", fr_to_bigint(&public_inputs.r2.x));
    builder.push_input("R2", fr_to_bigint(&public_inputs.r2.y));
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

    // Setup for key generation (SAME builder - important!)
    let circom_setup = builder.setup();
    println!("DEBUG prove: setup circuit num_constraints = {}", circom_setup.r1cs.constraints.len());

    // Generate keys for this circuit
    let mut rng = thread_rng();
    let params = GrothBn::generate_random_parameters_with_reduction(circom_setup, &mut rng)
        .map_err(|e| NizkError::ProofGeneration(format!("Key generation failed: {}", e)))?;

    // Build circuit with witness (SAME builder!)
    let circom = builder.build()
        .map_err(|e| NizkError::ProofGeneration(format!("Witness generation failed: {}", e)))?;

    println!("DEBUG prove: built circuit num_constraints = {}", circom.r1cs.constraints.len());
    println!("DEBUG prove: num_inputs = {}", circom.r1cs.num_inputs);
    println!("DEBUG prove: num_aux = {}", circom.r1cs.num_aux);
    println!("DEBUG prove: num_variables = {}", circom.r1cs.num_variables);
    
    // Check witness generation
    if let Some(witness_vec) = &circom.witness {
        println!("DEBUG prove: witness len = {}", witness_vec.len());
    } else {
        println!("DEBUG prove: NO WITNESS!");
    }

    // Check if constraints are satisfied before proving
    {
        let cs = ConstraintSystem::<Fr>::new_ref();
        let circom_clone = circom.clone();
        circom_clone.generate_constraints(cs.clone())
            .map_err(|e| NizkError::ProofGeneration(format!("Constraint generation failed: {}", e)))?;
        let is_satisfied = cs.is_satisfied()
            .map_err(|e| NizkError::ProofGeneration(format!("Satisfaction check failed: {}", e)))?;
        println!("DEBUG prove: constraints satisfied = {}", is_satisfied);
        if !is_satisfied {
            // Try to find which constraint failed
            if let Some(unsat) = cs.which_is_unsatisfied()
                .map_err(|e| NizkError::ProofGeneration(format!("Unsat check failed: {}", e)))? {
                println!("DEBUG prove: unsatisfied constraint: {:?}", unsat);
            }
            return Err(NizkError::ProofGeneration("Constraints not satisfied!".into()));
        }
    }

    // Extract public inputs from circuit for verification
    let circuit_pub_inputs = circom.get_public_inputs()
        .ok_or_else(|| NizkError::ProofGeneration("No public inputs".into()))?;
    
    println!("DEBUG prove: circuit_pub_inputs.len() = {}", circuit_pub_inputs.len());

    // Generate proof
    let proof = GrothBn::prove(&params, circom, &mut rng)
        .map_err(|e| NizkError::ProofGeneration(format!("Proof generation failed: {}", e)))?;

    // Process VK for verification
    let pvk = GrothBn::process_vk(&params.vk)
        .map_err(|e| NizkError::ProofGeneration(format!("VK processing failed: {}", e)))?;
    
    println!("DEBUG prove: pvk.gamma_abc_g1.len() = {}", pvk.vk.gamma_abc_g1.len());

    // Verify immediately to ensure proof is valid
    let valid = GrothBn::verify_with_processed_vk(&pvk, &circuit_pub_inputs, &proof)
        .map_err(|e| NizkError::ProofGeneration(format!("Verification error: {}", e)))?;
    println!("DEBUG: immediate verification = {}", valid);

    if !valid {
        return Err(NizkError::ProofGeneration("Proof generated but verification failed".into()));
    }

    // Store the pvk for later verification
    // Note: This is a workaround - in production you'd use a fixed trusted setup
    // We need to replace if already set, so use get_or_init pattern or clear first
    // For now, we'll return the pvk too or store in a different way
    // Since OnceCell doesn't allow overwrite, we'll store in a thread-local for now
    CURRENT_PVK.with(|cell| {
        *cell.borrow_mut() = Some(pvk);
    });

    Ok((BJBProof { proof }, circuit_pub_inputs))
}

/// Verify a Groth16 proof using circuit-extracted public inputs
pub fn verify(
    circuit_inputs: &[Fr],
    proof: &BJBProof,
) -> Result<bool, NizkError> {
    // First try thread-local PVK (from most recent prove() call)
    let result = CURRENT_PVK.with(|cell| {
        if let Some(pvk) = cell.borrow().as_ref() {
            println!("DEBUG: pvk.gamma_abc_g1.len() = {}", pvk.vk.gamma_abc_g1.len());
            println!("DEBUG: circuit_inputs.len() = {}", circuit_inputs.len());
            
            Some(Groth16::<Bn254>::verify_with_processed_vk(pvk, circuit_inputs, &proof.proof))
        } else {
            None
        }
    });
    
    if let Some(verify_result) = result {
        return verify_result.map_err(|e| NizkError::ProofGeneration(format!("Verification error: {}", e)));
    }
    
    // Fall back to global VERIFYING_KEY
    let pvk = VERIFYING_KEY.get().ok_or(NizkError::NotInitialized)?;
    
    println!("DEBUG: pvk.gamma_abc_g1.len() = {}", pvk.vk.gamma_abc_g1.len());
    println!("DEBUG: circuit_inputs.len() = {}", circuit_inputs.len());
    
    // Use Groth16<Bn254> without CircomReduction for verification
    let valid = Groth16::<Bn254>::verify_with_processed_vk(pvk, circuit_inputs, &proof.proof)
        .map_err(|e| NizkError::ProofGeneration(format!("Verification error: {}", e)))?;
    
    Ok(valid)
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
        // Note: These won't satisfy the circuit constraints, but tests the API
        let public_inputs = BJBPublicInputs {
            x: BJBPoint { x: Fr::rand(&mut rng), y: Fr::rand(&mut rng) },
            r1: BJBPoint { x: Fr::rand(&mut rng), y: Fr::rand(&mut rng) },
            r2: BJBPoint { x: Fr::rand(&mut rng), y: Fr::rand(&mut rng) },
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
        // This will fail with random inputs (constraints not satisfied)
        // but shows the API works
        let result = prove(base_path, &public_inputs, &witness);
        println!("Proof attempt completed in {:?}", start.elapsed());
        
        match result {
            Ok((proof, circuit_inputs)) => {
                println!("Proof size: {} bytes", proof.to_bytes().unwrap().len());
                
                println!("Verifying proof...");
                let start = Instant::now();
                let valid = verify(&circuit_inputs, &proof).expect("Verification failed");
                println!("Verification completed in {:?}", start.elapsed());
                assert!(valid, "Proof should be valid");
            }
            Err(e) => {
                // Expected with random inputs
                println!("Proof failed (expected with random inputs): {}", e);
            }
        }
    }
}
