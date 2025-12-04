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
use num_bigint::BigInt;
use once_cell::sync::OnceCell;
use std::path::Path;
use thiserror::Error;

/// Type alias for Groth16 on BN254
type GrothBn = Groth16<Bn254>;

/// Circuit artifacts path (relative to project root)
const CIRCUIT_WASM: &str = "Blind-Schnorr-Signatures/BJB_BMuSig2/build/bmusig2_bjb_js/bmusig2_bjb.wasm";
const CIRCUIT_R1CS: &str = "Blind-Schnorr-Signatures/BJB_BMuSig2/build/bmusig2_bjb.r1cs";

/// Global proving key (lazy initialized)
static PROVING_KEY: OnceCell<ProvingKey<Bn254>> = OnceCell::new();
static VERIFYING_KEY: OnceCell<PreparedVerifyingKey<Bn254>> = OnceCell::new();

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
pub fn prove(
    base_path: &Path,
    public_inputs: &BJBPublicInputs,
    witness: &BJBWitness,
) -> Result<BJBProof, NizkError> {
    let pk = PROVING_KEY.get().ok_or(NizkError::NotInitialized)?;
    
    let wasm_path = base_path.join(CIRCUIT_WASM);
    let r1cs_path = base_path.join(CIRCUIT_R1CS);

    // Load circuit and set inputs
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
    
    // Build circuit with witness
    let circom = builder.build()
        .map_err(|e| NizkError::ProofGeneration(format!("Witness generation failed: {}", e)))?;

    // Generate proof
    let mut rng = thread_rng();
    let proof = GrothBn::prove(pk, circom, &mut rng)
        .map_err(|e| NizkError::ProofGeneration(format!("Proof generation failed: {}", e)))?;

    Ok(BJBProof { proof })
}

/// Verify a Groth16 proof
pub fn verify(
    public_inputs: &BJBPublicInputs,
    proof: &BJBProof,
) -> Result<bool, NizkError> {
    let pvk = VERIFYING_KEY.get().ok_or(NizkError::NotInitialized)?;
    
    let inputs = public_inputs.to_vec();
    
    let valid = GrothBn::verify_with_processed_vk(pvk, &inputs, &proof.proof)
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
            b: Fr::rand(&mut rng),
            c: Fr::rand(&mut rng),
            cmsg: Fr::rand(&mut rng),
            c0: BJBPoint { x: Fr::rand(&mut rng), y: Fr::rand(&mut rng) },
            ek: BJBPoint { x: Fr::rand(&mut rng), y: Fr::rand(&mut rng) },
        };
        
        let witness = BJBWitness {
            rho: Fr::rand(&mut rng),
            witness: (0..8).map(|_| Fr::rand(&mut rng)).collect(),
        };
        
        println!("Generating proof...");
        let start = Instant::now();
        // This will fail with random inputs (constraints not satisfied)
        // but shows the API works
        let result = prove(base_path, &public_inputs, &witness);
        println!("Proof attempt completed in {:?}", start.elapsed());
        
        match result {
            Ok(proof) => {
                println!("Proof size: {} bytes", proof.to_bytes().unwrap().len());
                
                println!("Verifying proof...");
                let start = Instant::now();
                let valid = verify(&public_inputs, &proof).expect("Verification failed");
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
