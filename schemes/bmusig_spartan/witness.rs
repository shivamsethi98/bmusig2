//! WASM Witness Calculator for Circom circuits
//!
//! This module uses wasmtime to execute the compiled circom WASM witness calculator
//! to compute the full R1CS witness from circuit inputs.

use std::collections::HashMap;
use std::path::Path;
use wasmtime::*;
use num_bigint::{BigInt, BigUint};
use num_traits::Num;

/// Field prime for secq256k1 (the ZK circuit field)
/// q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
const SECQ_PRIME: &str = "115792089237316195423570985008687907852837564279074904382605163141518161494337";

/// Number of 32-bit limbs per field element (256 bits / 32 = 8 limbs)
const N32: usize = 8;

/// Error type for witness calculation
#[derive(Debug)]
pub struct WitnessError(pub String);

impl std::fmt::Display for WitnessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WitnessError: {}", self.0)
    }
}

impl std::error::Error for WitnessError {}

/// FNV-1a hash function (same as JS witness_calculator)
fn fnv_hash(s: &str) -> (u32, u32) {
    let mut hash: u64 = 0xCBF29CE484222325;
    for c in s.bytes() {
        hash ^= c as u64;
        hash = hash.wrapping_mul(0x100000001B3);
    }
    let msb = ((hash >> 32) & 0xFFFFFFFF) as u32;
    let lsb = (hash & 0xFFFFFFFF) as u32;
    (msb, lsb)
}

/// Convert BigInt-like string to array of 32-bit limbs (little-endian, reversed for WASM)
fn bigint_to_limbs(value: &str, n_limbs: usize) -> Vec<u32> {
    let big = if value.starts_with("0x") || value.starts_with("0X") {
        BigUint::from_str_radix(&value[2..], 16).unwrap_or_default()
    } else {
        value.parse::<BigUint>().unwrap_or_default()
    };
    
    let bytes = big.to_bytes_le();
    let mut limbs = vec![0u32; n_limbs];
    
    for (i, chunk) in bytes.chunks(4).enumerate() {
        if i >= n_limbs {
            break;
        }
        let mut arr = [0u8; 4];
        arr[..chunk.len()].copy_from_slice(chunk);
        limbs[i] = u32::from_le_bytes(arr);
    }
    
    limbs
}

/// Normalize value modulo prime
fn normalize(value: &str, prime: &str) -> String {
    let v = if value.starts_with("0x") || value.starts_with("0X") {
        BigInt::from_str_radix(&value[2..], 16).unwrap_or_default()
    } else if value.starts_with("-") {
        -value[1..].parse::<BigInt>().unwrap_or_default()
    } else {
        value.parse::<BigInt>().unwrap_or_default()
    };
    
    let p = prime.parse::<BigInt>().unwrap_or_default();
    let mut result = v % &p;
    if result < BigInt::from(0) {
        result += p;
    }
    result.to_string()
}

/// Input signals for the BMuSig2 circuit
#[derive(Clone, Debug)]
pub struct CircuitInput {
    /// Signal name to values mapping
    pub signals: HashMap<String, Vec<String>>,
}

impl CircuitInput {
    pub fn new() -> Self {
        Self {
            signals: HashMap::new(),
        }
    }
    
    /// Add a scalar signal
    pub fn add_signal(&mut self, name: &str, value: &str) {
        self.signals.insert(name.to_string(), vec![value.to_string()]);
    }
    
    /// Add an array signal
    pub fn add_array(&mut self, name: &str, values: &[String]) {
        self.signals.insert(name.to_string(), values.to_vec());
    }
}

/// Calculate witness from inputs using the WASM calculator (wasmtime)
pub fn calculate_witness(
    wasm_path: &Path,
    input: &CircuitInput,
) -> Result<Vec<[u8; 32]>, WitnessError> {
    // Read WASM bytes
    let wasm_bytes = std::fs::read(wasm_path)
        .map_err(|e| WitnessError(format!("Failed to read WASM file: {}", e)))?;
    
    // Create wasmtime engine and store
    let engine = Engine::default();
    let mut store = Store::new(&engine, WasmState::new());
    
    // Compile the module
    let module = Module::new(&engine, &wasm_bytes)
        .map_err(|e| WitnessError(format!("Failed to compile WASM: {}", e)))?;
    
    // Create linker with runtime functions
    let mut linker = Linker::new(&engine);
    
    // Add runtime.exceptionHandler - uses Arc+Mutex to track error across threads
    use std::sync::{Arc, Mutex};
    let circuit_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let circuit_error_clone = circuit_error.clone();
    
    linker.func_wrap("runtime", "exceptionHandler", move |code: i32| {
        let err = match code {
            1 => "Signal not found",
            2 => "Too many signals set",
            3 => "Signal already set",
            4 => "Assert Failed",
            5 => "Not enough memory",
            6 => "Input signal array access exceeds the size",
            _ => "Unknown error",
        };
        eprintln!("Circuit exception: {}", err);
        if let Ok(mut guard) = circuit_error_clone.lock() {
            *guard = Some(format!("Circuit exception (code {}): {}", code, err));
        }
    }).map_err(|e| WitnessError(format!("Failed to add exceptionHandler: {}", e)))?;
    
    // Add runtime.printErrorMessage (no-op for now)
    linker.func_wrap("runtime", "printErrorMessage", || {})
        .map_err(|e| WitnessError(format!("Failed to add printErrorMessage: {}", e)))?;
    
    // Add runtime.writeBufferMessage (no-op for now)
    linker.func_wrap("runtime", "writeBufferMessage", || {})
        .map_err(|e| WitnessError(format!("Failed to add writeBufferMessage: {}", e)))?;
    
    // Add runtime.showSharedRWMemory (no-op for now)
    linker.func_wrap("runtime", "showSharedRWMemory", || {})
        .map_err(|e| WitnessError(format!("Failed to add showSharedRWMemory: {}", e)))?;
    
    // Instantiate
    let instance = linker.instantiate(&mut store, &module)
        .map_err(|e| WitnessError(format!("Failed to instantiate WASM: {}", e)))?;
    
    // Get exported functions
    let init = instance.get_typed_func::<i32, ()>(&mut store, "init")
        .map_err(|e| WitnessError(format!("Failed to get init: {}", e)))?;
    
    let get_field_num_len32 = instance.get_typed_func::<(), i32>(&mut store, "getFieldNumLen32")
        .map_err(|e| WitnessError(format!("Failed to get getFieldNumLen32: {}", e)))?;
    
    let write_shared_rw_memory = instance.get_typed_func::<(i32, i32), ()>(&mut store, "writeSharedRWMemory")
        .map_err(|e| WitnessError(format!("Failed to get writeSharedRWMemory: {}", e)))?;
    
    let read_shared_rw_memory = instance.get_typed_func::<i32, i32>(&mut store, "readSharedRWMemory")
        .map_err(|e| WitnessError(format!("Failed to get readSharedRWMemory: {}", e)))?;
    
    let get_input_signal_size = instance.get_typed_func::<(i32, i32), i32>(&mut store, "getInputSignalSize")
        .map_err(|e| WitnessError(format!("Failed to get getInputSignalSize: {}", e)))?;
    
    let set_input_signal = instance.get_typed_func::<(i32, i32, i32), ()>(&mut store, "setInputSignal")
        .map_err(|e| WitnessError(format!("Failed to get setInputSignal: {}", e)))?;
    
    let get_witness_size = instance.get_typed_func::<(), i32>(&mut store, "getWitnessSize")
        .map_err(|e| WitnessError(format!("Failed to get getWitnessSize: {}", e)))?;
    
    let get_witness = instance.get_typed_func::<i32, ()>(&mut store, "getWitness")
        .map_err(|e| WitnessError(format!("Failed to get getWitness: {}", e)))?;
    
    // Initialize the circuit
    init.call(&mut store, 0)
        .map_err(|e| WitnessError(format!("Failed to init circuit: {}", e)))?;
    
    // Get field element size in 32-bit limbs
    let n32 = get_field_num_len32.call(&mut store, ())
        .map_err(|e| WitnessError(format!("Failed to get field size: {}", e)))? as usize;
    
    // Set input signals
    for (signal_name, values) in &input.signals {
        let (h_msb, h_lsb) = fnv_hash(signal_name);
        
        let signal_size = get_input_signal_size.call(&mut store, (h_msb as i32, h_lsb as i32))
            .map_err(|e| WitnessError(format!("Failed to get signal size for {}: {}", signal_name, e)))?;
        
        if signal_size < 0 {
            return Err(WitnessError(format!("Signal '{}' not found in circuit", signal_name)));
        }
        
        if values.len() != signal_size as usize {
            return Err(WitnessError(format!(
                "Signal '{}' expects {} values, got {}",
                signal_name, signal_size, values.len()
            )));
        }
        
        for (i, value) in values.iter().enumerate() {
            let normalized = normalize(value, SECQ_PRIME);
            let limbs = bigint_to_limbs(&normalized, n32);
            
            // Write value to shared memory
            // JS uses big-endian array (MSB first) and writes arrFr[n32-1-j] at position j
            // This puts LSB at position 0, MSB at position n32-1
            // Our limbs are little-endian (LSB first), so we write limbs[j] at position j
            for j in 0..n32 {
                write_shared_rw_memory.call(&mut store, (j as i32, limbs[j] as i32))
                    .map_err(|e| WitnessError(format!("Failed to write memory: {}", e)))?;
            }
            
            // Set the input signal
            set_input_signal.call(&mut store, (h_msb as i32, h_lsb as i32, i as i32))
                .map_err(|e| WitnessError(format!("Failed to set signal {}: {}", signal_name, e)))?;
            
            // Check for circuit error after each signal set
            if let Ok(guard) = circuit_error.lock() {
                if let Some(err) = guard.as_ref() {
                    return Err(WitnessError(format!("Error setting signal '{}[{}]': {}", signal_name, i, err)));
                }
            }
        }
    }
    
    // Get the witness
    let witness_size = get_witness_size.call(&mut store, ())
        .map_err(|e| WitnessError(format!("Failed to get witness size: {}", e)))? as usize;
    
    let mut witness: Vec<[u8; 32]> = Vec::with_capacity(witness_size);
    
    for i in 0..witness_size {
        get_witness.call(&mut store, i as i32)
            .map_err(|e| WitnessError(format!("Failed to get witness {}: {}", i, e)))?;
        
        // Read from shared memory
        // Memory has LSB at position 0, MSB at position n32-1
        // Read directly into little-endian limbs array
        let mut limbs = vec![0u32; n32];
        for j in 0..n32 {
            let val = read_shared_rw_memory.call(&mut store, j as i32)
                .map_err(|e| WitnessError(format!("Failed to read memory: {}", e)))?;
            limbs[j] = val as u32;
        }
        
        // Convert limbs to bytes (already little-endian)
        let mut bytes = [0u8; 32];
        for (k, limb) in limbs.iter().enumerate() {
            if k * 4 + 4 <= 32 {
                bytes[k * 4..k * 4 + 4].copy_from_slice(&limb.to_le_bytes());
            }
        }
        witness.push(bytes);
    }
    
    // Check if circuit threw an exception during computation
    if let Ok(guard) = circuit_error.lock() {
        if let Some(err) = guard.as_ref() {
            return Err(WitnessError(err.clone()));
        }
    }
    
    Ok(witness)
}

/// State holder for WASM runtime (currently empty, could hold message buffer)
struct WasmState {
    // Could add message buffer, error state, etc.
}

impl WasmState {
    fn new() -> Self {
        Self {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_fnv_hash() {
        // Test known hash values
        let (msb, lsb) = fnv_hash("rho");
        println!("fnv_hash('rho') = {:08x}{:08x}", msb, lsb);
        assert!(msb != 0 || lsb != 0);
    }
    
    #[test]
    fn test_bigint_conversion() {
        let limbs = bigint_to_limbs("123456789", 8);
        assert_eq!(limbs[0], 123456789);
        assert!(limbs[1..].iter().all(|&x| x == 0));
    }
    
    #[test]
    fn test_normalize() {
        // Test positive number
        let n = normalize("100", SECQ_PRIME);
        assert_eq!(n, "100");
        
        // Test number equal to prime
        let n = normalize(SECQ_PRIME, SECQ_PRIME);
        assert_eq!(n, "0");
    }
}
