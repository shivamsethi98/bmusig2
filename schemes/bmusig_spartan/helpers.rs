use ark_secp256k1::{Affine, Projective, Fq};
use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
use ark_ff::PrimeField;
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use num_bigint::BigUint;
use num_traits::Num;

// ============================================================================
// Circuit Generator Point
// ============================================================================
// 
// CRITICAL: The circuit uses a specific generator point that differs from
// the standard secp256k1 generator. We MUST use this same point for all
// operations that the circuit will verify (C0 = G*rho, ek = G*sk, etc.)
//
// Circuit G coordinates (from bmusig2.circom):
const CIRCUIT_GX: &str = "65485170049033141755572552932091555440395722142984193594072873483228125624049";
const CIRCUIT_GY: &str = "73163377763031141032501259779738441094247887834941211187427503803434828368457";

/// Get the generator point used by the circuit (NOT the standard secp256k1 generator)
pub fn circuit_generator() -> Projective {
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

// ============================================================================
// Serialization Helpers
// ============================================================================

pub fn ark_to_bytes<T: CanonicalSerialize>(val: &T) -> Vec<u8> {
    let mut buf = Vec::new();
    val.serialize_compressed(&mut buf).unwrap();
    buf
}

pub fn ark_from_bytes<T: CanonicalDeserialize>(data: &[u8]) -> T {
    T::deserialize_compressed(data).unwrap()
}

#[cfg(feature = "metrics")]
pub fn log_size(label: &str, size: usize) {
    println!("[METRICS] {}: {} bytes", label, size);
}

#[cfg(not(feature = "metrics"))]
pub fn log_size(_label: &str, _size: usize) {}
