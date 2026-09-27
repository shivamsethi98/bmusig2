use ark_secp256k1::{Affine, Projective, Fq};
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use num_bigint::BigUint;
use num_traits::Num;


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

/// Domain tag for deriving the DHIES encryption key.
const EK_NUMS_TAG: &[u8] = b"BMuSig2/secp256k1/encryption-key";

/// Nothing-up-my-sleeve encryption key `ek`, derived by hashing to the curve
/// (try-and-increment on SHA256(tag || counter), even y). Nobody knows
/// dk = log(ek), which blindness requires: anyone holding dk could decrypt
/// the user's round-1 ciphertext and recover (m, alpha, beta, gamma).
pub fn nums_encryption_key() -> Affine {
    use ark_ff::Field;
    use sha2::{Digest, Sha256};

    for counter in 0u32.. {
        let mut hasher = Sha256::new();
        hasher.update(EK_NUMS_TAG);
        hasher.update(counter.to_le_bytes());
        let x = Fq::from_be_bytes_mod_order(&hasher.finalize());
        let rhs = x * x * x + Fq::from(7u64);
        if let Some(y) = rhs.sqrt() {
            let y = if y.into_bigint().is_even() { y } else { -y };
            let point = Affine::new_unchecked(x, y);
            debug_assert!(point.is_on_curve());
            return point;
        }
    }
    unreachable!("try-and-increment always finds a point")
}

/// Parse (x, y) little-endian coordinates into a curve point, rejecting
/// non-canonical coordinates, points off the curve and the identity.
pub fn point_from_le_bytes(x: &[u8; 32], y: &[u8; 32]) -> Option<Affine> {
    let x = Fq::from_bigint(ark_ff::BigInt::<4>(le_bytes_to_limbs(x)))?;
    let y = Fq::from_bigint(ark_ff::BigInt::<4>(le_bytes_to_limbs(y)))?;
    let point = Affine::new_unchecked(x, y);
    (point.is_on_curve() && point.is_in_correct_subgroup_assuming_on_curve()).then_some(point)
}

/// Parse a little-endian scalar, rejecting values >= q.
pub fn fr_from_le_bytes_canonical(bytes: &[u8; 32]) -> Option<ark_secp256k1::Fr> {
    ark_secp256k1::Fr::from_bigint(ark_ff::BigInt::<4>(le_bytes_to_limbs(bytes)))
}

fn le_bytes_to_limbs(bytes: &[u8; 32]) -> [u64; 4] {
    let mut limbs = [0u64; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        *limb = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    limbs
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
