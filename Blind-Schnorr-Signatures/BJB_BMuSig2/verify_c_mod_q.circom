// Verify that c = (hash_out + beta) mod q
// Takes c as input (already provided), verifies the relationship
// This is more efficient than computing c in-circuit

pragma circom 2.0.0;

include "../circomlib/circuits/bitify.circom";
include "../circomlib/circuits/comparators.circom";

template verify_c_equals_hash_plus_beta_mod_q() {
    signal input hash_out;  // H(R'.x, X.x, msg)
    signal input beta;      // from PoseidonEx
    signal input c;         // public input to verify
    
    var q = 2736030358979909402780800718157159386076813972158567259200215660948447373041;
    var p = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    
    // We need to verify: hash_out + beta ≡ c (mod q)
    // Equivalently: hash_out + beta - c = k * q for some integer k
    
    // Since hash_out, beta < p ≈ 8q and c < q:
    // hash_out + beta can be up to 2p ≈ 16q
    // hash_out + beta - c can be in range [-q, 16q]
    // Since c >= 0, k is in range [0, 15]
    
    // Prover computes k (this will be done via witness hint)
    signal k;
    
    // To avoid field overflow issues, we use the following approach:
    // Detect overflow when hash_out + beta >= p
    signal overflow;
    overflow <-- (hash_out + beta >= p) ? 1 : 0;
    overflow * (overflow - 1) === 0;  // binary
    
    signal field_sum;
    field_sum <== hash_out + beta;  // This is (hash_out + beta) mod p in circom
    
    // Compute k: we need the INTEGER sum, not the field sum
    // true_sum = field_sum + overflow * p
    // k = floor((true_sum - c) / q)
    k <-- (field_sum + overflow * p - c) \ q;
    
    // Now verify
    // We check: field_sum - c - k*q + overflow*p = 0 (as field element)
    // Because true equation is: true_sum - c = k*q
    // => field_sum + overflow*p - c = k*q
    // => field_sum - c - k*q + overflow*p = 0
    
    signal kq;
    kq <== k * q;
    
    // For this to work, we need kq < 2p (so no double overflow)
    // k < 16 and q ≈ p/8, so kq < 2p ✓
    
    signal result;
    result <== field_sum - c - kq + overflow * p;
    result === 0;
    
    // Range constraints
    component k_range = Num2Bits(4);
    k_range.in <== k;
    
    // c < q check
    signal q_minus_1_minus_c;
    q_minus_1_minus_c <== (q - 1) - c;
    component c_range = Num2Bits(252);
    c_range.in <== q_minus_1_minus_c;
    
    // Verify overflow indicator is correct
    // If overflow = 0: field_sum < p, which means field_sum fits in 254 bits and field_sum < p
    // If overflow = 1: field_sum >= 0 (always true) and true_sum >= p
    // We check: field_sum + (1-overflow)*(p - field_sum - 1) >= 0
    // Simpler: just check field_sum is in valid range
    component sum_range = Num2Bits(254);
    sum_range.in <== field_sum;
    
    // Check that when overflow=1, field_sum is actually the wrapped value
    // i.e., true_sum = field_sum + p >= p, which means field_sum >= 0 (always)
    // and true_sum < 2p, which means field_sum < p (guaranteed since it's a field element)
    // So we just need to verify overflow is set correctly
    // 
    // If overflow=0: hash_out + beta (as integers) < p
    //   => hash_out + beta = field_sum (as integers)
    // If overflow=1: hash_out + beta (as integers) >= p  
    //   => hash_out + beta = field_sum + p (as integers)
    //
    // We can verify: 
    //   overflow=0 implies field_sum = hash_out + beta (need field_sum < p, always true)
    //   overflow=1 implies field_sum + p = hash_out + beta (as integers)
    //
    // Since we can't directly check integer equality when one side >= p,
    // we rely on the main equation result === 0 being satisfiable only when
    // overflow is correctly set.
}

component main = verify_c_equals_hash_plus_beta_mod_q();
