// Proper add_mod_q implementation
// Verifies c = (a + b) mod q where q is BJB scalar order
// The prover provides c and k (quotient) as hints, circuit verifies

pragma circom 2.0.0;

include "../circomlib/circuits/bitify.circom";
include "../circomlib/circuits/comparators.circom";

// Modular addition verification: verifies c = (a + b) mod q
// The challenge is that a + b might overflow the field modulus p
// Solution: use chunk arithmetic to avoid overflow
template add_mod_q_v2() {
    signal input a;
    signal input b;
    signal input c_hint;  // prover provides the correct c
    signal input k_hint;  // prover provides k such that a + b = k*q + c
    signal output c;
    
    var q = 2736030358979909402780800718157159386076813972158567259200215660948447373041;
    var p = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    
    c <== c_hint;
    
    // Range check: k in [0, 15]
    component k_bits = Num2Bits(4);
    k_bits.in <== k_hint;
    
    // Range check: c < q
    signal q_minus_1_minus_c;
    q_minus_1_minus_c <== (q - 1) - c;
    component c_range = Num2Bits(252);
    c_range.in <== q_minus_1_minus_c;
    
    // To verify a + b = k*q + c without overflow, we check it in two parts:
    // Let sum = a + b (potentially > p)
    // Let kq = k * q (potentially > p)
    // We need: sum = kq + c
    //
    // If sum < p: sum_field = sum, overflow_sum = 0
    // If sum >= p: sum_field = sum - p, overflow_sum = 1
    //
    // Similarly for kq + c:
    // kq_c = kq + c
    // If kq_c < p: kq_c_field = kq_c, overflow_kq_c = 0  
    // If kq_c >= p: kq_c_field = kq_c - p, overflow_kq_c = 1
    //
    // For equality: sum = kq + c, we need:
    // sum_field = kq_c_field AND overflow_sum = overflow_kq_c
    
    // Compute overflow indicators
    signal overflow_sum;
    overflow_sum <-- (a + b >= p) ? 1 : 0;
    overflow_sum * (overflow_sum - 1) === 0;  // binary constraint
    
    signal kq;
    kq <== k_hint * q;
    
    signal overflow_kq_c;
    overflow_kq_c <-- (kq + c >= p) ? 1 : 0;
    overflow_kq_c * (overflow_kq_c - 1) === 0;  // binary constraint
    
    // Verify the equation: a + b = kq + c (with proper overflow handling)
    // In field arithmetic: (a + b) - overflow_sum * p = (kq + c) - overflow_kq_c * p
    // Rearranging: a + b - kq - c = (overflow_sum - overflow_kq_c) * p
    signal lhs;
    lhs <== a + b - kq - c;
    
    signal rhs;
    rhs <== (overflow_sum - overflow_kq_c) * p;
    
    lhs === rhs;
    
    // Also verify overflow indicators are consistent
    // If overflow_sum = 1, then a + b >= p (i.e., a + b - p >= 0 and a + b - p < p)
    // If overflow_sum = 0, then a + b < p (i.e., a + b >= 0 and a + b < p)
    
    signal sum_adjusted;
    sum_adjusted <== a + b - overflow_sum * p;
    // sum_adjusted should be in [0, p-1]
    component sum_range = Num2Bits(254);
    sum_range.in <== sum_adjusted;
    
    signal kq_c_adjusted;
    kq_c_adjusted <== kq + c - overflow_kq_c * p;
    component kq_c_range = Num2Bits(254);
    kq_c_range.in <== kq_c_adjusted;
}

component main = add_mod_q_v2();
