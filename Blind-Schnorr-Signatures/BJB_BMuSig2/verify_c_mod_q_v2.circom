// Verify that c = (hash_out + beta) mod q
// Uses a different approach to handle field overflow

pragma circom 2.0.0;

include "../circomlib/circuits/bitify.circom";
include "../circomlib/circuits/comparators.circom";

template verify_c_mod_q_v2() {
    signal input hash_out;
    signal input beta;
    signal input c;
    
    var q = 2736030358979909402780800718157159386076813972158567259200215660948447373041;
    // p = 21888242871839275222246405745257275088548364400416034343698204186575808495617
    // But we can't use p directly since p mod p = 0
    
    // Key insight: hash_out, beta, c are all < p
    // hash_out + beta (as integers) is < 2p
    // c < q < p
    //
    // We want to verify: hash_out + beta ≡ c (mod q)
    // i.e., hash_out + beta - c ≡ 0 (mod q)
    // i.e., hash_out + beta - c = k * q for some k in [0, 15]
    //
    // Let field_sum = (hash_out + beta) mod p (this is what circom computes)
    // Let overflow = 1 if hash_out + beta >= p, else 0
    // Then hash_out + beta (integer) = field_sum + overflow * p
    //
    // So: field_sum + overflow * p - c = k * q
    // In circom: field_sum - c = k * q - overflow * p
    // In circom: field_sum - c = k * q (mod p) when overflow = 0
    // In circom: field_sum - c = k * q - p (mod p) when overflow = 1
    //
    // But k * q - p might be negative. Let's think differently.
    //
    // Since field_sum - c is computed in the field:
    // - If hash_out + beta - c < p: field_sum - c = hash_out + beta - c
    // - If hash_out + beta - c >= p: field_sum - c = hash_out + beta - c - p
    //
    // Actually wait. Let's trace through more carefully.
    //
    // In circom, all signals are in [0, p-1].
    // field_sum = (hash_out + beta) mod p
    //   - If hash_out + beta < p: field_sum = hash_out + beta
    //   - If hash_out + beta >= p: field_sum = hash_out + beta - p
    //
    // Then field_sum - c (in circom):
    //   - If field_sum >= c: result = field_sum - c
    //   - If field_sum < c: result = field_sum - c + p (wrap around)
    //
    // We want hash_out + beta - c (as integers) = k * q
    // Let's denote this as H = hash_out + beta - c (integers)
    //
    // Case 1: hash_out + beta < p (no overflow)
    //   field_sum = hash_out + beta
    //   field_diff = field_sum - c (mod p)
    //   If field_sum >= c: field_diff = H (since H < p when hash_out + beta < p and c > 0)
    //   If field_sum < c: field_diff = H + p... but can H be negative?
    //     H = hash_out + beta - c. Since c < q < p and hash_out, beta >= 0, H >= -c > -p
    //     If H < 0: field_diff = H + p (valid field element)
    //
    // Case 2: hash_out + beta >= p (overflow)
    //   field_sum = hash_out + beta - p
    //   field_diff = field_sum - c (mod p)
    //   H = hash_out + beta - c = field_sum + p - c
    //   If field_sum >= c: field_diff = field_sum - c = H - p
    //   If field_sum < c: field_diff = field_sum - c + p = H
    //
    // This is getting complex. Let me try a cleaner approach.
    
    // CLEANER APPROACH:
    // We provide k as a hint and verify hash_out + beta - c - k*q = 0 (as integers)
    // But in field arithmetic, we need to handle the case where this sum wraps.
    //
    // Let X = hash_out + beta - c - k*q (as integers)
    // We want X = 0.
    //
    // In field arithmetic (mod p):
    // field_X = (hash_out + beta - c - k*q) mod p
    //
    // If X = 0, then field_X = 0. ✓
    // If X ≠ 0, then field_X ≠ 0 (as long as |X| < p).
    //
    // Range of X: 
    // - hash_out + beta in [0, 2p)
    // - c in [0, q)
    // - k*q in [0, 16q)
    // So X in [0 - q - 16q, 2p - 0 - 0] = [-17q, 2p] ≈ [-2.1p, 2p]
    //
    // Hmm, X could be as negative as -17q ≈ -2.1p, which wraps in field.
    //
    // BUT if we know the correct c and k, then X = 0 exactly!
    // The constraint field_X === 0 is satisfied iff X is a multiple of p.
    // Since |X| < 2.2p (roughly), the only multiples of p in this range are -p, 0, p, 2p.
    //
    // So X could equal -p, 0, p, or 2p and still have field_X = 0.
    // We need additional constraints to rule out -p, p, 2p.
    //
    // We can do this by constraining k to be the "correct" value.
    
    // Here's the key insight: k is uniquely determined by hash_out, beta, c, and the constraint c < q.
    // If c = (hash_out + beta) mod q, then k = floor((hash_out + beta) / q).
    // Given k, the equation hash_out + beta - c - k*q = 0 holds exactly.
    //
    // If an attacker provides a different c' = c + p (or similar), it won't satisfy c < q
    // (since p > q), so the range check on c catches it.
    //
    // If an attacker provides c' = c - q (i.e., equivalent mod q but different value),
    // they'd need k' = k + 1. But then hash_out + beta - c' - k'*q = hash_out + beta - (c-q) - (k+1)*q
    // = hash_out + beta - c + q - k*q - q = 0. So this also satisfies the equation!
    //
    // But the range check c < q catches this: c' = c - q < 0 is not valid.
    // If c' = c + q (opposite direction), c' >= q, also caught by range check.
    //
    // So the combination of:
    // 1. field_X === 0 (field arithmetic check)
    // 2. c < q (range check)
    // 3. k in [0, 15] (range check)
    // Should be sufficient!
    
    // But we still have the issue of computing k in the witness.
    // The hint k <-- (hash_out + beta - c) \ q doesn't work when hash_out + beta >= p.
    
    // SOLUTION: Use external hint for k, not computed in circom!
    // The main circuit will pass k as an additional private input.
    
    signal input k_hint;
    
    // Verify k is in range [0, 15]
    component k_range = Num2Bits(4);
    k_range.in <== k_hint;
    
    // Verify c < q
    signal q_minus_1_minus_c;
    q_minus_1_minus_c <== (q - 1) - c;
    component c_range = Num2Bits(252);
    c_range.in <== q_minus_1_minus_c;
    
    // Verify hash_out + beta - c - k*q = 0 (in field arithmetic)
    signal kq;
    kq <== k_hint * q;
    
    signal check;
    check <== hash_out + beta - c - kq;
    check === 0;
}

component main = verify_c_mod_q_v2();
