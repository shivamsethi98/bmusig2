// Proper add_mod_q implementation
// Computes c = (a + b) mod q where q is BJB scalar order
// Using hint for quotient, then verifying a + b = k*q + c with c < q

pragma circom 2.0.0;

include "../circomlib/circuits/bitify.circom";
include "../circomlib/circuits/comparators.circom";

// Multiply a 254-bit number by q (BJB scalar order)
// Returns result as 5 64-bit chunks (320 bits total, enough for 254 + 256 = 510 bits max)
template MulByQ() {
    // q = 2736030358979909402780800718157159386076813972158567259200215660948447373041
    // q chunks (64-bit): [7454187305358665457, 12339561404529962506, 3965992003123030795, 435874783350371333]
    signal input k;  // quotient, up to ~16 for our use case
    signal output out[5];
    
    // q in chunks
    var q0 = 7454187305358665457;
    var q1 = 12339561404529962506;
    var q2 = 3965992003123030795;
    var q3 = 435874783350371333;
    
    // k * q = k * (q0 + q1*2^64 + q2*2^128 + q3*2^192)
    // Since k is small (< 16), we can compute directly
    signal k_q0, k_q1, k_q2, k_q3;
    k_q0 <== k * q0;
    k_q1 <== k * q1;
    k_q2 <== k * q2;
    k_q3 <== k * q3;
    
    // Now combine with carries
    // This is simplified since k is small
    component split0 = SplitAt64();
    split0.in <== k_q0;
    out[0] <== split0.low;
    
    component split1 = SplitAt64();
    split1.in <== k_q1 + split0.high;
    out[1] <== split1.low;
    
    component split2 = SplitAt64();
    split2.in <== k_q2 + split1.high;
    out[2] <== split2.low;
    
    component split3 = SplitAt64();
    split3.in <== k_q3 + split2.high;
    out[3] <== split3.low;
    
    out[4] <== split3.high;
}

template SplitAt64() {
    signal input in;
    signal output low;
    signal output high;
    
    // Split into 64-bit low and rest
    low <-- in % (1 << 64);
    high <-- in \ (1 << 64);
    
    // Constrain: in = high * 2^64 + low
    in === high * (1 << 64) + low;
    
    // Constrain low < 2^64
    component lt = LessThan(128);  // needs enough bits
    lt.in[0] <== low;
    lt.in[1] <== 1 << 64;
    lt.out === 1;
}

// Proper modular addition: c = (a + b) mod q
template add_mod_q_fixed() {
    signal input a;
    signal input b;
    signal output c;
    
    var q = 2736030358979909402780800718157159386076813972158567259200215660948447373041;
    
    // Hint: compute quotient and remainder
    signal k;
    k <-- (a + b) \ q;
    c <-- (a + b) % q;
    
    // Range check: k in [0, 15] (since a+b < 16q)
    component k_bits = Num2Bits(4);
    k_bits.in <== k;
    
    // Range check: c < q
    // We need c in [0, q-1]. Use comparison via q - 1 - c >= 0
    signal q_minus_1_minus_c;
    q_minus_1_minus_c <== (q - 1) - c;
    // If c < q, then q-1-c >= 0, which means it fits in 251 bits
    component c_range = Num2Bits(252);
    c_range.in <== q_minus_1_minus_c;
    
    // Verify: a + b = k * q + c
    a + b === k * q + c;
}

component main = add_mod_q_fixed();
