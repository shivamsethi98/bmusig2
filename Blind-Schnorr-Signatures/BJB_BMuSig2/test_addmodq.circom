pragma circom 2.0.0;
include "../circomlib/circuits/poseidon.circom";
include "../circomlib/circuits/bitify.circom";
include "../circomlib/circuits/comparators.circom";
include "../circomlib/circuits/gates.circom";

// From BigInt library
template BigAddModP(n, k) {
    signal input a[k];
    signal input b[k];
    signal input p[k];
    signal output out[k];

    component add = BigAdd(n, k);
    for (var i = 0; i < k; i++) {
        add.a[i] <== a[i];
        add.b[i] <== b[i];
    }
    
    var carry = add.out[k];
    
    component lt = BigLessThan(n, k);
    for (var i = 0; i < k; i++) {
        lt.a[i] <== add.out[i];
        lt.b[i] <== p[i];
    }
    
    component sub = BigSub(n, k);
    for (var i = 0; i < k; i++) {
        sub.a[i] <== add.out[i];
        sub.b[i] <== p[i];
    }
    
    var need_reduce = carry + (1 - lt.out);
    signal reduce;
    reduce <-- (need_reduce > 0) ? 1 : 0;
    reduce * (reduce - 1) === 0;
    
    signal diff[k];
    for (var i = 0; i < k; i++) {
        diff[i] <== add.out[i] - sub.out[i];
        out[i] <== add.out[i] - reduce * diff[i];
    }
}

template BigAdd(n, k) {
    signal input a[k];
    signal input b[k];
    signal output out[k + 1];

    component unit0 = ModSumThree(n);
    unit0.a <== a[0];
    unit0.b <== b[0];
    unit0.c <== 0;
    out[0] <== unit0.sum;

    component unit[k - 1];
    for (var i = 1; i < k; i++) {
        unit[i - 1] = ModSumThree(n);
        unit[i - 1].a <== a[i];
        unit[i - 1].b <== b[i];
        if (i == 1) {
            unit[i - 1].c <== unit0.carry;
        } else {
            unit[i - 1].c <== unit[i - 2].carry;
        }
        out[i] <== unit[i - 1].sum;
    }
    out[k] <== unit[k - 2].carry;
}

template BigSub(n, k) {
    signal input a[k];
    signal input b[k];
    signal output out[k];
    signal output underflow;

    component unit0 = ModSubThree(n);
    unit0.a <== a[0];
    unit0.b <== b[0];
    unit0.c <== 0;
    out[0] <== unit0.out;

    component unit[k - 1];
    for (var i = 1; i < k; i++) {
        unit[i - 1] = ModSubThree(n);
        unit[i - 1].a <== a[i];
        unit[i - 1].b <== b[i];
        if (i == 1) {
            unit[i - 1].c <== unit0.borrow;
        } else {
            unit[i - 1].c <== unit[i - 2].borrow;
        }
        out[i] <== unit[i - 1].out;
    }
    underflow <== unit[k - 2].borrow;
}

template ModSumThree(n) {
    signal input a;
    signal input b;
    signal input c;
    signal output sum;
    signal output carry;

    component n2b = Num2Bits(n + 2);
    n2b.in <== a + b + c;
    
    component b2n_sum = Bits2Num(n);
    for (var i = 0; i < n; i++) {
        b2n_sum.in[i] <== n2b.out[i];
    }
    sum <== b2n_sum.out;
    
    component b2n_carry = Bits2Num(2);
    b2n_carry.in[0] <== n2b.out[n];
    b2n_carry.in[1] <== n2b.out[n + 1];
    carry <== b2n_carry.out;
}

template ModSubThree(n) {
    signal input a;
    signal input b;
    signal input c;
    signal output out;
    signal output borrow;
    
    signal b_plus_c;
    b_plus_c <== b + c;
    
    component lt = LessThan(n + 1);
    lt.in[0] <== a;
    lt.in[1] <== b_plus_c;
    borrow <== lt.out;
    
    out <== a + borrow * (1 << n) - b_plus_c;
}

template BigLessThan(n, k){
    signal input a[k];
    signal input b[k];
    signal output out;

    component lt[k];
    component eq[k];
    for (var i = 0; i < k; i++) {
        lt[i] = LessThan(n);
        lt[i].in[0] <== a[i];
        lt[i].in[1] <== b[i];
        eq[i] = IsEqual();
        eq[i].in[0] <== a[i];
        eq[i].in[1] <== b[i];
    }

    component ors[k - 1];
    component ands[k - 1];
    component eq_ands[k - 1];
    for (var i = k - 2; i >= 0; i--) {
        ands[i] = AND();
        eq_ands[i] = AND();
        ors[i] = OR();

        if (i == k - 2) {
           ands[i].a <== eq[k - 1].out;
           ands[i].b <== lt[k - 2].out;
           eq_ands[i].a <== eq[k - 1].out;
           eq_ands[i].b <== eq[k - 2].out;
           ors[i].a <== lt[k - 1].out;
           ors[i].b <== ands[i].out;
        } else {
           ands[i].a <== eq_ands[i + 1].out;
           ands[i].b <== lt[i].out;
           eq_ands[i].a <== eq_ands[i + 1].out;
           eq_ands[i].b <== eq[i].out;
           ors[i].a <== ors[i + 1].out;
           ors[i].b <== ands[i].out;
        }
    }
    out <== ors[0].out;
}

template SplitIntoChunks(n, k) {
    signal input in;
    signal output out[k];
    
    component n2b = Num2Bits(n * k);
    n2b.in <== in;
    
    component b2n[k];
    for (var i = 0; i < k; i++) {
        b2n[i] = Bits2Num(n);
        for (var j = 0; j < n; j++) {
            b2n[i].in[j] <== n2b.out[i * n + j];
        }
        out[i] <== b2n[i].out;
    }
}

template add_mod_q(n, k) {
    signal input a;
    signal input b;
    signal output c;
    
    component splittA = SplitIntoChunks(n, k);
    splittA.in <== a;
    
    component splittB = SplitIntoChunks(n, k);
    splittB.in <== b;
    
    component qChunks = SplitIntoChunks(n, k);
    qChunks.in <== 2736030358979909402780800718157159386076813972158567259200215660948447373041;
    
    component big_add = BigAddModP(n, k);
    for (var i = 0; i < k; i++) {
        big_add.a[i] <== splittA.out[i];
        big_add.b[i] <== splittB.out[i];
        big_add.p[i] <== qChunks.out[i];
    }
    
    var sum = big_add.out[0];
    for (var i = 1; i < k; i++) {
        sum = sum + big_add.out[i] * (1 << (n * i));
    }
    
    c <== sum;
}

template TestAddModQ() {
    signal input Rprime_x;
    signal input X_x;
    signal input msg;
    signal input beta;
    
    signal output c_hash_out;
    signal output c_out;
    
    // Hash
    component hash = Poseidon(3);
    hash.inputs[0] <== Rprime_x;
    hash.inputs[1] <== X_x;
    hash.inputs[2] <== msg;
    c_hash_out <== hash.out;
    
    // Add mod q
    component addModq = add_mod_q(64, 4);
    addModq.a <== hash.out;
    addModq.b <== beta;
    c_out <== addModq.c;
}

component main = TestAddModQ();
