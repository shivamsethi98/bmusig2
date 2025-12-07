const { buildPoseidon } = require('circomlibjs');

(async () => {
    const poseidon = await buildPoseidon();
    const F = poseidon.F;
    
    // BJB scalar field order (251 bits)
    const q = BigInt("2736030358979909402780800718157159386076813972158567259200215660948447373041");
    // BN254 scalar field order (254 bits)  
    const p = BigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617");
    
    console.log("q (BJB scalar order) bits:", q.toString(2).length);
    console.log("p (BN254 scalar order) bits:", p.toString(2).length);
    
    // Test: Poseidon(3) native hash
    const hash3 = poseidon([BigInt(1), BigInt(2), BigInt(3)]);
    console.log("\nPoseidon([1,2,3]):", F.toString(hash3));
    
    // Poseidon operates in BN254 field, outputs can be up to 254 bits
    const h3 = BigInt(F.toString(hash3));
    console.log("hash3 bits:", h3.toString(2).length);
    console.log("hash3 < p?", h3 < p);
    console.log("hash3 < q?", h3 < q, "(if false, doesn't fit in 251 bits!)");
    
    // PoseidonEx returns full state - test with manual hash
    // state[0] = initial hash output
    const state0 = poseidon([BigInt(1), BigInt(2)]);
    console.log("\nPoseidon([1,2]) (state[1]):", F.toString(state0));
    const s0 = BigInt(F.toString(state0));
    console.log("state bits:", s0.toString(2).length);
    console.log("state < q?", s0 < q);
    
    // The CRITICAL issue: Poseidon outputs are BN254 field elements (254 bits)
    // but BJB scalar field is only 251 bits!
    // When we do c' + beta mod q, if c' or beta > q, the circuit's Num2Bits(251) fails!
    console.log("\n=== CRITICAL INSIGHT ===");
    console.log("Poseidon outputs are in BN254 field (254 bits)");
    console.log("But AddModQ.remainderBits uses Num2Bits(251)");
    console.log("If c' or beta >= q, the circuit FAILS!");
    
    // Let's check if typical Poseidon outputs exceed q
    for (let i = 0; i < 10; i++) {
        const h = poseidon([BigInt(i*1000), BigInt(i*2000)]);
        const val = BigInt(F.toString(h));
        if (val >= q) {
            console.log(`  Poseidon([${i*1000}, ${i*2000}]) = ${val}`);
            console.log(`  Exceeds q by: ${val - q}`);
            console.log(`  This would cause Num2Bits(251) to FAIL!`);
            break;
        }
    }
})();
