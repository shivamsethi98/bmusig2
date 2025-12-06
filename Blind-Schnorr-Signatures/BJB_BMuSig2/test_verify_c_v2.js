const wc = require('./build/verify_c_mod_q_v2_js/witness_calculator.js');
const fs = require('fs');

async function main() {
    const hash_out = 17236540288099286308827820955354586401879318503937809142515847696025088752230n;
    const beta = 20011007027853561012464064858090397658090598304970059109896743041778752093387n;
    const q = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;
    const p = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    
    // Compute correct c and k over integers
    const sum = hash_out + beta;
    const c = sum % q;
    const k = sum / q;
    
    console.log("=== Values ===");
    console.log("hash_out:", hash_out.toString());
    console.log("beta:", beta.toString());
    console.log("sum:", sum.toString());
    console.log("c:", c.toString());
    console.log("k:", k.toString());
    console.log("sum > p:", sum > p);
    console.log("k * q + c:", (k * q + c).toString());
    console.log("Verify: k * q + c == sum:", (k * q + c) === sum);
    
    const wasmBuffer = fs.readFileSync('./build/verify_c_mod_q_v2_js/verify_c_mod_q_v2.wasm');
    const calculator = await wc(wasmBuffer);
    
    // Test with correct values
    console.log("\n=== Testing correct c and k ===");
    const input = {
        hash_out: hash_out.toString(),
        beta: beta.toString(),
        c: c.toString(),
        k_hint: k.toString()
    };
    
    try {
        const witness = await calculator.calculateWitness(input, true);
        console.log("✓ Verification passed!");
    } catch (e) {
        console.log("✗ Error:", e.message);
    }
    
    // Test with wrong c
    console.log("\n=== Testing wrong c ===");
    try {
        const witness = await calculator.calculateWitness({
            ...input,
            c: (c + 1n).toString()
        }, true);
        console.log("✗ Should have failed!");
    } catch (e) {
        console.log("✓ Correctly rejected wrong c");
    }
    
    // Test with wrong k
    console.log("\n=== Testing wrong k ===");
    try {
        const witness = await calculator.calculateWitness({
            ...input,
            k_hint: (k + 1n).toString()
        }, true);
        console.log("✗ Should have failed!");
    } catch (e) {
        console.log("✓ Correctly rejected wrong k");
    }
    
    // Test with c >= q
    console.log("\n=== Testing c >= q ===");
    try {
        const witness = await calculator.calculateWitness({
            ...input,
            c: (c + q).toString(),
            k_hint: (k - 1n).toString()
        }, true);
        console.log("✗ Should have failed!");
    } catch (e) {
        console.log("✓ Correctly rejected c >= q");
    }
}

main().catch(console.error);
