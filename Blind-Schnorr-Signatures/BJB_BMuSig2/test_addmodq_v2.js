const wc = require('./build/add_mod_q_v2_js/witness_calculator.js');
const fs = require('fs');

async function main() {
    const a = 17236540288099286308827820955354586401879318503937809142515847696025088752230n;
    const b = 20011007027853561012464064858090397658090598304970059109896743041778752093387n;
    const q = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;
    const p = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    
    // Compute k and c over integers (not in field)
    const sum = a + b;
    const k = sum / q;
    const c = sum % q;
    
    console.log("=== Computed over integers ===");
    console.log("a:", a.toString());
    console.log("b:", b.toString());
    console.log("sum:", sum.toString());
    console.log("k:", k.toString());
    console.log("c:", c.toString());
    
    // Verify
    console.log("k*q + c:", (k * q + c).toString());
    console.log("Match:", (k * q + c) === sum);
    
    // Overflow check
    console.log("\nsum > p:", sum > p);
    console.log("k*q + c > p:", (k*q + c) > p);
    
    const input = {
        a: a.toString(),
        b: b.toString(),
        c_hint: c.toString(),
        k_hint: k.toString()
    };
    
    console.log("\n=== Running witness calculation ===");
    const wasmBuffer = fs.readFileSync('./build/add_mod_q_v2_js/add_mod_q_v2.wasm');
    const calculator = await wc(wasmBuffer);
    
    try {
        const witness = await calculator.calculateWitness(input, true);
        console.log("Success!");
        console.log("c output:", witness[1].toString());
        console.log("Match:", witness[1].toString() === c.toString());
    } catch (e) {
        console.log("Error:", e.message);
    }
}

main().catch(console.error);
