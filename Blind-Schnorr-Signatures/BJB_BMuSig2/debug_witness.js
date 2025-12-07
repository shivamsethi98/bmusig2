const wc = require('./build/add_mod_q_fixed_js/witness_calculator.js');
const fs = require('fs');

async function main() {
    const a = 17236540288099286308827820955354586401879318503937809142515847696025088752230n;
    const b = 20011007027853561012464064858090397658090598304970059109896743041778752093387n;
    const q = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;
    const p = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    
    // Over integers (what we want)
    const sum_int = a + b;
    const k_int = sum_int / q;
    const c_int = sum_int % q;
    
    console.log("=== Integer arithmetic (what we want) ===");
    console.log("sum:", sum_int.toString());
    console.log("k:", k_int.toString());
    console.log("c:", c_int.toString());
    
    // In the field (what circom might do)
    const sum_field = (a + b) % p;
    // Integer division in field doesn't make sense directly
    // But let's see what the witness calculator produces
    
    const input = {
        a: a.toString(),
        b: b.toString()
    };
    
    const wasmBuffer = fs.readFileSync('./build/add_mod_q_fixed_js/add_mod_q_fixed.wasm');
    const calculator = await wc(wasmBuffer);
    
    const witness = await calculator.calculateWitness(input, false);  // false = don't sanity check
    
    // witness[0] = 1 (constant)
    // witness[1] = c (output)
    // witness[2] = a (input) 
    // witness[3] = b (input)
    // witness[4..] = intermediate signals
    
    console.log("\n=== Witness values ===");
    console.log("witness[0] (const 1):", witness[0].toString());
    console.log("witness[1] (c):", witness[1].toString());
    console.log("witness[2] (a):", witness[2].toString());
    console.log("witness[3] (b):", witness[3].toString());
    
    // Try to find k in the witness
    for (let i = 4; i < Math.min(witness.length, 20); i++) {
        console.log(`witness[${i}]:`, witness[i].toString());
    }
}

main().catch(console.error);
