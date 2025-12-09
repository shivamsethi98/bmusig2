const wc = require('./build/add_mod_q_fixed_js/witness_calculator.js');
const fs = require('fs');

async function main() {
    const c_hash_bigint = 17236540288099286308827820955354586401879318503937809142515847696025088752230n;
    const beta_bigint = 20011007027853561012464064858090397658090598304970059109896743041778752093387n;
    const q_bjb = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;
    
    const expected_c = (c_hash_bigint + beta_bigint) % q_bjb;
    
    console.log("=== Inputs ===");
    console.log("a (c_hash):", c_hash_bigint.toString());
    console.log("b (beta):", beta_bigint.toString());
    console.log("Expected c:", expected_c.toString());
    
    const input = {
        a: c_hash_bigint.toString(),
        b: beta_bigint.toString()
    };
    
    const wasmBuffer = fs.readFileSync('./build/add_mod_q_fixed_js/add_mod_q_fixed.wasm');
    const calculator = await wc(wasmBuffer);
    
    try {
        const witness = await calculator.calculateWitness(input, true);
        console.log("\n=== Circom Computed ===");
        console.log("c:", witness[1].toString());
        console.log("\nMatch:", expected_c.toString() === witness[1].toString());
    } catch (e) {
        console.log("Error:", e.message);
    }
}

main().catch(console.error);
