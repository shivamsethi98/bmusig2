const { buildPoseidon } = require("circomlibjs");
const { buildBabyjub } = require("circomlibjs");
const wc = require('./build/test_addmodq_js/witness_calculator.js');
const fs = require('fs');

async function main() {
    const poseidon = await buildPoseidon();
    const babyJub = await buildBabyjub();
    const F = babyJub.F;
    
    // Use the exact values from full_debug.js
    const Rprime_x = F.e("14663341061178474876478293153467346384772619303290416391170702736712385253853");
    const X_x = F.e("5852490067438489002501877210498408304365307338918277951419620608632691208165");
    const msg = F.e("8980263553284833661036238103330046825917187532665559963044212571229993220325");
    const beta = F.e("20011007027853561012464064858090397658090598304970059109896743041778752093387");
    
    console.log("=== Inputs ===");
    console.log("Rprime_x:", F.toString(Rprime_x));
    console.log("X_x:", F.toString(X_x));
    console.log("msg:", F.toString(msg));
    console.log("beta:", F.toString(beta));
    
    // JS computation
    const c_hash_js = poseidon([Rprime_x, X_x, msg]);
    const q_bjb = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;
    const c_js = (F.toObject(c_hash_js) + F.toObject(beta)) % q_bjb;
    
    console.log("\n=== JS Computed ===");
    console.log("c_hash:", F.toString(c_hash_js));
    console.log("c (c_hash + beta mod q):", c_js.toString());
    
    // Circom computation
    const input = {
        Rprime_x: F.toString(Rprime_x),
        X_x: F.toString(X_x),
        msg: F.toString(msg),
        beta: F.toString(beta)
    };
    
    const wasmBuffer = fs.readFileSync('./build/test_addmodq_js/test_addmodq.wasm');
    const calculator = await wc(wasmBuffer);
    const witness = await calculator.calculateWitness(input, true);
    
    // Output signals: c_hash_out, c_out
    console.log("\n=== Circom Computed ===");
    console.log("c_hash_out:", witness[1].toString());
    console.log("c_out:", witness[2].toString());
    
    // Compare
    console.log("\n=== Comparison ===");
    console.log("c_hash match:", F.toString(c_hash_js) === witness[1].toString());
    console.log("c match:", c_js.toString() === witness[2].toString());
    
    if (c_js.toString() !== witness[2].toString()) {
        console.log("\n=== Debug ===");
        const c_hash_bigint = BigInt(witness[1].toString());
        const beta_bigint = BigInt(F.toString(beta));
        const sum_raw = c_hash_bigint + beta_bigint;
        console.log("c_hash_bigint:", c_hash_bigint.toString());
        console.log("beta_bigint:", beta_bigint.toString());
        console.log("sum_raw (no mod):", sum_raw.toString());
        console.log("sum_raw mod q:", (sum_raw % q_bjb).toString());
    }
}

main().catch(console.error);
