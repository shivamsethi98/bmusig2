const wc = require('./build/test_ek_rho_js/witness_calculator.js');
const fs = require('fs');
const { buildBabyjub } = require("circomlibjs");

async function main() {
    const babyJub = await buildBabyjub();
    const F = babyJub.F;
    
    // Use our test values
    const rho = 12345n;
    const dk = 67890n;
    
    const Base8 = [
        F.e("5299619240641551281634865583518297030282874472190772894086521144482721001553"),
        F.e("16950150798460657717958625567821834550301663161624707787222815936182638968203")
    ];
    
    // JS computation
    const ek = babyJub.mulPointEscalar(Base8, dk);
    const S_js = babyJub.mulPointEscalar(ek, rho);
    
    console.log("JS computation:");
    console.log("  ek =", [F.toString(ek[0]), F.toString(ek[1])]);
    console.log("  S = ek^rho =", [F.toString(S_js[0]), F.toString(S_js[1])]);
    
    // Circom computation
    const wasmBuffer = fs.readFileSync('./build/test_ek_rho_js/test_ek_rho.wasm');
    const calculator = await wc(wasmBuffer);
    
    const input = {
        ek: [F.toString(ek[0]), F.toString(ek[1])],
        rho: rho.toString()
    };
    
    const witness = await calculator.calculateWitness(input, true);
    
    console.log("\nCircom computation:");
    console.log("  S =", [witness[1].toString(), witness[2].toString()]);
    
    console.log("\nMatch:", 
        F.toString(S_js[0]) === witness[1].toString() &&
        F.toString(S_js[1]) === witness[2].toString()
    );
}

main().catch(console.error);
