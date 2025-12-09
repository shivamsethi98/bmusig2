const wc = require('./build/test_poseidon_ex_js/witness_calculator.js');
const fs = require('fs');
const { buildPoseidon } = require("circomlibjs");

async function main() {
    const poseidon = await buildPoseidon();
    const F = poseidon.F;
    
    // Test values: S.x and S.y from our computation
    const a = "16789852028871891029227219627200292409353288395934668691651758080891215259912";
    const b = "2665316344801737069497540693756287060893836093654498675137191022254946419509";
    
    // JS computation using poseidon with nOut=3
    const jsOut = poseidon([F.e(a), F.e(b)], 0, 3);
    console.log("JS PoseidonEx outputs:");
    console.log("  out[0]:", F.toString(jsOut[0]));
    console.log("  out[1]:", F.toString(jsOut[1]));
    console.log("  out[2]:", F.toString(jsOut[2]));
    
    // Circom computation
    const wasmBuffer = fs.readFileSync('./build/test_poseidon_ex_js/test_poseidon_ex.wasm');
    const calculator = await wc(wasmBuffer);
    
    const witness = await calculator.calculateWitness({ a, b }, true);
    
    console.log("\nCircom PoseidonEx outputs:");
    console.log("  out[0]:", witness[1].toString());
    console.log("  out[1]:", witness[2].toString());
    console.log("  out[2]:", witness[3].toString());
    
    console.log("\nMatch:", 
        F.toString(jsOut[0]) === witness[1].toString() &&
        F.toString(jsOut[1]) === witness[2].toString() &&
        F.toString(jsOut[2]) === witness[3].toString()
    );
}

main().catch(console.error);
