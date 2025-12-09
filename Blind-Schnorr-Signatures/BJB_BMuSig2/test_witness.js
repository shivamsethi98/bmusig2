const wc = require('./build/bmusig2_bjb_js/witness_calculator.js');
const fs = require('fs');

async function main() {
    // Load the WASM
    const wasmBuffer = fs.readFileSync('./build/bmusig2_bjb_js/bmusig2_bjb.wasm');
    const calculator = await wc(wasmBuffer);
    
    // Simple test inputs - these won't satisfy constraints but shows what circuit computes
    const input = {
        X: ["1", "2"],
        R1: ["3", "4"],
        R2: ["5", "6"],
        b: "7",
        c: "8",
        Cmsg: "9",
        C0: ["10", "11"],
        ek: ["12", "13"],
        rho: "14",
        witness: ["100", "101", "102", "103", "104", "105", "106", "107"]
    };
    
    try {
        const witness = await calculator.calculateWitness(input, false);
        console.log("Witness calculated successfully!");
        console.log("Total signals:", witness.length);
    } catch (e) {
        console.log("Error:", e.message);
    }
}

main();
