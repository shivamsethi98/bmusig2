const { buildPoseidon } = require("circomlibjs");
const { buildBabyjub } = require("circomlibjs");
const wc = require('./build/test_rprime_js/witness_calculator.js');
const fs = require('fs');

async function main() {
    const poseidon = await buildPoseidon();
    const babyJub = await buildBabyjub();
    const F = babyJub.F;
    
    const Base8 = [
        F.e("5299619240641551281634865583518297030282874472190772894086521144482721001553"),
        F.e("16950150798460657717958625567821834550301663161624707787222815936182638968203")
    ];
    
    // Use the exact same values from full_debug.js
    const rho = 12345n;
    const dk = 67890n;
    const sk = 11111n;
    const r1_sec = 22222n;
    const r2_sec = 33333n;
    const witness_data = [100n, 101n, 102n, 103n, 104n, 105n, 106n, 107n];
    
    // Compute points
    const ek = babyJub.mulPointEscalar(Base8, dk);
    const pk = babyJub.mulPointEscalar(Base8, sk);
    const R1 = babyJub.mulPointEscalar(Base8, r1_sec);
    const R2 = babyJub.mulPointEscalar(Base8, r2_sec);
    
    // msg = Poseidon(witness)
    const msg = poseidon(witness_data);
    
    // b = PoseidonSponge7
    let h = poseidon([pk[0], pk[1]]);
    h = poseidon([h, R1[0]]);
    h = poseidon([h, R1[1]]);
    h = poseidon([h, R2[0]]);
    h = poseidon([h, R2[1]]);
    h = poseidon([h, msg]);
    const b = h;
    
    // R = R1 + b*R2
    const bR2 = babyJub.mulPointEscalar(R2, F.toObject(b));
    const R = babyJub.addPoint(R1, bR2);
    
    // S = ek^rho
    const S = babyJub.mulPointEscalar(ek, rho);
    
    // PoseidonEx(2,3) on S
    const poseidonExOut = poseidon([S[0], S[1]], 0, 3);
    const alpha = poseidonExOut[0];
    const beta = poseidonExOut[1];
    
    console.log("=== Test inputs ===");
    console.log("alpha:", F.toString(alpha));
    console.log("beta:", F.toString(beta));
    console.log("X:", [F.toString(pk[0]), F.toString(pk[1])]);
    console.log("R:", [F.toString(R[0]), F.toString(R[1])]);
    
    // JS computation
    const alphaG = babyJub.mulPointEscalar(Base8, F.toObject(alpha));
    const betaX = babyJub.mulPointEscalar(pk, F.toObject(beta));
    let sum1 = babyJub.addPoint(alphaG, betaX);
    let Rprime = babyJub.addPoint(sum1, R);
    
    console.log("\n=== JS Computed ===");
    console.log("alphaG:", [F.toString(alphaG[0]), F.toString(alphaG[1])]);
    console.log("betaX:", [F.toString(betaX[0]), F.toString(betaX[1])]);
    console.log("sum1 (alphaG+betaX):", [F.toString(sum1[0]), F.toString(sum1[1])]);
    console.log("Rprime:", [F.toString(Rprime[0]), F.toString(Rprime[1])]);
    
    // Circom computation
    const input = {
        alpha: F.toString(alpha),
        beta: F.toString(beta),
        X: [F.toString(pk[0]), F.toString(pk[1])],
        R: [F.toString(R[0]), F.toString(R[1])]
    };
    
    const wasmBuffer = fs.readFileSync('./build/test_rprime_js/test_rprime.wasm');
    const calculator = await wc(wasmBuffer);
    const witness = await calculator.calculateWitness(input, true);
    
    // Output signals start at index 1 (index 0 is the constant 1)
    // Rprime[0], Rprime[1], alphaG[0], alphaG[1], betaX[0], betaX[1], sum1[0], sum1[1]
    console.log("\n=== Circom Computed ===");
    console.log("Rprime:", [witness[1].toString(), witness[2].toString()]);
    console.log("alphaG:", [witness[3].toString(), witness[4].toString()]);
    console.log("betaX:", [witness[5].toString(), witness[6].toString()]);
    console.log("sum1:", [witness[7].toString(), witness[8].toString()]);
    
    // Compare
    console.log("\n=== Comparison ===");
    console.log("alphaG match:", 
        F.toString(alphaG[0]) === witness[3].toString() && 
        F.toString(alphaG[1]) === witness[4].toString());
    console.log("betaX match:", 
        F.toString(betaX[0]) === witness[5].toString() && 
        F.toString(betaX[1]) === witness[6].toString());
    console.log("sum1 match:", 
        F.toString(sum1[0]) === witness[7].toString() && 
        F.toString(sum1[1]) === witness[8].toString());
    console.log("Rprime match:", 
        F.toString(Rprime[0]) === witness[1].toString() && 
        F.toString(Rprime[1]) === witness[2].toString());
}

main().catch(console.error);
