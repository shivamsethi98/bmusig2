const { buildPoseidon } = require("circomlibjs");
const { buildBabyjub } = require("circomlibjs");
const wc = require('./build/bmusig2_bjb_js/witness_calculator.js');
const fs = require('fs');

async function main() {
    const poseidon = await buildPoseidon();
    const babyJub = await buildBabyjub();
    const F = babyJub.F;
    
    // Baby Jubjub generator (Base8 from circomlib)
    const Base8 = [
        F.e("5299619240641551281634865583518297030282874472190772894086521144482721001553"),
        F.e("16950150798460657717958625567821834550301663161624707787222815936182638968203")
    ];
    
    // Simple test values (small so we can debug)
    const rho = 12345n;
    const dk = 67890n;
    const witness_data = [100n, 101n, 102n, 103n, 104n, 105n, 106n, 107n];
    
    // Keys
    const sk = 11111n;
    const r1_sec = 22222n;
    const r2_sec = 33333n;
    
    // Compute points
    const ek = babyJub.mulPointEscalar(Base8, dk);
    const C0 = babyJub.mulPointEscalar(Base8, rho);
    // S = rho * ek (shared secret)
    const S = babyJub.mulPointEscalar(ek, rho);
    console.log("S (shared secret = ek^rho):", [F.toString(S[0]), F.toString(S[1])]);
    const pk = babyJub.mulPointEscalar(Base8, sk);
    const R1 = babyJub.mulPointEscalar(Base8, r1_sec);
    const R2 = babyJub.mulPointEscalar(Base8, r2_sec);
    
    // msg = Poseidon(witness) - this is what the circuit computes
    const msg = poseidon(witness_data);
    console.log("msg (hash of witness):", F.toString(msg));
    
    // b = PoseidonSponge7(X.x, X.y, R1.x, R1.y, R2.x, R2.y, msg)
    // Circuit uses chained Poseidon(2) calls
    let h = poseidon([pk[0], pk[1]]);
    h = poseidon([h, R1[0]]);
    h = poseidon([h, R1[1]]);
    h = poseidon([h, R2[0]]);
    h = poseidon([h, R2[1]]);
    h = poseidon([h, msg]);
    const b = h;
    console.log("b (nonce coeff):", F.toString(b));
    
    // R = R1 + b*R2
    const bR2 = babyJub.mulPointEscalar(R2, F.toObject(b));
    const R = babyJub.addPoint(R1, bR2);
    console.log("R:", [F.toString(R[0]), F.toString(R[1])]);
    
    // PoseidonEx(2,3) on S - get 3 outputs from poseidon
    // poseidon(inputs, initState, nOut) where nOut=3 gives us [alpha, beta, msg_blind]
    const poseidonExOut = poseidon([S[0], S[1]], 0, 3);
    const alpha = poseidonExOut[0];
    const beta = poseidonExOut[1];
    const msg_blind = poseidonExOut[2];
    
    console.log("alpha:", F.toString(alpha));
    console.log("beta:", F.toString(beta));
    console.log("msg_blind:", F.toString(msg_blind));
    
    // Cmsg = msg + msg_blind
    const Cmsg = F.add(msg, msg_blind);
    console.log("Cmsg:", F.toString(Cmsg));
    
    // R' = R + alpha*G + beta*X
    const alphaG = babyJub.mulPointEscalar(Base8, F.toObject(alpha));
    const betaX = babyJub.mulPointEscalar(pk, F.toObject(beta));
    let Rprime = babyJub.addPoint(R, alphaG);
    Rprime = babyJub.addPoint(Rprime, betaX);
    console.log("Rprime:", [F.toString(Rprime[0]), F.toString(Rprime[1])]);
    
    // c = H(R'.x, X.x, msg) + beta mod q_bjb
    // Note: Poseidon(3) takes 3 inputs
    const c_hash = poseidon([Rprime[0], pk[0], msg]);
    console.log("c_hash (Poseidon3):", F.toString(c_hash));
    
    const q_bjb = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;
    const c_hash_bigint = F.toObject(c_hash);
    const beta_bigint = F.toObject(beta);
    console.log("c_hash as bigint:", c_hash_bigint.toString());
    console.log("beta as bigint:", beta_bigint.toString());
    
    const c_val = (c_hash_bigint + beta_bigint) % q_bjb;
    console.log("c_val = (c_hash + beta) % q_bjb:", c_val.toString());
    
    const c = F.e(c_val);
    console.log("c:", F.toString(c));
    
    const input = {
        X: [F.toString(pk[0]), F.toString(pk[1])],
        R1: [F.toString(R1[0]), F.toString(R1[1])],
        R2: [F.toString(R2[0]), F.toString(R2[1])],
        R: [F.toString(R[0]), F.toString(R[1])],
        b: F.toString(b),
        c: F.toString(c),
        Cmsg: F.toString(Cmsg),
        C0: [F.toString(C0[0]), F.toString(C0[1])],
        ek: [F.toString(ek[0]), F.toString(ek[1])],
        rho: rho.toString(),
        witness: witness_data.map(x => x.toString())
    };
    
    console.log("=== Circuit Inputs ===");
    console.log(JSON.stringify(input, null, 2));
    
    // Try witness generation
    const wasmBuffer = fs.readFileSync('./build/bmusig2_bjb_js/bmusig2_bjb.wasm');
    const calculator = await wc(wasmBuffer);
    
    try {
        const witness = await calculator.calculateWitness(input, false);
        console.log("\n✓ Witness calculated successfully!");
        console.log("Total signals:", witness.length);
    } catch (e) {
        console.log("\n✗ Error:", e.message);
    }
}

main().catch(console.error);
