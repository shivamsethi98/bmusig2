const { buildPoseidon } = require("circomlibjs");
const { buildBabyjub } = require("circomlibjs");

async function main() {
    const poseidon = await buildPoseidon();
    const babyJub = await buildBabyjub();
    const F = babyJub.F;
    
    // Use the Baby Jubjub generator (Base8 from circomlib)
    const Base8 = [
        F.e("5299619240641551281634865583518297030282874472190772894086521144482721001553"),
        F.e("16950150798460657717958625567821834550301663161624707787222815936182638968203")
    ];
    
    // Simple test values
    const rho = 12345n;
    const dk = 67890n;  // decryption key
    const witness_data = [100n, 101n, 102n, 103n, 104n, 105n, 106n, 107n];
    
    // Compute ek = dk * G
    const ek = babyJub.mulPointEscalar(Base8, dk);
    
    // Compute C0 = rho * G
    const C0 = babyJub.mulPointEscalar(Base8, rho);
    
    // Compute S = rho * ek (shared secret)
    const S = babyJub.mulPointEscalar(ek, rho);
    
    // Hash witness to get msg
    const msg = poseidon(witness_data);
    
    // Compute simple public key and nonces for testing
    const sk = 11111n;
    const pk = babyJub.mulPointEscalar(Base8, sk);
    const r1_sec = 22222n;
    const r2_sec = 33333n;
    const R1 = babyJub.mulPointEscalar(Base8, r1_sec);
    const R2 = babyJub.mulPointEscalar(Base8, r2_sec);
    
    // Compute b = H_non(X, R1, R2, msg) using sponge construction
    let h = poseidon([pk[0], pk[1]]);
    h = poseidon([h, R1[0]]);
    h = poseidon([h, R1[1]]);
    h = poseidon([h, R2[0]]);
    h = poseidon([h, R2[1]]);
    h = poseidon([h, msg]);
    const b = h;
    
    // Compute R = R1 + b*R2
    const bR2 = babyJub.mulPointEscalar(R2, F.toObject(b));
    const R = babyJub.addPoint(R1, bR2);
    
    // PoseidonEx for blinding factors - need to compute the full sponge state
    // PoseidonEx(2,3) takes S.x, S.y and outputs 3 values
    // The standard Poseidon hash returns state[0], but we need all 3 state elements
    // For now, let's use a simpler approach - just call poseidon and use derived values
    
    // Actually circom's PoseidonEx returns the full state after permutation
    // We need to replicate this exactly
    // For simplicity, let's use the poseidon hash and derive from it
    const blind_seed = poseidon([S[0], S[1]]);
    const alpha = poseidon([blind_seed, F.e(0)]);
    const beta = poseidon([blind_seed, F.e(1)]);
    const msg_blind = poseidon([blind_seed, F.e(2)]);
    
    console.log("WARNING: This simplified PoseidonEx won't match the circuit!");
    console.log("The circuit uses PoseidonEx which exposes the full sponge state.");
    
    // Compute Cmsg = msg + msg_blind
    const Cmsg = F.add(msg, msg_blind);
    
    // Compute R' = R + alpha*G + beta*X
    const alphaG = babyJub.mulPointEscalar(Base8, F.toObject(alpha));
    const betaX = babyJub.mulPointEscalar(pk, F.toObject(beta));
    let Rprime = babyJub.addPoint(R, alphaG);
    Rprime = babyJub.addPoint(Rprime, betaX);
    
    // Compute c = H(R'.x, X.x, msg) + beta mod q
    const c_hash = poseidon([Rprime[0], pk[0], msg]);
    // Need to add beta mod q (BJB order)
    const q_bjb = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;
    const c = (F.toObject(c_hash) + F.toObject(beta)) % q_bjb;
    
    console.log("\n=== Circuit Inputs ===");
    console.log("X:", [F.toString(pk[0]), F.toString(pk[1])]);
    console.log("R1:", [F.toString(R1[0]), F.toString(R1[1])]);
    console.log("R2:", [F.toString(R2[0]), F.toString(R2[1])]);
    console.log("R:", [F.toString(R[0]), F.toString(R[1])]);
    console.log("b:", F.toString(b));
    console.log("c:", c.toString());
    console.log("Cmsg:", F.toString(Cmsg));
    console.log("C0:", [F.toString(C0[0]), F.toString(C0[1])]);
    console.log("ek:", [F.toString(ek[0]), F.toString(ek[1])]);
    console.log("rho:", rho.toString());
    console.log("witness:", witness_data.map(x => x.toString()));
    console.log("\n=== Intermediate Values ===");
    console.log("msg:", F.toString(msg));
    console.log("S:", [F.toString(S[0]), F.toString(S[1])]);
    console.log("alpha:", F.toString(alpha));
    console.log("beta:", F.toString(beta));
    console.log("msg_blind:", F.toString(msg_blind));
    console.log("Rprime:", [F.toString(Rprime[0]), F.toString(Rprime[1])]);
}

main().catch(console.error);
