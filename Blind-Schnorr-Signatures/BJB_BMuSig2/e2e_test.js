const { buildPoseidon } = require("circomlibjs");
const { buildBabyjub } = require("circomlibjs");
const wc = require('./build/bmusig2_bjb_js/witness_calculator.js');
const fs = require('fs');
const snarkjs = require('snarkjs');

async function main() {
    console.log("=== BJB BMuSig2 End-to-End Test ===\n");
    
    const poseidon = await buildPoseidon();
    const babyJub = await buildBabyjub();
    const F = babyJub.F;
    
    const Base8 = [
        F.e("5299619240641551281634865583518297030282874472190772894086521144482721001553"),
        F.e("16950150798460657717958625567821834550301663161624707787222815936182638968203")
    ];
    
    // Generate test values
    const rho = 12345n;
    const dk = 67890n;
    const witness_data = [100n, 101n, 102n, 103n, 104n, 105n, 106n, 107n];
    const sk = 11111n;
    const r1_sec = 22222n;
    const r2_sec = 33333n;
    const q_bjb = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;
    
    // Compute all points
    const ek = babyJub.mulPointEscalar(Base8, dk);
    const C0 = babyJub.mulPointEscalar(Base8, rho);
    const S = babyJub.mulPointEscalar(ek, rho);
    const pk = babyJub.mulPointEscalar(Base8, sk);
    const R1 = babyJub.mulPointEscalar(Base8, r1_sec);
    const R2 = babyJub.mulPointEscalar(Base8, r2_sec);
    
    // msg = Poseidon(witness)
    const msg = poseidon(witness_data);
    
    // b = PoseidonSponge7(X.x, X.y, R1.x, R1.y, R2.x, R2.y, msg)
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
    
    // PoseidonEx(2,3) on S
    const poseidonExOut = poseidon([S[0], S[1]], 0, 3);
    const alpha = poseidonExOut[0];
    const beta = poseidonExOut[1];
    const msg_blind = poseidonExOut[2];
    
    // Cmsg = msg + msg_blind
    const Cmsg = F.add(msg, msg_blind);
    
    // R' = R + alpha*G + beta*X
    const alphaG = babyJub.mulPointEscalar(Base8, F.toObject(alpha));
    const betaX = babyJub.mulPointEscalar(pk, F.toObject(beta));
    let Rprime = babyJub.addPoint(R, alphaG);
    Rprime = babyJub.addPoint(Rprime, betaX);
    
    // c = H(R'.x, X.x, msg) + beta mod q_bjb
    const c_hash = poseidon([Rprime[0], pk[0], msg]);
    const hash_plus_beta = F.toObject(c_hash) + F.toObject(beta);
    const k_val = hash_plus_beta / q_bjb;
    const c_val = hash_plus_beta % q_bjb;
    const c = F.e(c_val);
    
    // Build input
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
        witness: witness_data.map(x => x.toString()),
        k_hint: k_val.toString()
    };
    
    console.log("Step 1: Generate witness...");
    const wasmBuffer = fs.readFileSync('./build/bmusig2_bjb_js/bmusig2_bjb.wasm');
    const calculator = await wc(wasmBuffer);
    
    try {
        const witness = await calculator.calculateWitness(input, true);
        console.log("✓ Witness generated successfully!");
        console.log(`  Total signals: ${witness.length}`);
        
        // Write witness to file for proof generation
        const wtns = {
            type: "wtns",
            data: witness.map(x => x.toString())
        };
        
        // Check if we have proving key
        const pkeyPath = './build/bmusig2_bjb.zkey';
        if (!fs.existsSync(pkeyPath)) {
            console.log("\nStep 2: No proving key found. Generating powers of tau and keys...");
            console.log("  (This is a one-time setup - will take a few minutes)");
            
            // Generate powers of tau
            console.log("  Generating powers of tau...");
            await snarkjs.powersOfTau.newAccumulator("bn128", 15, "./build/pot15_0000.ptau");
            await snarkjs.powersOfTau.contribute("./build/pot15_0000.ptau", "./build/pot15_0001.ptau", "First contribution", "random text");
            await snarkjs.powersOfTau.preparePhase2("./build/pot15_0001.ptau", "./build/pot15_final.ptau");
            
            // Generate zkey
            console.log("  Generating proving key...");
            await snarkjs.zKey.newZKey("./build/bmusig2_bjb.r1cs", "./build/pot15_final.ptau", "./build/bmusig2_bjb_0000.zkey");
            await snarkjs.zKey.contribute("./build/bmusig2_bjb_0000.zkey", pkeyPath, "Second contribution", "more random text");
            
            // Export verification key
            console.log("  Exporting verification key...");
            const vKey = await snarkjs.zKey.exportVerificationKey(pkeyPath);
            fs.writeFileSync("./build/verification_key.json", JSON.stringify(vKey, null, 2));
            console.log("✓ Keys generated!");
        }
        
        console.log("\nStep 3: Generate proof...");
        const { proof, publicSignals } = await snarkjs.groth16.fullProve(
            input,
            "./build/bmusig2_bjb_js/bmusig2_bjb.wasm",
            pkeyPath
        );
        console.log("✓ Proof generated!");
        console.log(`  Public signals: ${publicSignals.length}`);
        
        console.log("\nStep 4: Verify proof...");
        const vKey = JSON.parse(fs.readFileSync("./build/verification_key.json"));
        const verified = await snarkjs.groth16.verify(vKey, publicSignals, proof);
        
        if (verified) {
            console.log("✓ PROOF VERIFIED SUCCESSFULLY!");
        } else {
            console.log("✗ Proof verification failed!");
        }
        
        // Print proof details
        console.log("\n=== Proof Details ===");
        console.log("Proof (first few chars):", JSON.stringify(proof).substring(0, 200) + "...");
        
    } catch (e) {
        console.log("✗ Error:", e.message);
        console.log(e.stack);
    }
}

main().catch(console.error);
