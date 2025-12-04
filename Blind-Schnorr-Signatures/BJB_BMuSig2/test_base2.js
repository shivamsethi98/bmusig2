const circomlibjs = require('circomlibjs');

async function main() {
    const babyJub = await circomlibjs.buildBabyjub();
    const F = babyJub.F;
    
    // Base point (Base8 from circomlib)
    const base = [
        F.e("5299619240641551281634865583518297030282874472190772894086521144482721001553"),
        F.e("16950150798460657717958625567821834550301663161624707787222815936182638968203")
    ];
    
    // base * 1
    const base1 = babyJub.mulPointEscalar(base, BigInt(1));
    console.log("JS base * 1:");
    console.log("x =", F.toString(base1[0]));
    console.log("y =", F.toString(base1[1]));
    
    // base * 2
    const base2 = babyJub.mulPointEscalar(base, BigInt(2));
    console.log("\nJS base * 2:");
    console.log("x =", F.toString(base2[0]));
    console.log("y =", F.toString(base2[1]));
    
    // Check Base8 property
    console.log("\nbabyJub.Base8:");
    console.log("x =", F.toString(babyJub.Base8[0]));
    console.log("y =", F.toString(babyJub.Base8[1]));
    
    // rho from our example
    const rho = BigInt("179929036359408306661086139557385773631896944766174085163460043860554401879");
    const c0 = babyJub.mulPointEscalar(base, rho);
    console.log("\nJS C0 = base * rho:");
    console.log("x =", F.toString(c0[0]));
    console.log("y =", F.toString(c0[1]));
}

main().catch(console.error);
