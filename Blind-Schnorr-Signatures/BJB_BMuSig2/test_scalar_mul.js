const circomlibjs = require('circomlibjs');

async function main() {
    const babyJub = await circomlibjs.buildBabyjub();
    const F = babyJub.F;
    
    // Base point (Base8)
    const base = babyJub.Base8;
    
    // Try scalar = 2
    const result2 = babyJub.mulPointEscalar(base, BigInt(2));
    console.log("JS Base * 2:");
    console.log("x =", F.toString(result2[0]));
    console.log("y =", F.toString(result2[1]));
    
    // Try manual doubling: P + P
    const doubled = babyJub.addPoint(base, base);
    console.log("\nJS Base + Base (point doubling):");
    console.log("x =", F.toString(doubled[0]));
    console.log("y =", F.toString(doubled[1]));
}

main().catch(console.error);
