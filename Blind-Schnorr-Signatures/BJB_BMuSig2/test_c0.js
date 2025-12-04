const circomlibjs = require('circomlibjs');

async function main() {
    const babyjub = await circomlibjs.buildBabyjub();
    const F = babyjub.F;
    
    // Get the base point from circomlibjs
    const base = babyjub.Base8;
    console.log("circomlibjs Base8.x:", F.toString(base[0]));
    console.log("circomlibjs Base8.y:", F.toString(base[1]));
    
    // rho from Rust
    const rho = BigInt("179929036359408306661086139557385773631896944766174085163460043860554401879");
    
    // Compute g^rho
    const c0 = babyjub.mulPointEscalar(base, rho);
    console.log("\nComputed C0 = g^rho:");
    console.log("C0.x:", F.toString(c0[0]));
    console.log("C0.y:", F.toString(c0[1]));
    
    // C0 from Rust
    console.log("\nRust C0:");
    console.log("C0.x:", "17848237376667181606983190582796061581599885106806724080325336631582520988649");
    console.log("C0.y:", "11031501616681925350173162645604700302517276994577607432294274814720047354269");
}

main().catch(console.error);
