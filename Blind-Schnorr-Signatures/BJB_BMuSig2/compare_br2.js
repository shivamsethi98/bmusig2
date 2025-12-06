const circomlibjs = require('circomlibjs');

function toString(F, el) {
    return F.toString(el);
}

function toField(F, s) {
    return F.e(BigInt(s));
}

async function main() {
    const babyJub = await circomlibjs.buildBabyjub();
    const F = babyJub.F;

    const point = (x, y) => [toField(F, x), toField(F, y)];

    const R1 = point(
        "19786417520477630354946802094300438442888696553128741946785348309472083171228",
        "20022038054323364800081340265070184253313417486274924769871569220039193952706"
    );
    const R2 = point(
        "12096393739180712150168533404808888506860804125551312550451809050750569477038",
        "19099532248385519090671901076442314923592934435839225861462912815168909554469"
    );
    const scalarB = BigInt("12884957997251164442394583491502067333433612001656772527375502561732550656665");

    console.log("R2 in curve:", babyJub.inCurve(R2));
    console.log("R2 in subgroup:", babyJub.inSubgroup(R2));

    const bR2 = babyJub.mulPointEscalar(R2, scalarB);
    console.log("bR2.x =", toString(F, bR2[0]));
    console.log("bR2.y =", toString(F, bR2[1]));

    const R = babyJub.addPoint(R1, bR2);
    console.log("R.x =", toString(F, R[0]));
    console.log("R.y =", toString(F, R[1]));
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});
