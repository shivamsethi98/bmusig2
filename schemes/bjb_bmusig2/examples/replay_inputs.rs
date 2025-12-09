use bjb_bmusig2::protocol::*;
use ark_ed_on_bn254::{EdwardsAffine, EdwardsProjective};
use ark_ff::PrimeField;
use core::str::FromStr;

fn fr(s: &str) -> BN254Fr {
    BN254Fr::from_str(s).expect("invalid field element")
}

fn point(x: &str, y: &str) -> EdwardsAffine {
    EdwardsAffine::new_unchecked(fr(x), fr(y))
}

fn main() {
    // Constants pulled from test_real_witness.js
    let x = point(
        "17658235242353777763339519567374123148591156029885664020152838013758931842134",
        "21023089279599913423952753517404411030832637850248859055201176298213357666664",
    );
    let r1 = point(
        "19786417520477630354946802094300438442888696553128741946785348309472083171228",
        "20022038054323364800081340265070184253313417486274924769871569220039193952706",
    );
    let r2 = point(
        "12096393739180712150168533404808888506860804125551312550451809050750569477038",
        "19099532248385519090671901076442314923592934435839225861462912815168909554469",
    );
    let b = fr("12884957997251164442394583491502067333433612001656772527375502561732550656665");

    let r1_proj = EdwardsProjective::from(circ_to_ark(&r1));
    let r2_proj = EdwardsProjective::from(circ_to_ark(&r2));
    let b_scalar = bn254_to_bjb(&b);
    let b_r2_proj = scalar_mul(&b_scalar, &r2_proj);
    let b_r2_affine = to_affine(&b_r2_proj);

    println!("b*R2.x = {}", b_r2_affine.x);
    println!("b*R2.y = {}", b_r2_affine.y);

    let r_eff_proj = point_add(&r1_proj, &b_r2_proj);
    let r_eff_affine = to_affine(&r_eff_proj);

    println!("R_eff.x = {}", r_eff_affine.x);
    println!("R_eff.y = {}", r_eff_affine.y);

    println!("Done");
}
