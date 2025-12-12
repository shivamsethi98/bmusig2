#![allow(non_snake_case)]

mod circom_reader;

use circom_reader::{load_r1cs_from_bin_file, R1CS};
use ff::PrimeField;
use libspartan::Instance;
use secq256k1::AffinePoint;
use secq256k1::FieldBytes;
use std::path::PathBuf;

pub fn load_as_spartan_inst(circuit_file: PathBuf, num_pub_inputs: usize) -> Instance {
    let (r1cs, _) = load_r1cs_from_bin_file::<AffinePoint>(&circuit_file);
    let spartan_inst = convert_to_spartan_r1cs(&r1cs, num_pub_inputs);
    spartan_inst
}

fn convert_to_spartan_r1cs<F: PrimeField<Repr = FieldBytes>>(
    r1cs: &R1CS<F>,
    num_pub_inputs: usize,
) -> Instance {
    let num_cons = r1cs.constraints.len();
    let num_vars = r1cs.num_variables;
    let num_inputs = num_pub_inputs;
    
    // Circom witness/R1CS ordering:
    //   0: constant 1
    //   1..num_pub_inputs+1: public inputs
    //   num_pub_inputs+1..: aux variables
    //
    // Spartan expects:
    //   0..num_vars: aux variables
    //   num_vars: constant 1
    //   num_vars+1..: public inputs
    //
    // Note: num_vars in Spartan should equal the number of aux variables,
    // but circom's num_variables includes everything.
    // Actually, let's use circom's total as num_vars and just remap indices.
    
    // Number of elements before aux vars in circom = 1 (const) + num_pub_inputs
    let circom_aux_start = 1 + num_pub_inputs;
    // Number of aux variables
    let num_aux = num_vars - circom_aux_start;
    
    // Remap circom index to Spartan index
    // Circom index j -> Spartan index:
    //   j == 0 (constant 1) -> num_aux
    //   1 <= j <= num_pub_inputs (public input) -> num_aux + 1 + (j - 1) = num_aux + j
    //   j > num_pub_inputs (aux var) -> j - circom_aux_start
    let remap = |j: usize| -> usize {
        if j == 0 {
            // Constant 1
            num_aux
        } else if j <= num_pub_inputs {
            // Public input (1-indexed in circom, becomes num_aux + 1 + (j-1) = num_aux + j)
            num_aux + j
        } else {
            // Aux variable: shift down by circom_aux_start
            j - circom_aux_start
        }
    };

    let mut A = vec![];
    let mut B = vec![];
    let mut C = vec![];

    for (i, constraint) in r1cs.constraints.iter().enumerate() {
        let (a, b, c) = constraint;

        for (j, coeff) in a.iter() {
            let bytes: [u8; 32] = coeff.to_repr().into();
            A.push((i, remap(*j), bytes));
        }

        for (j, coeff) in b.iter() {
            let bytes: [u8; 32] = coeff.to_repr().into();
            B.push((i, remap(*j), bytes));
        }

        for (j, coeff) in c.iter() {
            let bytes: [u8; 32] = coeff.to_repr().into();
            C.push((i, remap(*j), bytes));
        }
    }

    let inst = Instance::new(
        num_cons,
        num_aux,  // Only aux variables count as "vars" in Spartan
        num_inputs,
        A.as_slice(),
        B.as_slice(),
        C.as_slice(),
    )
    .unwrap();

    inst
}
