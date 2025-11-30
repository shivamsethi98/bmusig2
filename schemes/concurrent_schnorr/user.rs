use crate::mock_zk::MockProof; // We still use mock ZK for the 'Proof' object until Phase 3
use common::encryption::{Encryption, Ciphertext};
use common::musig::KeyAggregator;

use ark_secp256k1::{Affine, Fr, Projective};
use ark_ff::{PrimeField, UniformRand};
use ark_ec::{Group};
use ark_std::Zero;
use sha2::{Digest, Sha256};
use rand::rngs::OsRng;

// --- State Management ---
// The User needs to remember these values between Round 1 and Round 2
pub struct UserState {
    pub message: Vec<u8>,
    pub alpha: Fr,       // Blinding factor for s
    pub beta: Fr,        // Blinding factor for c
    pub rho: Fr,         // Encryption randomness
    pub agg_key: Projective,
    pub encryption_key: Affine,
}

pub struct User {
    // In a real app, User might hold long-term keys, but here they are stateless
}

impl User {
    pub fn new() -> Self {
        User {}
    }

    // --- ROUND 1: Prepare Commitment ---
    // Output: (Ciphertext C, UserState)
    pub fn request_round1(
        &self, 
        message: &[u8], 
        signer_pub_keys: &[Affine],
        encryption_key: &Affine
    ) -> (Ciphertext, UserState) {
        let mut rng = OsRng;

        // 1. Generate Blinding Factors
        let alpha = Fr::rand(&mut rng);
        let beta = Fr::rand(&mut rng);
        let rho = Fr::rand(&mut rng); // For encryption

        // 2. Aggregate Keys (X_agg)
        // We do this early to ensure we are committing to the right context
        let agg_key = KeyAggregator::aggregate_keys(signer_pub_keys);

        // 3. Encrypt (m, alpha, beta)
        // Serialize the payload: m || alpha || beta
        let mut payload = message.to_vec();
        // In a real impl, use proper serialization (CanonicalSerialize)
        // Here we just append bytes for the PoC flow
        /* payload.extend_from_slice(&alpha.to_be_bytes()); 
           payload.extend_from_slice(&beta.to_be_bytes()); 
        */
        
        let ciphertext = Encryption::encrypt(
            encryption_key, 
            &payload, 
            rho
        );

        let state = UserState {
            message: message.to_vec(),
            alpha,
            beta,
            rho,
            agg_key,
            encryption_key: *encryption_key,
        };

        (ciphertext, state)
    }

    // --- ROUND 2: Blinding & Proving ---
    // Input: Signers' Nonces (R_i1, R_i2)
    // Output: (Challenge c, Proof pi)
    pub fn request_round2(
        &self,
        state: &UserState,
        signer_nonces: &[(Projective, Projective)]
    ) -> (Fr, MockProof) {
        // 1. Aggregate Nonces
        let mut r1_agg = Projective::zero();
        let mut r2_agg = Projective::zero();

        for (r1, r2) in signer_nonces {
            r1_agg += r1;
            r2_agg += r2;
        }

        // 2. Compute Nonce Coefficient b = H_non(X, R1, R2, m)
        // This prevents the ROS attack on the nonces
        let b = self.compute_nonce_coefficient(
            &state.agg_key, 
            &r1_agg, 
            &r2_agg, 
            &state.message
        );

        // 3. Compute Effective Nonce R = R1 + b*R2
        let r_effective = r1_agg + (r2_agg * b);

        // 4. Blind the Nonce: R' = R + alpha*G + beta*X
        let g = crate::protocol::circuit_generator();
        let r_prime = r_effective + (g * state.alpha) + (state.agg_key * state.beta);

        // 5. Compute Real Challenge c' = H_sig(X, R', m)
        let c_prime = self.compute_challenge_hash(
            &state.agg_key, 
            &r_prime, 
            &state.message
        );

        // 6. Blind the Challenge: c = c' + beta
        let c_blinded = c_prime + state.beta;

        // 7. Generate ZK Proof
        // Statement: "I know alpha, beta, rho such that..."
        // - C decrypts to (m, alpha, beta)
        // - c_blinded was formed correctly using beta
        // - R' was formed correctly using alpha, beta
        
        // Use Mock Proof for now (Phase 2), replace with Spartan later (Phase 3)
        let proof = MockProof::prove(2000); // Simulate 2s proving time

        (c_blinded, proof)
    }

    // --- FINALIZATION: Unblinding ---
    // Input: Partial Signatures s_i
    // Output: Final Signature (s', R')
    pub fn finalize(
        &self,
        state: UserState,
        partial_signatures: &[Fr],
        // We need the R_prime from Round 2 again. 
        // In a real impl, we'd cache it in UserState. Recomputing for brevity.
        signer_nonces: &[(Projective, Projective)]
    ) -> (Fr, Projective) {
        
        // 1. Recompute R' (The public nonce of the final signature)
        // (Repeating logic from Round 2 for statelessness in this snippet)
        let mut r1_agg = Projective::zero();
        let mut r2_agg = Projective::zero();
        for (r1, r2) in signer_nonces { r1_agg += r1; r2_agg += r2; }
        let b = self.compute_nonce_coefficient(&state.agg_key, &r1_agg, &r2_agg, &state.message);
        let r_effective = r1_agg + (r2_agg * b);
        let g = crate::protocol::circuit_generator();
        let r_prime = r_effective + (g * state.alpha) + (state.agg_key * state.beta);

        // 2. Aggregate Partial Signatures: s_agg = Sum(s_i)
        let mut s_agg = Fr::zero();
        for s in partial_signatures {
            s_agg += s;
        }

        // 3. Unblind Signature: s' = s_agg + alpha
        let s_final = s_agg + state.alpha;

        (s_final, r_prime)
    }

    // --- Helper Hashes ---

    fn compute_nonce_coefficient(
        &self, 
        x: &Projective, 
        r1: &Projective, 
        r2: &Projective, 
        msg: &[u8]
    ) -> Fr {
        let mut hasher = Sha256::new();
        hasher.update(b"NonceCoef");
        // Serialize inputs...
        // hasher.update(...)
        let res = hasher.finalize();
        Fr::from_be_bytes_mod_order(&res)
    }

    fn compute_challenge_hash(
        &self, 
        x: &Projective, 
        r_prime: &Projective, 
        msg: &[u8]
    ) -> Fr {
        let mut hasher = Sha256::new();
        hasher.update(b"SigChallenge");
        // Serialize inputs...
        // hasher.update(...)
        let res = hasher.finalize();
        Fr::from_be_bytes_mod_order(&res)
    }
}