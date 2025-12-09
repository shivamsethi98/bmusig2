// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./EcrecoverEcMul.sol";

/**
 * @title SnowblindVerifierOptimized
 * @notice Gas-optimized Snowblind (BM_SB) verification using ecrecover precompile
 * @dev Replaces O(n) expensive ecMul calls with witness-based ecmulVerify
 *
 * ## Verification Equation (from CCS'24 paper)
 *
 *   g^z̄ · h^ȳ = R̄ · Π(pk_i^{c̄_i + ȳ³})
 *
 * ## Optimization Strategy
 *
 * Instead of computing EC multiplications on-chain, caller provides witnesses:
 *   - (gzX, gzY): claimed g^z̄
 *   - (hyX, hyY): claimed h^ȳ  
 *   - (pkExpX[i], pkExpY[i]): claimed pk_i^{c̄_i + ȳ³} for each signer
 *
 * ## Gas Comparison (for n signers)
 *
 * | Operation              | Original               | Optimized              |
 * |------------------------|------------------------|------------------------|
 * | g^z̄ computation       | ~300,000 gas           | ~3,000 gas             |
 * | h^ȳ computation        | ~300,000 gas           | ~3,000 gas             |
 * | n × pk^exp             | n × ~300,000 gas       | n × ~3,000 gas         |
 * | EC additions           | (n+2) × ~15,000 gas    | (n+2) × ~4,500 gas     |
 * | **Total (n=3)**        | **~1,200,000 gas**     | **~30,000 gas**        |
 * | **Total (n=10)**       | **~3,400,000 gas**     | **~60,000 gas**        |
 *
 * ## API Change
 *
 * Caller must compute all witness points off-chain and pass them to verify().
 * For n signers, this requires (n+2) witness points.
 *
 * ## Security Note
 *
 * TODO: Consider adding isOnCurve validation for witness points in production.
 * Invalid witnesses will fail the final equality check (LHS != RHS), but explicit
 * validation adds defense-in-depth (~2K gas per point, totaling 2K*(n+2) extra gas).
 */
contract SnowblindVerifierOptimized {
    using EcrecoverEcMul for *;

    // secp256k1 curve parameters
    uint256 constant PP = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    uint256 constant NN = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    
    // Generator point G
    uint256 constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint256 constant GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;
    
    // Secondary generator H (2·G) - computed at deployment
    uint256 public immutable HX;
    uint256 public immutable HY;
    
    // Maximum signers
    uint256 constant MAX_SIGNERS = 100;

    // Events
    event VerificationResult(bool success, uint256 gasUsed, uint256 numSigners);

    constructor() {
        // Compute H = 2·G
        (HX, HY) = EcrecoverEcMul.ecDouble(GX, GY);
    }

    /**
     * @notice Verify Snowblind signature with witness-based ecMul verification
     * @dev Computes challenges on-chain: c̄_i = H_sig(K̄, pk_i, R̄, m)
     * @param pubKeyXs Array of signer public key X coordinates
     * @param pubKeyYs Array of signer public key Y coordinates
     * @param rBarX Blinded nonce R̄ X coordinate
     * @param rBarY Blinded nonce R̄ Y coordinate
     * @param yBar Blinded aggregated y (ȳ)
     * @param zBar Aggregated signature (z̄)
     * @param message The signed message
     * @param gzWitness Witness for g^z̄ as [x, y]
     * @param hyWitness Witness for h^ȳ as [x, y]
     * @param pkExpWitnessesX Array of X coords for pk_i^{c̄_i + ȳ³} witnesses
     * @param pkExpWitnessesY Array of Y coords for pk_i^{c̄_i + ȳ³} witnesses
     * @return valid True if signature and all witnesses are valid
     */
    function verify(
        uint256[] calldata pubKeyXs,
        uint256[] calldata pubKeyYs,
        uint256 rBarX,
        uint256 rBarY,
        uint256 yBar,
        uint256 zBar,
        bytes calldata message,
        uint256[2] calldata gzWitness,
        uint256[2] calldata hyWitness,
        uint256[] calldata pkExpWitnessesX,
        uint256[] calldata pkExpWitnessesY
    ) external view returns (bool valid) {
        uint256 n = pubKeyXs.length;
        require(n == pubKeyYs.length, "Array length mismatch");
        require(n == pkExpWitnessesX.length && n == pkExpWitnessesY.length, "Witness array mismatch");
        require(n > 0 && n <= MAX_SIGNERS, "Invalid signer count");
        
        // Compute aggregated public key K̄ = Σpk_i
        (uint256 kBarX, uint256 kBarY) = (pubKeyXs[0], pubKeyYs[0]);
        for (uint256 i = 1; i < n; i++) {
            (kBarX, kBarY) = EcrecoverEcMul.ecAdd(kBarX, kBarY, pubKeyXs[i], pubKeyYs[i]);
        }
        
        // Compute ȳ³ mod N
        uint256 yBarCubed = mulmod(mulmod(yBar, yBar, NN), yBar, NN);
        
        // Verify witness: g^z̄ == gzWitness
        require(
            EcrecoverEcMul.ecmulVerify(GX, GY, zBar, gzWitness[0], gzWitness[1]),
            "Invalid g^zBar witness"
        );
        
        // Verify witness: h^ȳ == hyWitness
        require(
            EcrecoverEcMul.ecmulVerify(HX, HY, yBar, hyWitness[0], hyWitness[1]),
            "Invalid h^yBar witness"
        );
        
        // Compute LHS: g^z̄ · h^ȳ
        (uint256 lhsX, uint256 lhsY) = EcrecoverEcMul.ecAdd(
            gzWitness[0], gzWitness[1],
            hyWitness[0], hyWitness[1]
        );
        
        // Verify each pk_i^{c̄_i + ȳ³} witness and compute RHS product
        uint256 rhsX = rBarX;
        uint256 rhsY = rBarY;
        
        for (uint256 i = 0; i < n; i++) {
            // Compute challenge on-chain: c̄_i = SHA256(K̄, pk_i, R̄, m) mod N
            uint256 challenge = uint256(sha256(abi.encodePacked(
                "BM_SB/Sig",
                kBarX, kBarY,
                pubKeyXs[i], pubKeyYs[i],
                rBarX, rBarY,
                message
            ))) % NN;
            
            // Compute exponent = c̄_i + ȳ³ (mod N)
            uint256 exponent = addmod(challenge, yBarCubed, NN);
            
            // Verify witness: pk_i^exponent == (pkExpWitnessesX[i], pkExpWitnessesY[i])
            require(
                EcrecoverEcMul.ecmulVerify(
                    pubKeyXs[i], pubKeyYs[i],
                    exponent,
                    pkExpWitnessesX[i], pkExpWitnessesY[i]
                ),
                "Invalid pk^exp witness"
            );
            
            // Accumulate: RHS = RHS · pk_i^exponent
            (rhsX, rhsY) = EcrecoverEcMul.ecAdd(
                rhsX, rhsY,
                pkExpWitnessesX[i], pkExpWitnessesY[i]
            );
        }
        
        // Final check: LHS == RHS
        valid = (lhsX == rhsX && lhsY == rhsY);
    }



    /**
     * @notice Get secondary generator H coordinates
     */
    function getGeneratorH() external view returns (uint256, uint256) {
        return (HX, HY);
    }
}
