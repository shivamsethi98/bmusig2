// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./EcrecoverEcMul.sol";

/**
 * @title BMuSig2SpartanVerifierOptimized
 * @notice Gas-optimized BMuSig2 Schnorr verification using ecrecover precompile
 * @dev Replaces expensive EllipticCurve.ecMul (~300K gas) with witness-based ecmulVerify (~3K gas)
 *
 * ## Verification Equation
 * 
 *   s' * G == R' + c' * X_agg
 *
 * ## Optimization Strategy
 *
 * Instead of computing s'*G and c'*X on-chain, the caller provides witness points:
 *   - (sG_x, sG_y): claimed s' * G
 *   - (cX_x, cX_y): claimed c' * X_agg
 *
 * The contract verifies these witnesses using ecrecover (~3K gas each), then checks
 * the final equation using EC addition (~4.5K gas).
 *
 * ## Gas Comparison
 *
 * | Operation              | Original (EllipticCurve.sol) | Optimized (ecrecover) |
 * |------------------------|------------------------------|----------------------|
 * | s' * G verification    | ~300,000 gas                 | ~3,000 gas           |
 * | c' * X verification    | ~300,000 gas                 | ~3,000 gas           |
 * | R' + c'*X addition     | ~15,000 gas                  | ~4,500 gas           |
 * | Challenge computation  | ~10,000 gas                  | ~10,000 gas          |
 * | **Total**              | **~625,000 gas**             | **~20,500 gas**      |
 *
 * ## API Change
 *
 * Caller must compute witness points off-chain and pass them to verify().
 * This is acceptable since the prover already computes these during signing.
 *
 * ## Security Note
 *
 * TODO: Consider adding isOnCurve validation for witness points in production.
 * Invalid witnesses will fail the final equality check, but explicit validation
 * adds defense-in-depth (~2K gas per point).
 */
contract BMuSig2SpartanVerifierOptimized {
    using EcrecoverEcMul for *;

    // secp256k1 curve parameters
    uint256 constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint256 constant GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;
    uint256 constant PP = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    uint256 constant NN = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    // Circuit generator point (from bmusig2.circom)
    uint256 constant CIRCUIT_GX = 0x90C74AF33F31D922A23931F358A0354B7BCD5C765CC1FCEACC3B3D197E1076F1;
    uint256 constant CIRCUIT_GY = 0xA1C1011C097A6B3FFB4757C5683861EE6BD989645F04CC968FF697B6CF3D0A49;

    /**
     * @notice Verify BMuSig2 signature with witness-based ecMul verification
     * @param xAggX X-coordinate of aggregated public key
     * @param xAggY Y-coordinate of aggregated public key
     * @param rPrimeX X-coordinate of R' (signature nonce)
     * @param rPrimeY Y-coordinate of R' (signature nonce)
     * @param sPrime Signature scalar s'
     * @param msgHash SHA256(witness) as field element
     * @param sGx X-coordinate of witness for s'*G
     * @param sGy Y-coordinate of witness for s'*G
     * @param cXx X-coordinate of witness for c'*X_agg
     * @param cXy Y-coordinate of witness for c'*X_agg
     * @return valid True if signature and witnesses are valid
     */
    function verify(
        uint256 xAggX,
        uint256 xAggY,
        uint256 rPrimeX,
        uint256 rPrimeY,
        uint256 sPrime,
        uint256 msgHash,
        uint256 sGx,
        uint256 sGy,
        uint256 cXx,
        uint256 cXy
    ) public pure returns (bool valid) {
        // Compute challenge using circuit-compatible encoding
        uint256 c = computeCircuitChallenge(rPrimeX, xAggX, msgHash);
        
        // Verify witness: s' * G == (sGx, sGy)
        require(
            EcrecoverEcMul.ecmulVerify(GX, GY, sPrime, sGx, sGy),
            "Invalid sG witness"
        );
        
        // Verify witness: c * X_agg == (cXx, cXy)
        require(
            EcrecoverEcMul.ecmulVerify(xAggX, xAggY, c, cXx, cXy),
            "Invalid cX witness"
        );
        
        // Compute RHS: R' + c * X_agg
        (uint256 rhsX, uint256 rhsY) = EcrecoverEcMul.ecAdd(rPrimeX, rPrimeY, cXx, cXy);
        
        // Verify: s' * G == R' + c * X_agg
        valid = (sGx == rhsX && sGy == rhsY);
    }

    /**
     * @notice Verify with circuit generator point
     * @dev Uses the same generator as bmusig2.circom for testing circuit compatibility
     */
    function verifyWithCircuitGenerator(
        uint256 xAggX,
        uint256 xAggY,
        uint256 rPrimeX,
        uint256 rPrimeY,
        uint256 sPrime,
        uint256 msgHash,
        uint256 sGx,
        uint256 sGy,
        uint256 cXx,
        uint256 cXy
    ) public pure returns (bool valid) {
        uint256 c = computeCircuitChallenge(rPrimeX, xAggX, msgHash);
        
        // Verify witness: s' * CIRCUIT_G == (sGx, sGy)
        require(
            EcrecoverEcMul.ecmulVerify(CIRCUIT_GX, CIRCUIT_GY, sPrime, sGx, sGy),
            "Invalid sG witness"
        );
        
        // Verify witness: c * X_agg == (cXx, cXy)
        require(
            EcrecoverEcMul.ecmulVerify(xAggX, xAggY, c, cXx, cXy),
            "Invalid cX witness"
        );
        
        // Compute RHS: R' + c * X_agg
        (uint256 rhsX, uint256 rhsY) = EcrecoverEcMul.ecAdd(rPrimeX, rPrimeY, cXx, cXy);
        
        valid = (sGx == rhsX && sGy == rhsY);
    }

    // ========== Challenge Computation (unchanged from BMuSig2SpartanVerifier) ==========

    /**
     * @notice Compute Circom-compatible SHA256 challenge
     * @dev Replicates the bit encoding used by Num2Bits and circomlib SHA256
     */
    function computeCircuitChallenge(
        uint256 rPrimeX,
        uint256 xAggX,
        uint256 msgHash
    ) public pure returns (uint256 challenge) {
        bytes memory preimage = new bytes(96);
        
        _encodeCircomStyle(preimage, 0, rPrimeX);
        _encodeCircomStyle(preimage, 32, xAggX);
        _encodeCircomStyle(preimage, 64, msgHash);
        
        bytes32 hashResult = sha256(preimage);
        challenge = _decodeCircomStyle(hashResult);
        challenge = challenge % NN;
    }
    
    function _encodeCircomStyle(bytes memory output, uint256 offset, uint256 value) internal pure {
        for (uint256 i = 0; i < 32; i++) {
            uint8 leByte = uint8(value >> (i * 8));
            uint8 reversed = _reverseBits(leByte);
            output[offset + i] = bytes1(reversed);
        }
    }
    
    function _reverseBits(uint8 b) internal pure returns (uint8) {
        uint8 result = 0;
        for (uint8 i = 0; i < 8; i++) {
            if ((b >> i) & 1 == 1) {
                result |= uint8(1 << (7 - i));
            }
        }
        return result;
    }
    
    function _decodeCircomStyle(bytes32 hash) internal pure returns (uint256 result) {
        result = 0;
        for (uint256 byteIdx = 0; byteIdx < 32; byteIdx++) {
            uint8 b = uint8(hash[byteIdx]);
            for (uint256 bitInByte = 0; bitInByte < 8; bitInByte++) {
                uint256 globalBit = byteIdx * 8 + bitInByte;
                uint8 bitValue = (b >> (7 - bitInByte)) & 1;
                if (bitValue == 1) {
                    result |= (1 << globalBit);
                }
            }
        }
    }

    /**
     * @notice Estimate gas for optimized verification
     * @return Estimated gas cost (constant, O(1))
     */
    function estimateGas() external pure returns (uint256) {
        // 2x ecmulVerify: ~6,000 gas
        // 1x ecAdd: ~4,500 gas
        // Challenge computation: ~10,000 gas
        // Overhead: ~500 gas
        return 21000;
    }
}
