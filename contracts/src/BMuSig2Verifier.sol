
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./EcrecoverEcMul.sol";

/**
 * @title BMuSig2SpartanVerifierOptimized
 * @notice Gas-optimized BMuSig2 Schnorr verification using ecrecover precompile

 *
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
        // Reject malleable or malformed inputs: s' must be canonical (s' and
        // s' + n would otherwise both verify) and R', X must be curve points.
        if (sPrime == 0 || sPrime >= NN) return false;
        if (!_onCurve(rPrimeX, rPrimeY) || !_onCurve(xAggX, xAggY)) return false;

        // Compute challenge using standard SHA256
        uint256 c = computeChallenge(rPrimeX, xAggX, msgHash);
        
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
        // Reject malleable or malformed inputs: s' must be canonical (s' and
        // s' + n would otherwise both verify) and R', X must be curve points.
        if (sPrime == 0 || sPrime >= NN) return false;
        if (!_onCurve(rPrimeX, rPrimeY) || !_onCurve(xAggX, xAggY)) return false;

        uint256 c = computeChallenge(rPrimeX, xAggX, msgHash);
        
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

    /// y^2 == x^3 + 7 (mod p) with canonical coordinates
    function _onCurve(uint256 x, uint256 y) internal pure returns (bool) {
        if (x >= PP || y >= PP) return false;
        uint256 rhs = addmod(mulmod(mulmod(x, x, PP), x, PP), 7, PP);
        return mulmod(y, y, PP) == rhs;
    }

    // ========== Challenge Computation ==========

    /**
     * @notice Compute Circom-compatible SHA256 challenge
     * @dev Replicates the bit encoding used by Num2Bits and circomlib SHA256
     * Optimized to avoid nested loops where possible
     */
    function computeChallenge(
        uint256 rPrimeX,
        uint256 xAggX,
        uint256 msgHash
    ) public pure returns (uint256 challenge) {
        bytes memory preimage = new bytes(96);
        
        // Encode each value with Circom-style bit reversal (LE bytes, bits reversed within each byte)
        _encodeCircomStyle(preimage, 0, rPrimeX);
        _encodeCircomStyle(preimage, 32, xAggX);
        _encodeCircomStyle(preimage, 64, msgHash);
        
        bytes32 hashResult = sha256(preimage);
        challenge = _decodeCircomStyle(hashResult);
        challenge = challenge % NN;
    }
    
    /**
     * @notice Encode uint256 to Circom-compatible format
     * @dev LE bytes with bits reversed within each byte
     */
    function _encodeCircomStyle(bytes memory output, uint256 offset, uint256 value) internal pure {
        for (uint256 i = 0; i < 32; i++) {
            uint8 leByte = uint8(value >> (i * 8));
            uint8 reversed = _reverseBits(leByte);
            output[offset + i] = bytes1(reversed);
        }
    }
    
    /**
     * @notice Reverse bits in a byte using parallel bit swap
     * @dev Optimized O(log n) bit reversal instead of O(n) loop
     */
    function _reverseBits(uint8 b) internal pure returns (uint8) {
        // Swap adjacent bits
        b = ((b & 0xAA) >> 1) | ((b & 0x55) << 1);
        // Swap pairs
        b = ((b & 0xCC) >> 2) | ((b & 0x33) << 2);
        // Swap nibbles
        b = ((b & 0xF0) >> 4) | ((b & 0x0F) << 4);
        return b;
    }
    
    /**
     * @notice Decode SHA256 output from Circom format
     */
    function _decodeCircomStyle(bytes32 hash) internal pure returns (uint256 result) {
        result = 0;
        for (uint256 byteIdx = 0; byteIdx < 32; byteIdx++) {
            uint8 b = uint8(hash[byteIdx]);
            uint8 reversed = _reverseBits(b);
            result |= uint256(reversed) << (byteIdx * 8);
        }
    }

    /**
     * @notice Estimate gas for optimized verification
     * @return Estimated gas cost (constant, O(1))
     */
    function estimateGas() external pure returns (uint256) {
        // 2x ecmulVerify: ~6,000 gas
        // 1x ecAdd: ~4,500 gas
        // Challenge computation: ~50,000 gas (Circom encoding)
        // Overhead: ~500 gas
        return 61000;
    }
}
