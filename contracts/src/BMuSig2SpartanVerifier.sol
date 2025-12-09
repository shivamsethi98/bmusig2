// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "elliptic-curve-solidity/contracts/EllipticCurve.sol";

/**
 * @title BMuSig2SpartanVerifier
 * @notice Verifies BMuSig2 Schnorr signatures using the same challenge computation as the Spartan circuit
 * @dev The challenge is computed as SHA256(R'.x || X.x || msg_hash) with Circom-compatible bit encoding
 *
 * Circuit challenge computation (from bmusig2.circom STEP 7):
 *   1. Num2Bits(R'.x) -> 256 bits, LSB at index 0
 *   2. Num2Bits(X.x)  -> 256 bits, LSB at index 0  
 *   3. Num2Bits(msg)  -> 256 bits, LSB at index 0
 *   4. SHA256 over all 768 bits (circomlib packs in[8*i+j] as MSB of byte[i])
 *   5. Bits2Num on SHA256 output
 *
 * Verification equation: s' * G == R' + c' * X_agg
 */
contract BMuSig2SpartanVerifier {
    // secp256k1 curve parameters
    uint256 constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint256 constant GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;
    uint256 constant AA = 0;
    uint256 constant BB = 7;
    uint256 constant PP = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    uint256 constant NN = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    // Circuit generator point (different from standard secp256k1 G!)
    // From bmusig2.circom: 
    // G[0] = 65485170049033141755572552932091555440395722142984193594072873483228125624049
    // G[1] = 73163377763031141032501259779738441094247887834941211187427503803434828368457
    uint256 constant CIRCUIT_GX = 0x90C74AF33F31D922A23931F358A0354B7BCD5C765CC1FCEACC3B3D197E1076F1;
    uint256 constant CIRCUIT_GY = 0xA1C1011C097A6B3FFB4757C5683861EE6BD989645F04CC968FF697B6CF3D0A49;

    /**
     * @notice Compute Circom-compatible SHA256 challenge
     * @dev Replicates the bit encoding used by Num2Bits and circomlib SHA256
     * @param rPrimeX x-coordinate of R' (blinded nonce)
     * @param xAggX x-coordinate of aggregated public key
     * @param msgHash SHA256 hash of witness data (as field element)
     * @return challenge The computed challenge c'
     */
    function computeCircuitChallenge(
        uint256 rPrimeX,
        uint256 xAggX,
        uint256 msgHash
    ) public pure returns (uint256 challenge) {
        // The circuit does:
        // 1. Num2Bits outputs bit[i] = (x >> i) & 1 (LSB first)
        // 2. SHA256 in circomlib packs: byte[i] = Σ(in[8*i + j] * 2^(7-j))
        //    So in[8*i] becomes MSB of byte[i]
        // 3. This effectively reverses bit order within each byte
        
        bytes memory preimage = new bytes(96); // 3 * 32 bytes
        
        // Convert each 256-bit number using Circom's encoding
        // For a number x, Num2Bits outputs [bit0, bit1, ..., bit255] where bit0 = x & 1
        // SHA256 then packs: byte[0] = bit0*128 + bit1*64 + ... + bit7*1
        // This is equivalent to reversing bits within each byte of the LE representation
        
        _encodeCircomStyle(preimage, 0, rPrimeX);
        _encodeCircomStyle(preimage, 32, xAggX);
        _encodeCircomStyle(preimage, 64, msgHash);
        
        // Compute SHA256
        bytes32 hashResult = sha256(preimage);
        
        // Convert SHA256 output back using Bits2Num logic
        // SHA256 out[i] corresponds to bit position i
        // out[8*j + k] = bit (7-k) of byte[j]
        // Bits2Num: result = Σ(out[i] * 2^i)
        challenge = _decodeCircomStyle(hashResult);
        
        // Reduce mod N (secp256k1 scalar field order)
        challenge = challenge % NN;
    }
    
    /**
     * @notice Encode a 256-bit number in Circom's Num2Bits -> SHA256 format
     * @dev Reverses bit order within each byte of LE representation
     */
    function _encodeCircomStyle(bytes memory output, uint256 offset, uint256 value) internal pure {
        // Convert to little-endian bytes first
        for (uint256 i = 0; i < 32; i++) {
            uint8 leByte = uint8(value >> (i * 8));
            // Reverse bits within this byte
            // Num2Bits: bit[8*i + j] = (leByte >> j) & 1 for j=0..7
            // SHA256 packing: byte[i] = Σ(bit[8*i + j] * 2^(7-j))
            // This reverses the bit order within the byte
            uint8 reversed = _reverseBits(leByte);
            output[offset + i] = bytes1(reversed);
        }
    }
    
    /**
     * @notice Reverse bits within a byte
     */
    function _reverseBits(uint8 b) internal pure returns (uint8) {
        uint8 result = 0;
        for (uint8 i = 0; i < 8; i++) {
            if ((b >> i) & 1 == 1) {
                result |= uint8(1 << (7 - i));
            }
        }
        return result;
    }
    
    /**
     * @notice Decode SHA256 output using Circom's Bits2Num logic
     * @dev SHA256 out[8*j + k] = bit (7-k) of byte[j], Bits2Num sums out[i] * 2^i
     */
    function _decodeCircomStyle(bytes32 hash) internal pure returns (uint256 result) {
        result = 0;
        for (uint256 byteIdx = 0; byteIdx < 32; byteIdx++) {
            uint8 b = uint8(hash[byteIdx]);
            for (uint256 bitInByte = 0; bitInByte < 8; bitInByte++) {
                uint256 globalBit = byteIdx * 8 + bitInByte;
                // SHA256 out[globalBit] = bit (7 - bitInByte) of byte[byteIdx]
                uint8 bitValue = (b >> (7 - bitInByte)) & 1;
                // Bits2Num: this bit contributes 2^globalBit
                if (bitValue == 1) {
                    result |= (1 << globalBit);
                }
            }
        }
    }

    /**
     * @notice Verify a BMuSig2 Schnorr signature
     * @param xAggX x-coordinate of aggregated public key
     * @param xAggY y-coordinate of aggregated public key
     * @param rPrimeX x-coordinate of R' (signature nonce)
     * @param rPrimeY y-coordinate of R' (signature nonce)
     * @param sPrime signature scalar s'
     * @param msgHash SHA256(witness) as a field element
     * @return valid True if signature is valid
     */
    function verify(
        uint256 xAggX,
        uint256 xAggY,
        uint256 rPrimeX,
        uint256 rPrimeY,
        uint256 sPrime,
        uint256 msgHash
    ) public pure returns (bool valid) {
        // Compute challenge using circuit-compatible encoding
        uint256 c = computeCircuitChallenge(rPrimeX, xAggX, msgHash);
        
        // Verify: s' * G == R' + c * X_agg
        // LHS: s' * G
        (uint256 sGx, uint256 sGy) = EllipticCurve.ecMul(sPrime, GX, GY, AA, PP);
        
        // RHS: c * X_agg
        (uint256 cXx, uint256 cXy) = EllipticCurve.ecMul(c, xAggX, xAggY, AA, PP);
        
        // RHS: R' + c * X_agg
        (uint256 rhsX, uint256 rhsY) = EllipticCurve.ecAdd(rPrimeX, rPrimeY, cXx, cXy, AA, PP);
        
        // Check equality
        valid = (sGx == rhsX && sGy == rhsY);
    }
    
    /**
     * @notice Verify with circuit generator point (for testing circuit compatibility)
     * @dev Uses the same generator point as bmusig2.circom
     */
    function verifyWithCircuitGenerator(
        uint256 xAggX,
        uint256 xAggY,
        uint256 rPrimeX,
        uint256 rPrimeY,
        uint256 sPrime,
        uint256 msgHash
    ) public pure returns (bool valid) {
        // Compute challenge
        uint256 c = computeCircuitChallenge(rPrimeX, xAggX, msgHash);
        
        // LHS: s' * G (using circuit generator)
        (uint256 sGx, uint256 sGy) = EllipticCurve.ecMul(sPrime, CIRCUIT_GX, CIRCUIT_GY, AA, PP);
        
        // RHS: c * X_agg
        (uint256 cXx, uint256 cXy) = EllipticCurve.ecMul(c, xAggX, xAggY, AA, PP);
        
        // RHS: R' + c * X_agg
        (uint256 rhsX, uint256 rhsY) = EllipticCurve.ecAdd(rPrimeX, rPrimeY, cXx, cXy, AA, PP);
        
        valid = (sGx == rhsX && sGy == rhsY);
    }
}
