// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title BMuSig2SchnorrVerifier
 * @notice Verify BMuSig2 Schnorr signatures using ecrecover hack
 * @dev Based on https://github.com/noot/schnorr-verify
 * 
 * Standard Schnorr verification: s·G = R + c·X
 * 
 * The ecrecover trick:
 *   ecrecover(sp, parity, px, ep) recovers R where:
 *     sp = -(s·px) mod N
 *     ep = -(c·px) mod N
 * 
 * Then verify: e == keccak256(R || parity || px || message)
 * 
 * Gas cost: ~3,000-5,000 gas (constant, O(1))
 */
contract BMuSig2SchnorrVerifier {
    // secp256k1 group order
    uint256 constant public Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    // Events for gas tracking
    event VerificationResult(bool success, uint256 gasUsed);

    /**
     * @notice Verify a Schnorr signature using ecrecover
     * @param parity Public key y-coordinate parity (27 or 28)
     * @param px Public key x-coordinate (X_agg for BMuSig2)
     * @param message The signed message (32 bytes)
     * @param e Schnorr signature challenge (c in s·G = R + c·X)
     * @param s Schnorr signature scalar
     * @return True if signature is valid
     */
    function verify(
        uint8 parity,
        bytes32 px,
        bytes32 message,
        bytes32 e,
        bytes32 s
    ) public pure returns (bool) {
        // Compute sp = Q - (s * px) mod Q
        bytes32 sp = bytes32(Q - mulmod(uint256(s), uint256(px), Q));
        // Compute ep = Q - (e * px) mod Q
        bytes32 ep = bytes32(Q - mulmod(uint256(e), uint256(px), Q));

        require(sp != 0, "Invalid signature: sp is zero");
        
        // ecrecover recovers R from the signature
        // r input = px, s input = ep
        address R = ecrecover(sp, parity, px, ep);
        require(R != address(0), "ecrecover failed");
        
        // Verify: e == H(R || parity || px || message)
        return e == keccak256(abi.encodePacked(R, parity, px, message));
    }

    /**
     * @notice Verify with separate R point (alternative interface)
     * @param pkX Aggregated public key X coordinate  
     * @param pkY Aggregated public key Y coordinate
     * @param rX Nonce R x-coordinate
     * @param rY Nonce R y-coordinate  
     * @param s Signature scalar
     * @param message The signed message
     * @return True if signature is valid
     */
    function verifyWithR(
        uint256 pkX,
        uint256 pkY,
        uint256 rX,
        uint256 rY,
        uint256 s,
        bytes calldata message
    ) public pure returns (bool) {
        // Compute challenge: c = H(R || X_agg || message)
        bytes32 e = keccak256(abi.encodePacked(rX, rY, pkX, pkY, message));
        
        // Determine parity from pkY
        uint8 parity = uint8(27 + (pkY % 2));
        
        // Use ecrecover verification
        return verify(parity, bytes32(pkX), keccak256(message), e, bytes32(s));
    }

    /**
     * @notice Estimate gas for BMuSig2 verification
     * @return Estimated gas cost (constant regardless of signers)
     */
    function estimateGas() public pure returns (uint256) {
        // ecrecover: ~3000 gas
        // keccak256: ~30 gas
        // overhead: ~500 gas
        return 3500;
    }
}
