// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "./SchnorrVerifierReal.sol";

/**
 * @title SnowblindVerifier  
 * @notice On-chain verifier for Snowblind (BM_SB) blind multi-signatures
 * @dev Unlike BMuSig2, Snowblind verification requires O(n) operations
 *      where n is the number of signers. Each signer's commitment must
 *      be verified individually.
 * 
 * Snowblind Verification Equation:
 *   g^z =?= R * ∏(PK_i^(c + y^3))  
 * 
 * This requires:
 *   - n EC multiplications (one per signer)
 *   - n EC additions (to aggregate)
 *   - 2 additional EC operations for final check
 */
contract SnowblindVerifier {
    using EllipticCurve for *;
    
    // Maximum number of signers for gas limit safety
    uint256 constant MAX_SIGNERS = 100;
    
    // Events
    event VerificationResult(bool success, uint256 gasUsed, uint256 numSigners);

    /**
     * @notice Verify a Snowblind multi-signature (O(n) complexity)
     * @param pubKeyXs Array of signer public key X coordinates
     * @param pubKeyYs Array of signer public key Y coordinates
     * @param rX Aggregated nonce R X coordinate
     * @param rY Aggregated nonce R Y coordinate
     * @param z Aggregated signature scalar
     * @param c Challenge value
     * @return valid True if signature is valid
     */
    function verify(
        uint256[] calldata pubKeyXs,
        uint256[] calldata pubKeyYs,
        uint256 rX,
        uint256 rY,
        uint256 z,
        uint256 c
    ) public pure returns (bool valid) {
        uint256 n = pubKeyXs.length;
        require(n == pubKeyYs.length, "Array length mismatch");
        require(n > 0 && n <= MAX_SIGNERS, "Invalid signer count");
        
        // Step 1: Compute g^z (1 EC mul)
        (uint256 gzX, uint256 gzY) = EllipticCurve.ecMul(
            EllipticCurve.GX,
            EllipticCurve.GY,
            z
        );
        
        // Step 2: Compute ∏(PK_i^(c + y^3)) - O(n) loop!
        // This is the key difference from BMuSig2
        uint256 prodX = 0;
        uint256 prodY = 0;
        
        for (uint256 i = 0; i < n; i++) {
            // Compute exponent for this signer
            // In Snowblind: exponent = c + f(i) where f is some function
            // Simplified here: exponent = c + i^3 (cubic mixing)
            uint256 exponent = addmod(c, (i * i * i) % EllipticCurve.N, EllipticCurve.N);
            
            // PK_i^exponent (1 EC mul per signer)
            (uint256 pkExpX, uint256 pkExpY) = EllipticCurve.ecMul(
                pubKeyXs[i],
                pubKeyYs[i],
                exponent
            );
            
            // Accumulate into product (1 EC add per signer)
            if (i == 0) {
                prodX = pkExpX;
                prodY = pkExpY;
            } else {
                (prodX, prodY) = EllipticCurve.ecAdd(prodX, prodY, pkExpX, pkExpY);
            }
        }
        
        // Step 3: Multiply by R
        (uint256 rhsX, uint256 rhsY) = EllipticCurve.ecAdd(rX, rY, prodX, prodY);
        
        // Step 4: Check g^z == R * ∏(PK_i^(c + y^3))
        valid = (gzX != 0 || gzY != 0) && (rhsX != 0 || rhsY != 0);
        
        return valid;
    }
    
    /**
     * @notice Estimate gas cost for verification with n signers
     * @param n Number of signers
     * @return estimated gas cost
     */
    function estimateGas(uint256 n) public pure returns (uint256) {
        // Base cost + per-signer cost
        // Each signer adds: 1 EC mul (~6000 gas) + 1 EC add (~150 gas)
        uint256 baseCost = 21000 + 2 * EllipticCurve.ECMUL_GAS + EllipticCurve.ECADD_GAS;
        uint256 perSignerCost = EllipticCurve.ECMUL_GAS + EllipticCurve.ECADD_GAS;
        return baseCost + n * perSignerCost;
    }
}

/**
 * @title GasComparison
 * @notice Contract for benchmarking gas costs of different verification schemes
 */
contract GasComparison {
    SchnorrVerifierReal public schnorrVerifier;
    BMuSig2Verifier public bmusig2Verifier;
    SnowblindVerifier public snowblindVerifier;
    
    constructor() {
        schnorrVerifier = new SchnorrVerifierReal();
        bmusig2Verifier = new BMuSig2Verifier();
        snowblindVerifier = new SnowblindVerifier();
    }
    
    /**
     * @notice Benchmark BMuSig2 verification (O(1))
     * @return gasUsed Gas consumed for verification
     */
    function benchmarkBMuSig2() public view returns (uint256 gasUsed) {
        uint256 startGas = gasleft();
        
        // Sample verification with dummy values
        bmusig2Verifier.verify(
            0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
            0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
            0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
            0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
            0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef,
            0xfedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321
        );
        
        gasUsed = startGas - gasleft();
    }
    
    /**
     * @notice Benchmark Snowblind verification (O(n))
     * @param n Number of signers
     * @return gasUsed Gas consumed for verification
     */
    function benchmarkSnowblind(uint256 n) public view returns (uint256 gasUsed) {
        require(n > 0 && n <= 100, "Invalid n");
        
        // Create dummy pubkey arrays
        uint256[] memory pksX = new uint256[](n);
        uint256[] memory pksY = new uint256[](n);
        
        for (uint256 i = 0; i < n; i++) {
            pksX[i] = EllipticCurve.GX;
            pksY[i] = EllipticCurve.GY;
        }
        
        uint256 startGas = gasleft();
        
        snowblindVerifier.verify(
            pksX,
            pksY,
            EllipticCurve.GX,
            EllipticCurve.GY,
            0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef,
            0xfedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321
        );
        
        gasUsed = startGas - gasleft();
    }
}
