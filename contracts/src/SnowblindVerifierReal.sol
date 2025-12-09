// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "elliptic-curve-solidity/contracts/EllipticCurve.sol";

/**
 * @title SnowblindVerifierReal
 * @notice Verifies BM_SB (Snowblind) blind multi-signatures on secp256k1
 * @dev Uses the Witnet elliptic-curve-solidity library for real EC operations
 * 
 * Verification Equation (from CCS'24 paper Figure 2):
 *   g^z̄ · h^ȳ = R̄ · Π(pk_i^{c̄_i + ȳ³})
 * 
 * where:
 *   - g: secp256k1 generator point
 *   - h: secondary generator H = hash_to_curve("BM_SB/GeneratorH") or 2·G
 *   - z̄: aggregated signature scalar
 *   - ȳ: blinded aggregated y value  
 *   - R̄: blinded aggregate nonce point
 *   - pk_i: public key of signer i
 *   - c̄_i: blinded challenge for signer i (recomputed or provided)
 * 
 * Gas complexity: O(n) where n = number of signers
 *   - 2 ecMul for left side
 *   - n ecMul + n ecAdd for right side product
 *   - ~6000 gas per ecMul, ~150 gas per ecAdd
 *   - Total: ~12,000 + n * 6,150 gas
 */
contract SnowblindVerifierReal {
    // ========== secp256k1 Curve Parameters ==========
    
    // Field prime p
    uint256 constant PP = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    
    // Group order n
    uint256 constant NN = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    
    // Curve coefficient a (secp256k1: y² = x³ + 7, so a=0)
    uint256 constant AA = 0;
    
    // Curve coefficient b (secp256k1: y² = x³ + 7, so b=7)
    uint256 constant BB = 7;
    
    // Generator point G
    uint256 constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint256 constant GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;
    
    // Secondary generator H (computed in constructor as 2·G)
    uint256 public immutable HX;
    uint256 public immutable HY;
    
    // Maximum signers (gas safety)
    uint256 constant MAX_SIGNERS = 100;

    // Events
    event VerificationResult(bool success, uint256 gasUsed, uint256 numSigners);

    // ========== Constructor ==========
    
    constructor() {
        // Compute H = 2·G (double the generator)
        // In production, use proper hash-to-curve: H = hash_to_curve("BM_SB/GeneratorH")
        (HX, HY) = EllipticCurve.ecMul(2, GX, GY, AA, PP);
    }

    // ========== Verification Functions ==========

    /**
     * @notice Verify a Snowblind signature with pre-computed challenges
     * @param pubKeyXs Array of signer public key X coordinates
     * @param pubKeyYs Array of signer public key Y coordinates
     * @param rBarX Blinded nonce R̄ X coordinate
     * @param rBarY Blinded nonce R̄ Y coordinate
     * @param yBar Blinded aggregated y (ȳ = α·y)
     * @param zBar Aggregated signature (z̄ = r + α³·z + α·b)
     * @param challenges Array of blinded challenges c̄_i for each signer
     * @return valid True if signature is valid
     */
    function verify(
        uint256[] calldata pubKeyXs,
        uint256[] calldata pubKeyYs,
        uint256 rBarX,
        uint256 rBarY,
        uint256 yBar,
        uint256 zBar,
        uint256[] calldata challenges
    ) external view returns (bool valid) {
        uint256 n = pubKeyXs.length;
        require(n == pubKeyYs.length && n == challenges.length, "Array length mismatch");
        require(n > 0 && n <= MAX_SIGNERS, "Invalid signer count");
        
        // Compute ȳ³ mod N
        uint256 yBarCubed = mulmod(mulmod(yBar, yBar, NN), yBar, NN);
        
        // Left side: g^z̄ · h^ȳ
        (uint256 lhsX, uint256 lhsY) = _computeLeftSide(zBar, yBar);
        
        // Right side: R̄ · Π(pk_i^{c̄_i + ȳ³})
        (uint256 rhsX, uint256 rhsY) = _computeRightSide(
            rBarX, rBarY,
            pubKeyXs, pubKeyYs,
            challenges,
            yBarCubed
        );
        
        // Verify: LHS == RHS
        return (lhsX == rhsX) && (lhsY == rhsY);
    }

    /**
     * @notice Verify with on-chain challenge computation
     * @dev Computes c̄_i = H_sig(K̄, pk_i, R̄, m) for each signer
     * @param pubKeyXs Array of signer public key X coordinates
     * @param pubKeyYs Array of signer public key Y coordinates
     * @param rBarX Blinded nonce R̄ X coordinate
     * @param rBarY Blinded nonce R̄ Y coordinate
     * @param yBar Blinded aggregated y
     * @param zBar Aggregated signature
     * @param message The signed message
     * @return valid True if signature is valid
     */
    function verifyWithChallengeComputation(
        uint256[] calldata pubKeyXs,
        uint256[] calldata pubKeyYs,
        uint256 rBarX,
        uint256 rBarY,
        uint256 yBar,
        uint256 zBar,
        bytes calldata message
    ) external view returns (bool valid) {
        uint256 n = pubKeyXs.length;
        require(n == pubKeyYs.length, "Array length mismatch");
        require(n > 0 && n <= MAX_SIGNERS, "Invalid signer count");
        
        // Compute aggregated public key K̄ = Σpk_i
        (uint256 kBarX, uint256 kBarY) = (pubKeyXs[0], pubKeyYs[0]);
        for (uint256 i = 1; i < n; i++) {
            (kBarX, kBarY) = EllipticCurve.ecAdd(
                kBarX, kBarY,
                pubKeyXs[i], pubKeyYs[i],
                AA, PP
            );
        }
        
        // Compute per-signer challenges: c̄_i = H_sig(K̄, pk_i, R̄, m)
        uint256[] memory challenges = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            challenges[i] = uint256(keccak256(abi.encodePacked(
                "BM_SB/Sig",
                kBarX, kBarY,
                pubKeyXs[i], pubKeyYs[i],
                rBarX, rBarY,
                message
            ))) % NN;
        }
        
        // Compute ȳ³ mod N
        uint256 yBarCubed = mulmod(mulmod(yBar, yBar, NN), yBar, NN);
        
        // Left side: g^z̄ · h^ȳ
        (uint256 lhsX, uint256 lhsY) = _computeLeftSide(zBar, yBar);
        
        // Right side: R̄ · Π(pk_i^{c̄_i + ȳ³})
        (uint256 rhsX, uint256 rhsY) = _computeRightSideMemory(
            rBarX, rBarY,
            pubKeyXs, pubKeyYs,
            challenges,
            yBarCubed
        );
        
        return (lhsX == rhsX) && (lhsY == rhsY);
    }

    // ========== Internal Helper Functions ==========

    /**
     * @notice Compute left side: g^z̄ · h^ȳ
     */
    function _computeLeftSide(
        uint256 zBar,
        uint256 yBar
    ) internal view returns (uint256 x, uint256 y) {
        // g^z̄
        (uint256 gzX, uint256 gzY) = EllipticCurve.ecMul(zBar, GX, GY, AA, PP);
        
        // h^ȳ
        (uint256 hyX, uint256 hyY) = EllipticCurve.ecMul(yBar, HX, HY, AA, PP);
        
        // g^z̄ · h^ȳ
        (x, y) = EllipticCurve.ecAdd(gzX, gzY, hyX, hyY, AA, PP);
    }

    /**
     * @notice Compute right side: R̄ · Π(pk_i^{c̄_i + ȳ³}) with calldata challenges
     */
    function _computeRightSide(
        uint256 rBarX,
        uint256 rBarY,
        uint256[] calldata pubKeyXs,
        uint256[] calldata pubKeyYs,
        uint256[] calldata challenges,
        uint256 yBarCubed
    ) internal view returns (uint256 x, uint256 y) {
        x = rBarX;
        y = rBarY;
        
        for (uint256 i = 0; i < pubKeyXs.length; i++) {
            // exponent = c̄_i + ȳ³ (mod N)
            uint256 exponent = addmod(challenges[i], yBarCubed, NN);
            
            // pk_i^exponent
            (uint256 termX, uint256 termY) = EllipticCurve.ecMul(
                exponent,
                pubKeyXs[i],
                pubKeyYs[i],
                AA,
                PP
            );
            
            // Accumulate: result = result · pk_i^exponent
            (x, y) = EllipticCurve.ecAdd(x, y, termX, termY, AA, PP);
        }
    }

    /**
     * @notice Compute right side with memory challenges array
     */
    function _computeRightSideMemory(
        uint256 rBarX,
        uint256 rBarY,
        uint256[] calldata pubKeyXs,
        uint256[] calldata pubKeyYs,
        uint256[] memory challenges,
        uint256 yBarCubed
    ) internal view returns (uint256 x, uint256 y) {
        x = rBarX;
        y = rBarY;
        
        for (uint256 i = 0; i < pubKeyXs.length; i++) {
            uint256 exponent = addmod(challenges[i], yBarCubed, NN);
            
            (uint256 termX, uint256 termY) = EllipticCurve.ecMul(
                exponent,
                pubKeyXs[i],
                pubKeyYs[i],
                AA,
                PP
            );
            
            (x, y) = EllipticCurve.ecAdd(x, y, termX, termY, AA, PP);
        }
    }

    // ========== Gas Estimation ==========

    /**
     * @notice Estimate gas cost for n signers
     * @param n Number of signers
     * @return Estimated gas cost
     */
    function estimateGas(uint256 n) external pure returns (uint256) {
        // Based on elliptic-curve-solidity benchmarks:
        // ecMul (256-bit): ~200,000-400,000 gas (pure Solidity, no precompile)
        // ecAdd: ~10,000-20,000 gas
        // 
        // Left side: 2 ecMul + 1 ecAdd = ~600,000 + 15,000 = 615,000 gas
        // Right side: n ecMul + n ecAdd = n * (300,000 + 15,000) = n * 315,000 gas
        // 
        // Total: ~615,000 + n * 315,000 gas
        // 
        // WARNING: This is very expensive compared to native precompiles!
        // BN254 ecMul precompile: 6,000 gas
        // secp256k1 pure Solidity ecMul: ~300,000 gas (50x more expensive)
        
        uint256 ecMulGas = 300000;
        uint256 ecAddGas = 15000;
        uint256 baseCost = 21000;
        
        uint256 leftSide = 2 * ecMulGas + ecAddGas;
        uint256 rightSide = n * (ecMulGas + ecAddGas);
        
        return baseCost + leftSide + rightSide;
    }

    /**
     * @notice Get the secondary generator H coordinates
     */
    function getGeneratorH() external view returns (uint256, uint256) {
        return (HX, HY);
    }

    /**
     * @notice Verify a point is on secp256k1
     */
    function isOnCurve(uint256 x, uint256 y) external pure returns (bool) {
        return EllipticCurve.isOnCurve(x, y, AA, BB, PP);
    }
}
