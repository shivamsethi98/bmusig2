// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./EcrecoverEcMul.sol";

/**
 * @title SnowblindVerifier
 * @notice Snowblind (BM_SB) signature verification using ecrecover precompile for ecMul
 * @dev Uses ecrecover trick to verify EC scalar multiplications (same as using precompile)
 *
 * ## Verification Equation (from CCS'24 paper)
 *
 *   g^z̄ · h^ȳ = R̄ · Π(pk_i^{c̄_i + ȳ³})
 *
 * ## How ecrecover is used as ecMul precompile
 *
 * secp256k1 has no native ecMul precompile, but ecrecover (0x01) can verify:
 *   ecrecover(0, v, r, s=r*k) returns address(k * Point(r,y))
 *
 * Caller provides witness points, contract verifies via ecrecover:
 *   - (gzX, gzY): g^z̄ verified via ecmulVerify(G, z̄, witness)
 *   - (hyX, hyY): h^ȳ verified via ecmulVerify(H, ȳ, witness)
 *   - (pkExpX[i], pkExpY[i]): pk_i^{c̄_i + ȳ³} verified via ecmulVerify
 *
 * ## Complexity: O(n) for n signers (no key aggregation)
 */
contract SnowblindVerifier {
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
        
        // Compute domain separator: SHA256("DOMAIN_BM_SB")
        bytes32 domain = sha256("DOMAIN_BM_SB");
        
        for (uint256 i = 0; i < n; i++) {
            // Compute challenge on-chain: c̄_i = SHA256(domain, pks, pk_i, m, R̄) mod N
            // Matches Python: H_sig(pks, pk, m, R_bar)
            uint256 challenge = uint256(sha256(abi.encodePacked(
                domain,
                _encodePubKeys(pubKeyXs, pubKeyYs),
                pubKeyXs[i], pubKeyYs[i],
                message,
                rBarX, rBarY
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
    
    /**
     * @notice Encode all public keys as bytes (for hash preimage)
     * @dev Matches Python's serialize(pks) which encodes each point as (x, y)
     */
    function _encodePubKeys(
        uint256[] calldata pubKeyXs,
        uint256[] calldata pubKeyYs
    ) internal pure returns (bytes memory) {
        uint256 n = pubKeyXs.length;
        bytes memory result = new bytes(n * 64); // 32 bytes for x + 32 bytes for y per key
        
        for (uint256 i = 0; i < n; i++) {
            // Encode each coordinate as 32-byte big-endian
            for (uint256 j = 0; j < 32; j++) {
                result[i * 64 + j] = bytes1(uint8(pubKeyXs[i] >> (8 * (31 - j))));
                result[i * 64 + 32 + j] = bytes1(uint8(pubKeyYs[i] >> (8 * (31 - j))));
            }
        }
        
        return result;
    }
}
