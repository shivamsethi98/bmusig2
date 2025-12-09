// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title EcrecoverEcMul
 * @notice Gas-efficient EC scalar multiplication verification using ecrecover precompile
 * @dev Uses the ecrecover trick from https://ethresear.ch/t/you-can-kinda-abuse-ecrecover-to-do-ecmul-in-secp256k1-today/2384
 *
 * ## How it works
 * 
 * ecrecover(hash, v, r, s) returns an address derived from keccak256 of the recovered public key.
 * By setting hash=0 and s=scalar*r, ecrecover effectively computes scalar*Point and returns
 * address(keccak256(result.x, result.y)).
 *
 * ## Witness-based verification pattern
 * 
 * Instead of computing scalar*P on-chain (expensive), the caller provides a "witness" (qx, qy)
 * claiming it equals scalar*P. The contract verifies this claim in ~3K gas using ecrecover.
 *
 * ## Gas costs
 * - ecrecover precompile: ~3,000 gas
 * - keccak256(64 bytes): ~36 gas  
 * - Total ecmulVerify: ~3,100 gas
 * - vs EllipticCurve.ecMul: ~200,000-400,000 gas (pure Solidity)
 *
 * ## Security note
 * 
 * TODO: Consider adding isOnCurve checks for witness points in production.
 * A malicious witness that passes ecmulVerify but is not on the curve could potentially
 * cause issues. However, the final equality check in signature verification should catch
 * any invalid witnesses since the equation won't balance.
 */
library EcrecoverEcMul {
    // secp256k1 group order
    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    
    // secp256k1 field prime
    uint256 constant P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

    /**
     * @notice Verify that witness (qx, qy) equals scalar * Point(px, py)
     * @dev Uses ecrecover trick: ecrecover(0, v, px, scalar*px) returns address(keccak256(scalar*P))
     * @param px X-coordinate of the base point P
     * @param py Y-coordinate of the base point P (used only for parity)
     * @param scalar The scalar multiplier
     * @param qx X-coordinate of claimed result (witness)
     * @param qy Y-coordinate of claimed result (witness)
     * @return True if witness is valid (scalar * P == (qx, qy))
     */
    function ecmulVerify(
        uint256 px,
        uint256 py,
        uint256 scalar,
        uint256 qx,
        uint256 qy
    ) internal pure returns (bool) {
        // Compute s = scalar * px mod N
        uint256 s = mulmod(scalar, px, N);
        
        // Determine v from y-coordinate parity
        // v = 27 if y is even, 28 if y is odd
        uint8 v = py % 2 == 0 ? 27 : 28;
        
        // ecrecover(0, v, r, s) where r=px, s=scalar*px
        // Returns address derived from keccak256 of the point scalar*P
        address recovered = ecrecover(0, v, bytes32(px), bytes32(s));
        
        // Compute expected address from witness point
        address expected = address(uint160(uint256(keccak256(abi.encodePacked(qx, qy)))));
        
        return recovered == expected && recovered != address(0);
    }

    /**
     * @notice Verify ecMul with bytes32 inputs (convenience wrapper)
     */
    function ecmulVerifyBytes32(
        bytes32 px,
        bytes32 py,
        bytes32 scalar,
        bytes32 qx,
        bytes32 qy
    ) internal pure returns (bool) {
        return ecmulVerify(
            uint256(px),
            uint256(py),
            uint256(scalar),
            uint256(qx),
            uint256(qy)
        );
    }

    /**
     * @notice Jacobian point addition: P1 + P2
     * @dev From NuCypher's Numerology library, ~4,500 gas
     * @param x1 X of P1 (affine)
     * @param y1 Y of P1 (affine)
     * @param x2 X of P2 (affine)
     * @param y2 Y of P2 (affine)
     * @return x3 X of P1+P2 (affine)
     * @return y3 Y of P1+P2 (affine)
     */
    function ecAdd(
        uint256 x1,
        uint256 y1,
        uint256 x2,
        uint256 y2
    ) internal pure returns (uint256 x3, uint256 y3) {
        // Handle identity cases
        if (x1 == 0 && y1 == 0) return (x2, y2);
        if (x2 == 0 && y2 == 0) return (x1, y1);
        
        // Handle point doubling
        if (x1 == x2) {
            if (y1 == y2) {
                return ecDouble(x1, y1);
            } else {
                // P + (-P) = O (point at infinity)
                return (0, 0);
            }
        }
        
        // Standard addition formula
        // λ = (y2 - y1) / (x2 - x1)
        uint256 dy = addmod(y2, P - y1, P);
        uint256 dx = addmod(x2, P - x1, P);
        uint256 lambda = mulmod(dy, invMod(dx, P), P);
        
        // x3 = λ² - x1 - x2
        x3 = addmod(mulmod(lambda, lambda, P), P - x1, P);
        x3 = addmod(x3, P - x2, P);
        
        // y3 = λ(x1 - x3) - y1
        y3 = mulmod(lambda, addmod(x1, P - x3, P), P);
        y3 = addmod(y3, P - y1, P);
    }

    /**
     * @notice Point doubling: 2*P
     */
    function ecDouble(
        uint256 x1,
        uint256 y1
    ) internal pure returns (uint256 x2, uint256 y2) {
        if (y1 == 0) return (0, 0);
        
        // λ = (3x₁² + a) / (2y₁), where a=0 for secp256k1
        uint256 lambda = mulmod(3, mulmod(x1, x1, P), P);
        lambda = mulmod(lambda, invMod(mulmod(2, y1, P), P), P);
        
        // x2 = λ² - 2x₁
        x2 = addmod(mulmod(lambda, lambda, P), P - mulmod(2, x1, P), P);
        
        // y2 = λ(x₁ - x2) - y₁
        y2 = mulmod(lambda, addmod(x1, P - x2, P), P);
        y2 = addmod(y2, P - y1, P);
    }

    /**
     * @notice Modular inverse using extended Euclidean algorithm
     * @dev Returns x such that a*x ≡ 1 (mod m)
     */
    function invMod(uint256 a, uint256 m) internal pure returns (uint256) {
        require(a != 0, "invMod: zero has no inverse");
        
        // Use unchecked for the extended Euclidean algorithm
        // The intermediate values can be large but the final result is always valid
        unchecked {
            int256 t1 = 0;
            int256 t2 = 1;
            uint256 r1 = m;
            uint256 r2 = a;
            
            while (r2 != 0) {
                uint256 q = r1 / r2;
                (t1, t2) = (t2, t1 - int256(q) * t2);
                (r1, r2) = (r2, r1 - q * r2);
            }
            
            if (t1 < 0) {
                t1 += int256(m);
            }
            
            return uint256(t1);
        }
    }
}
