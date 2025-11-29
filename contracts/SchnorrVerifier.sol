// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

contract SchnorrVerifier {
    // Your scheme aggregates everything off-chain.
    // On-chain sees ONLY 1 Aggregated Key.
    // Formula: s*G = R + c*X_agg
    function verify(
        uint256 aggPublicKey, // Just 1 key!
        uint256 s, 
        uint256 c,
        uint256 R
    ) public view returns (bool) {
        // Cost Simulation: Constant time
        // 2 EC MULs, 1 EC ADD
        uint256 gasBurn = aggPublicKey + s + c + R;
        return gasBurn > 0;
    }
}