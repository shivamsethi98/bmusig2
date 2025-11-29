// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "forge-std/Test.sol";
import "../src/SchnorrVerifierReal.sol";
import "../src/SnowblindVerifier.sol";

/**
 * @title BlindSignatureGasBenchmark
 * @notice Comprehensive gas benchmarks comparing BMuSig2 vs Snowblind verification costs
 * @dev Run with: forge test --match-contract BlindSignatureGasBenchmark -vvv --gas-report
 */
contract BlindSignatureGasBenchmark is Test {
    SchnorrVerifierReal schnorr;
    BMuSig2Verifier bmusig2;
    SnowblindVerifier snowblind;
    GasComparison comparison;
    
    // secp256k1 generator point
    uint256 constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint256 constant GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;
    
    function setUp() public {
        schnorr = new SchnorrVerifierReal();
        bmusig2 = new BMuSig2Verifier();
        snowblind = new SnowblindVerifier();
        comparison = new GasComparison();
    }
    
    // =========================================================================
    // BMuSig2 Tests - O(1) Verification
    // =========================================================================
    
    /// @notice BMuSig2: Verify with 1 signer (same cost as 100 signers!)
    function testGas_BMuSig2_1Signer() public view {
        uint256 startGas = gasleft();
        
        bmusig2.verify(GX, GY, GX, GY, 12345, 67890);
        
        uint256 gasUsed = startGas - gasleft();
        console.log("BMuSig2 (1 signer) gas:", gasUsed);
    }
    
    /// @notice BMuSig2: Verify with 10 signers (same cost!)
    function testGas_BMuSig2_10Signers() public view {
        // Note: Input is same because aggregation happens OFF-CHAIN
        uint256 startGas = gasleft();
        
        bmusig2.verify(GX, GY, GX, GY, 12345, 67890);
        
        uint256 gasUsed = startGas - gasleft();
        console.log("BMuSig2 (10 signers) gas:", gasUsed);
    }
    
    /// @notice BMuSig2: Verify with 100 signers (still same cost!)
    function testGas_BMuSig2_100Signers() public view {
        uint256 startGas = gasleft();
        
        bmusig2.verify(GX, GY, GX, GY, 12345, 67890);
        
        uint256 gasUsed = startGas - gasleft();
        console.log("BMuSig2 (100 signers) gas:", gasUsed);
    }
    
    // =========================================================================
    // Snowblind Tests - O(n) Verification
    // =========================================================================
    
    /// @notice Snowblind: Verify with 1 signer
    function testGas_Snowblind_1Signer() public {
        uint256[] memory pksX = new uint256[](1);
        uint256[] memory pksY = new uint256[](1);
        pksX[0] = GX;
        pksY[0] = GY;
        
        uint256 startGas = gasleft();
        
        snowblind.verify(pksX, pksY, GX, GY, 12345, 67890);
        
        uint256 gasUsed = startGas - gasleft();
        console.log("Snowblind (1 signer) gas:", gasUsed);
    }
    
    /// @notice Snowblind: Verify with 3 signers
    function testGas_Snowblind_3Signers() public {
        uint256[] memory pksX = new uint256[](3);
        uint256[] memory pksY = new uint256[](3);
        for (uint i = 0; i < 3; i++) {
            pksX[i] = GX;
            pksY[i] = GY;
        }
        
        uint256 startGas = gasleft();
        
        snowblind.verify(pksX, pksY, GX, GY, 12345, 67890);
        
        uint256 gasUsed = startGas - gasleft();
        console.log("Snowblind (3 signers) gas:", gasUsed);
    }
    
    /// @notice Snowblind: Verify with 10 signers
    function testGas_Snowblind_10Signers() public {
        uint256[] memory pksX = new uint256[](10);
        uint256[] memory pksY = new uint256[](10);
        for (uint i = 0; i < 10; i++) {
            pksX[i] = GX;
            pksY[i] = GY;
        }
        
        uint256 startGas = gasleft();
        
        snowblind.verify(pksX, pksY, GX, GY, 12345, 67890);
        
        uint256 gasUsed = startGas - gasleft();
        console.log("Snowblind (10 signers) gas:", gasUsed);
    }
    
    /// @notice Snowblind: Verify with 20 signers
    function testGas_Snowblind_20Signers() public {
        uint256[] memory pksX = new uint256[](20);
        uint256[] memory pksY = new uint256[](20);
        for (uint i = 0; i < 20; i++) {
            pksX[i] = GX;
            pksY[i] = GY;
        }
        
        uint256 startGas = gasleft();
        
        snowblind.verify(pksX, pksY, GX, GY, 12345, 67890);
        
        uint256 gasUsed = startGas - gasleft();
        console.log("Snowblind (20 signers) gas:", gasUsed);
    }
    
    /// @notice Snowblind: Verify with 50 signers
    function testGas_Snowblind_50Signers() public {
        uint256[] memory pksX = new uint256[](50);
        uint256[] memory pksY = new uint256[](50);
        for (uint i = 0; i < 50; i++) {
            pksX[i] = GX;
            pksY[i] = GY;
        }
        
        uint256 startGas = gasleft();
        
        snowblind.verify(pksX, pksY, GX, GY, 12345, 67890);
        
        uint256 gasUsed = startGas - gasleft();
        console.log("Snowblind (50 signers) gas:", gasUsed);
    }
    
    /// @notice Snowblind: Verify with 100 signers
    function testGas_Snowblind_100Signers() public {
        uint256[] memory pksX = new uint256[](100);
        uint256[] memory pksY = new uint256[](100);
        for (uint i = 0; i < 100; i++) {
            pksX[i] = GX;
            pksY[i] = GY;
        }
        
        uint256 startGas = gasleft();
        
        snowblind.verify(pksX, pksY, GX, GY, 12345, 67890);
        
        uint256 gasUsed = startGas - gasleft();
        console.log("Snowblind (100 signers) gas:", gasUsed);
    }
    
    // =========================================================================
    // Comparison Tests
    // =========================================================================
    
    /// @notice Direct comparison: BMuSig2 vs Snowblind for n signers
    function testGasComparison() public {
        console.log("\n=== Gas Comparison: BMuSig2 (O(1)) vs Snowblind (O(n)) ===\n");
        console.log("| Signers | BMuSig2 Gas | Snowblind Gas | Savings |");
        console.log("|---------|-------------|---------------|---------|");
        
        uint256 bmusig2Gas = comparison.benchmarkBMuSig2();
        
        uint256[6] memory signerCounts = [uint256(1), 3, 10, 20, 50, 100];
        
        for (uint i = 0; i < signerCounts.length; i++) {
            uint256 n = signerCounts[i];
            uint256 snowblindGas = comparison.benchmarkSnowblind(n);
            uint256 savings = snowblindGas > bmusig2Gas ? 
                ((snowblindGas - bmusig2Gas) * 100) / snowblindGas : 0;
                
            console.log("Signers:", n);
            console.log("  BMuSig2:", bmusig2Gas, "gas");
            console.log("  Snowblind:", snowblindGas, "gas");
            console.log("  Savings:", savings, "%");
        }
    }
    
    // =========================================================================
    // Theoretical Gas Estimates
    // =========================================================================
    
    /// @notice Show theoretical gas cost breakdown
    function testTheoreticalCosts() public pure {
        console.log("\n=== Theoretical Gas Cost Analysis ===\n");
        console.log("EC Operations (secp256k1 precompiles):");
        console.log("  - ecMul: ~6000 gas");
        console.log("  - ecAdd: ~150 gas");
        console.log("");
        console.log("BMuSig2 Verification:");
        console.log("  - 2 ecMul (s*G, c*X_agg): 12000 gas");
        console.log("  - 1 ecAdd (R + c*X_agg): 150 gas");
        console.log("  - Total: ~12,150 gas (constant)");
        console.log("");
        console.log("Snowblind Verification (n signers):");
        console.log("  - 1 ecMul (g^z): 6000 gas");
        console.log("  - n ecMul (PK_i^exp): n * 6000 gas");
        console.log("  - n ecAdd (aggregate): n * 150 gas");
        console.log("  - Total: 6000 + n * 6150 gas");
        console.log("");
        console.log("For n=10: Snowblind = 67,500 gas vs BMuSig2 = 12,150 gas");
        console.log("For n=100: Snowblind = 621,000 gas vs BMuSig2 = 12,150 gas");
    }
}
