//! Gas Measurement Module
//!
//! Provides gas estimation for on-chain signature verification.
//! Uses static estimates based on contract analysis and forge tests.

use anyhow::Result;
use std::process::Command;
use std::path::Path;

/// Gas costs for secp256k1 EC operations (based on EIP-196/197 style)
pub mod costs {
    /// Base transaction gas
    pub const TX_BASE: u64 = 21000;
    /// EC point addition (alt_bn128 precompile cost)
    pub const EC_ADD: u64 = 150;
    /// EC scalar multiplication (alt_bn128 precompile cost)
    pub const EC_MUL: u64 = 6000;
    /// Memory operations overhead
    pub const MEMORY_OPS: u64 = 500;
    /// Storage read (cold)
    pub const SLOAD_COLD: u64 = 2100;
    /// Storage read (warm)
    pub const SLOAD_WARM: u64 = 100;
}

/// Estimate gas for BMuSig2 verification (O(1))
/// 
/// Verification equation: s*G == R + c*X_agg
/// Operations: 2 EC muls + 1 EC add
pub fn estimate_bmusig2_gas(_num_signers: usize) -> u64 {
    // BMuSig2 is O(1) - same gas regardless of number of signers!
    // The aggregation happens off-chain, on-chain just verifies one Schnorr sig
    
    costs::TX_BASE
        + 2 * costs::EC_MUL  // s*G and c*X_agg
        + costs::EC_ADD      // R + c*X_agg
        + costs::MEMORY_OPS  // Input handling
}

/// Estimate gas for Snowblind verification (O(n))
/// 
/// Verification equation: g^z̄ · h^ȳ == R̄ · Π(pk_i^{c̄_i + ȳ³})
/// Operations: 2 EC muls (base) + n*(EC mul + EC add) for pubkey loop
pub fn estimate_snowblind_gas(num_signers: usize) -> u64 {
    let n = num_signers as u64;
    
    // Base operations: g^z̄ and h^ȳ
    let base_ops = 2 * costs::EC_MUL + costs::EC_ADD;
    
    // Per-signer: pk_i^exponent + accumulate
    let per_signer = costs::EC_MUL + costs::EC_ADD;
    
    costs::TX_BASE
        + base_ops
        + n * per_signer
        + costs::MEMORY_OPS * (1 + n / 10)  // Array handling grows with n
}

/// Gas measurement results from actual contract execution
#[derive(Debug, Clone)]
pub struct GasResult {
    pub scheme: String,
    pub num_signers: usize,
    pub estimated_gas: u64,
    pub actual_gas: Option<u64>,
}

/// Run forge tests and parse gas results
pub fn run_forge_gas_tests(contracts_path: &Path) -> Result<Vec<GasResult>> {
    // Run forge test with gas report
    let output = Command::new("forge")
        .args(["test", "--match-contract", "BlindSignatureGasBenchmark", "--gas-report", "-vvv"])
        .current_dir(contracts_path)
        .output()?;
    
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut results = Vec::new();
    
    // Parse gas from test output
    // Looking for lines like: [PASS] testGas_BMuSig2_1Signer() (gas: 9430)
    for line in stdout.lines() {
        if line.contains("[PASS]") && line.contains("testGas") {
            // Extract test name and gas
            if let Some(gas_start) = line.find("(gas: ") {
                let gas_str = &line[gas_start + 6..];
                if let Some(gas_end) = gas_str.find(')') {
                    if let Ok(gas) = gas_str[..gas_end].parse::<u64>() {
                        // Parse test name for scheme and signers
                        let (scheme, signers) = parse_test_name(line);
                        results.push(GasResult {
                            scheme,
                            num_signers: signers,
                            estimated_gas: if line.contains("BMuSig2") {
                                estimate_bmusig2_gas(signers)
                            } else {
                                estimate_snowblind_gas(signers)
                            },
                            actual_gas: Some(gas),
                        });
                    }
                }
            }
        }
    }
    
    Ok(results)
}

fn parse_test_name(line: &str) -> (String, usize) {
    let scheme = if line.contains("BMuSig2") {
        "bjb_bmusig2".to_string()
    } else if line.contains("Snowblind") {
        "snowblind".to_string()
    } else {
        "unknown".to_string()
    };
    
    // Extract number of signers from test name
    let signers = if line.contains("1Signer") { 1 }
        else if line.contains("3Signers") { 3 }
        else if line.contains("10Signers") { 10 }
        else if line.contains("20Signers") { 20 }
        else if line.contains("50Signers") { 50 }
        else if line.contains("100Signers") { 100 }
        else if line.contains("2Signers") { 2 }
        else if line.contains("4Signers") { 4 }
        else if line.contains("8Signers") { 8 }
        else if line.contains("16Signers") { 16 }
        else if line.contains("32Signers") { 32 }
        else if line.contains("64Signers") { 64 }
        else { 1 };
    
    (scheme, signers)
}

/// Generate gas comparison table
pub fn generate_gas_comparison(signer_counts: &[usize]) -> Vec<(usize, u64, u64)> {
    signer_counts.iter()
        .map(|&n| {
            let bmusig2_gas = estimate_bmusig2_gas(n);
            let snowblind_gas = estimate_snowblind_gas(n);
            (n, bmusig2_gas, snowblind_gas)
        })
        .collect()
}

/// Print gas comparison table
pub fn print_gas_comparison(signer_counts: &[usize]) {
    println!("\n╔══════════════════════════════════════════════════════════════╗");
    println!("║              GAS COST COMPARISON (ESTIMATED)                 ║");
    println!("╠════════════╦════════════════════╦════════════════════════════╣");
    println!("║  Signers   ║  BJB_BMuSig2 (O1)  ║  Snowblind (O(n))          ║");
    println!("╠════════════╬════════════════════╬════════════════════════════╣");
    
    for &n in signer_counts {
        let bmusig2 = estimate_bmusig2_gas(n);
        let snowblind = estimate_snowblind_gas(n);
        let ratio = snowblind as f64 / bmusig2 as f64;
        
        println!("║ {:>10} ║ {:>18} ║ {:>18} ({:.1}x) ║", 
                 n, bmusig2, snowblind, ratio);
    }
    
    println!("╚════════════╩════════════════════╩════════════════════════════╝");
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_bmusig2_is_constant() {
        let gas_1 = estimate_bmusig2_gas(1);
        let gas_64 = estimate_bmusig2_gas(64);
        assert_eq!(gas_1, gas_64, "BMuSig2 verification should be O(1)");
    }
    
    #[test]
    fn test_snowblind_is_linear() {
        let gas_1 = estimate_snowblind_gas(1);
        let gas_2 = estimate_snowblind_gas(2);
        let gas_4 = estimate_snowblind_gas(4);
        
        // Should grow linearly
        let diff_1_2 = gas_2 - gas_1;
        let diff_2_4 = gas_4 - gas_2;
        
        // diff_2_4 should be approximately 2x diff_1_2
        assert!((diff_2_4 as f64 / diff_1_2 as f64 - 2.0).abs() < 0.1);
    }
    
    #[test]
    fn test_gas_comparison() {
        let comparison = generate_gas_comparison(&[1, 2, 4, 8, 16, 32, 64]);
        
        // All BMuSig2 values should be the same
        let bmusig2_values: Vec<_> = comparison.iter().map(|(_, b, _)| *b).collect();
        assert!(bmusig2_values.windows(2).all(|w| w[0] == w[1]));
        
        // Snowblind values should be increasing
        let snowblind_values: Vec<_> = comparison.iter().map(|(_, _, s)| *s).collect();
        assert!(snowblind_values.windows(2).all(|w| w[0] < w[1]));
    }
}

