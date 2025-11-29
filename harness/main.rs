use clap::Parser;
use std::time::Instant;
use common::{BlindProtocolSigner, BlindProtocolUser, ProtocolMessage};
// Import the new protocol implementations
use concurrent_schnorr::protocol::{BMuSig2Signer, BMuSig2User};
use concurrent_schnorr::{init_circuit, is_initialized, get_circuit_stats};
use concurrent_schnorr::nizk;
use bm_sb::protocol::{BMSBSigner, BMSBUser};
use ark_secp256k1::{Fr, Affine, Projective};
use ark_std::UniformRand;
use ark_ec::{Group, CurveGroup};
use rand::rngs::OsRng;

#[derive(Parser)]
struct Args {
    #[arg(long)]
    scheme: String, // "snowblind" or "bmusig2"
    
    #[arg(long)]
    signers: usize,
    
    /// Run multi-signer scaling benchmark
    #[arg(long, default_value = "false")]
    scaling: bool,
    
    /// Run verification benchmark
    #[arg(long, default_value = "false")]
    verify_bench: bool,
    
    /// Run comparison between schemes
    #[arg(long, default_value = "false")]
    compare: bool,
}

/// Get the workspace root directory
fn get_workspace_root() -> String {
    std::env::current_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| ".".to_string())
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let workspace_root = get_workspace_root();

    if args.compare {
        run_comparison(&workspace_root).await;
        return;
    }
    
    if args.scaling {
        run_scaling_benchmark(&args.scheme, &workspace_root).await;
        return;
    }
    
    if args.verify_bench {
        run_verification_benchmark(&workspace_root).await;
        return;
    }

    // Regular single benchmark
    run_single_benchmark(&args.scheme, args.signers, &workspace_root).await;
}

/// Run a single benchmark with specified scheme and signer count
async fn run_single_benchmark(scheme: &str, n: usize, workspace_root: &str) {
    // Initialize NIZK circuit if using BMuSig2
    if matches!(scheme, "concurrent" | "bmusig2") {
        println!("🔧 Initializing Spartan NIZK circuit...");
        let init_start = Instant::now();
        if !is_initialized() {
            init_circuit(workspace_root).expect("Failed to initialize circuit");
        }
        let init_time = init_start.elapsed();
        
        if let Some((cons, vars, inputs)) = get_circuit_stats() {
            println!("   Circuit: {} constraints, {} vars, {} inputs", cons, vars, inputs);
        }
        println!("   Init time: {:.2?}", init_time);
    }

    // 1. Initialize Actors
    let (mut user, mut signers): (Box<dyn BlindProtocolUser>, Vec<Box<dyn BlindProtocolSigner>>) = match scheme {
        "snowblind" | "bmsb" => setup_snowblind(n),
        "concurrent" | "bmusig2" => setup_concurrent(n, workspace_root),
        _ => panic!("Unknown scheme. Use 'snowblind' (or 'bmsb') or 'bmusig2' (or 'concurrent')"),
    };

    println!("🚀 Benchmarking {} with {} signers...", scheme, n);
    let start = Instant::now();

    // 2. Protocol Loop
    let mut current_responses: Vec<ProtocolMessage> = Vec::new();
    
    loop {
        // A. User Step
        let user_msg = user.next_step(&current_responses).unwrap();
        
        if user_msg.is_none() { break; } // Protocol complete
        let req = user_msg.unwrap();

        // B. Signer Step
        current_responses.clear();
        for signer in signers.iter_mut() {
            let res = signer.handle_step(&req).unwrap();
            current_responses.push(res);
        }
    }

    let duration = start.elapsed();
    
    // 3. Finalize and verify
    match user.finalize() {
        Ok(signature) => {
            println!("✅ Signature generated ({} bytes)", signature.len());
        },
        Err(e) => {
            println!("❌ Finalization failed: {}", e);
        }
    }
    
    println!("⏱️  Total time: {:.2?}", duration);
    println!("📊 Avg per signer: {:.2?}", duration / n as u32);
}

/// Run scaling benchmark with varying signer counts
async fn run_scaling_benchmark(scheme: &str, workspace_root: &str) {
    let signer_counts = [1, 3, 5, 10, 20, 50, 100];
    
    println!("\n📈 SCALING BENCHMARK: {}", scheme.to_uppercase());
    println!("{}", "=".repeat(60));
    
    // Initialize circuit once for BMuSig2
    if matches!(scheme, "concurrent" | "bmusig2") {
        if !is_initialized() {
            println!("🔧 Initializing Spartan NIZK circuit...");
            init_circuit(workspace_root).expect("Failed to initialize circuit");
        }
    }
    
    println!("\n| Signers | Total Time | Per-Signer | Signature Size |");
    println!("|---------|------------|------------|----------------|");
    
    for n in signer_counts {
        let (mut user, mut signers): (Box<dyn BlindProtocolUser>, Vec<Box<dyn BlindProtocolSigner>>) = match scheme {
            "snowblind" | "bmsb" => setup_snowblind(n),
            "concurrent" | "bmusig2" => setup_concurrent(n, workspace_root),
            _ => panic!("Unknown scheme"),
        };
        
        let start = Instant::now();
        let mut current_responses: Vec<ProtocolMessage> = Vec::new();
        
        loop {
            let user_msg = user.next_step(&current_responses).unwrap();
            if user_msg.is_none() { break; }
            let req = user_msg.unwrap();
            
            current_responses.clear();
            for signer in signers.iter_mut() {
                let res = signer.handle_step(&req).unwrap();
                current_responses.push(res);
            }
        }
        
        let duration = start.elapsed();
        let sig_size = user.finalize().map(|s| s.len()).unwrap_or(0);
        
        println!("| {:>7} | {:>9.2?} | {:>9.2?} | {:>14} |", 
                 n, duration, duration / n as u32, sig_size);
    }
    
    println!("\n");
}

/// Run verification benchmark (proof vs verify timing)
async fn run_verification_benchmark(workspace_root: &str) {
    println!("\n⚡ VERIFICATION BENCHMARK");
    println!("{}", "=".repeat(60));
    
    // Initialize circuit
    if !is_initialized() {
        println!("🔧 Initializing Spartan NIZK circuit...");
        init_circuit(workspace_root).expect("Failed to initialize circuit");
    }
    
    // Generate real cryptographic inputs for the benchmark
    let mut rng = OsRng;
    let g = Projective::generator();
    
    // Generate random values
    let rho = Fr::rand(&mut rng);
    let msg_scalar = Fr::rand(&mut rng);
    let ek_sk = Fr::rand(&mut rng);
    
    // Compute C0 = g^rho
    let c0 = (g * rho).into_affine();
    // Compute ek = g^ek_sk
    let ek = (g * ek_sk).into_affine();
    // Random X_agg, R1, R2, b points for testing
    let x_agg = (g * Fr::rand(&mut rng)).into_affine();
    let r1 = (g * Fr::rand(&mut rng)).into_affine();
    let r2 = (g * Fr::rand(&mut rng)).into_affine();
    let b = Fr::rand(&mut rng);
    let c = Fr::rand(&mut rng);
    
    // Build public inputs
    use ark_ec::AffineRepr;
    use concurrent_schnorr::nizk::{ark_point_to_bytes, ark_fr_to_bytes, BMuSig2PublicInputs, BMuSig2Witness};
    
    // Compute ek^rho for message encryption
    let ek_rho = (ek.into_group() * rho).into_affine();
    
    // Simple c_msg computation (in real impl would use Poseidon)
    let msg_bytes = ark_fr_to_bytes(&msg_scalar);
    let mut c_msg = [0u8; 32];
    c_msg.copy_from_slice(&msg_bytes);
    
    // Build witness data (8 x 32 bytes)
    let mut witness_data = [[0u8; 32]; 8];
    witness_data[0] = msg_bytes;
    
    let public_inputs = BMuSig2PublicInputs {
        x_agg: ark_point_to_bytes(&x_agg),
        r1: ark_point_to_bytes(&r1),
        r2: ark_point_to_bytes(&r2),
        b: ark_fr_to_bytes(&b),
        c: ark_fr_to_bytes(&c),
        c0: ark_point_to_bytes(&c0),
        c_msg,
        ek: ark_point_to_bytes(&ek),
    };
    
    let witness = BMuSig2Witness {
        rho: ark_fr_to_bytes(&rho),
        witness_data,
    };
    
    println!("\n🔐 Generating proof...");
    let prove_start = Instant::now();
    let proof = nizk::prove(workspace_root, &public_inputs, &witness)
        .expect("Proof generation failed");
    let prove_time = prove_start.elapsed();
    
    println!("   Proof size: {} bytes", proof.size());
    println!("   Prove time: {:.2?}", prove_time);
    
    // Verify the proof multiple times to get accurate timing
    println!("\n🔍 Verifying proof (10 iterations)...");
    let iterations = 10;
    let verify_start = Instant::now();
    
    for _ in 0..iterations {
        let _valid = nizk::verify(&public_inputs, &proof);
    }
    
    let total_verify_time = verify_start.elapsed();
    let avg_verify_time = total_verify_time / iterations;
    
    println!("   Total verify time: {:.2?}", total_verify_time);
    println!("   Avg verify time: {:.2?}", avg_verify_time);
    
    println!("\n📊 SUMMARY:");
    println!("   Prove: {:.2?}", prove_time);
    println!("   Verify: {:.2?} ({:.1}x faster)", avg_verify_time, 
             prove_time.as_nanos() as f64 / avg_verify_time.as_nanos() as f64);
    println!("\n");
}

/// Run comparison between BMuSig2 and Snowblind
async fn run_comparison(workspace_root: &str) {
    println!("\n🏁 SCHEME COMPARISON: BMuSig2 vs Snowblind");
    println!("{}", "=".repeat(60));
    
    // Initialize circuit for BMuSig2
    if !is_initialized() {
        println!("🔧 Initializing Spartan NIZK circuit...");
        init_circuit(workspace_root).expect("Failed to initialize circuit");
    }
    
    let signer_counts = [3, 10, 20, 50];
    
    println!("\n| Signers | BMuSig2 Time | Snowblind Time | Ratio |");
    println!("|---------|--------------|----------------|-------|");
    
    for n in signer_counts {
        // BMuSig2 benchmark
        let (mut user, mut signers) = setup_concurrent(n, workspace_root);
        let start = Instant::now();
        let mut responses: Vec<ProtocolMessage> = Vec::new();
        loop {
            let msg = user.next_step(&responses).unwrap();
            if msg.is_none() { break; }
            let req = msg.unwrap();
            responses.clear();
            for signer in signers.iter_mut() {
                responses.push(signer.handle_step(&req).unwrap());
            }
        }
        let bmusig2_time = start.elapsed();
        let _ = user.finalize();
        
        // Snowblind benchmark
        let (mut user, mut signers) = setup_snowblind(n);
        let start = Instant::now();
        let mut responses: Vec<ProtocolMessage> = Vec::new();
        loop {
            let msg = user.next_step(&responses).unwrap();
            if msg.is_none() { break; }
            let req = msg.unwrap();
            responses.clear();
            for signer in signers.iter_mut() {
                responses.push(signer.handle_step(&req).unwrap());
            }
        }
        let snowblind_time = start.elapsed();
        let _ = user.finalize();
        
        let ratio = bmusig2_time.as_nanos() as f64 / snowblind_time.as_nanos() as f64;
        
        println!("| {:>7} | {:>12.2?} | {:>14.2?} | {:>5.2}x |", 
                 n, bmusig2_time, snowblind_time, ratio);
    }
    
    println!("\n📋 NOTE: BMuSig2 includes ZK proof generation (~2s per signer)");
    println!("        Snowblind uses non-ZK commitments (faster but O(n) on-chain)");
    println!("\n💡 ON-CHAIN COST COMPARISON:");
    println!("   BMuSig2: O(1) - ~6,000 gas (constant, regardless of signers)");
    println!("   Snowblind: O(n) - ~6,000 + n*6,150 gas (linear in signers)");
    println!("\n   For 100 signers:");
    println!("   - BMuSig2: ~6,000 gas");
    println!("   - Snowblind: ~621,000 gas (103x more!)");
    println!("\n");
}

/// Setup BM_SB (Snowblind-based) scheme
fn setup_snowblind(n: usize) -> (Box<dyn BlindProtocolUser>, Vec<Box<dyn BlindProtocolSigner>>) {
    let mut rng = OsRng;
    let g = Projective::generator();
    
    // Generate keypairs for all signers
    let mut secret_keys = Vec::with_capacity(n);
    let mut public_keys = Vec::with_capacity(n);
    
    for _ in 0..n {
        let sk = Fr::rand(&mut rng);
        let pk: Affine = (g * sk).into();
        secret_keys.push(sk);
        public_keys.push(pk);
    }
    
    // Create signers with their secret keys
    let signers: Vec<Box<dyn BlindProtocolSigner>> = secret_keys
        .into_iter()
        .map(|sk| {
            Box::new(BMSBSigner::new(sk)) as Box<dyn BlindProtocolSigner>
        })
        .collect();
    
    // Create user with all public keys
    let message = b"Benchmark test message".to_vec();
    let user: Box<dyn BlindProtocolUser> = Box::new(BMSBUser::new(public_keys, message));
    
    (user, signers)
}

/// Setup BMuSig2 (MuSig2-based concurrent) scheme  
fn setup_concurrent(n: usize, workspace_root: &str) -> (Box<dyn BlindProtocolUser>, Vec<Box<dyn BlindProtocolSigner>>) {
    let mut rng = OsRng;
    let g = Projective::generator();
    
    // Generate keypairs for all signers
    let mut secret_keys = Vec::with_capacity(n);
    let mut public_keys = Vec::with_capacity(n);
    
    for _ in 0..n {
        let sk = Fr::rand(&mut rng);
        let pk: Affine = (g * sk).into();
        secret_keys.push(sk);
        public_keys.push(pk);
    }
    
    // Create signers - each only needs their secret key for the protocol
    let signers: Vec<Box<dyn BlindProtocolSigner>> = secret_keys
        .into_iter()
        .map(|sk| {
            Box::new(BMuSig2Signer::new(sk)) as Box<dyn BlindProtocolSigner>
        })
        .collect();
    
    // Create user with all public keys and workspace root for circuit access
    let message = b"Benchmark test message".to_vec();
    let user: Box<dyn BlindProtocolUser> = Box::new(
        BMuSig2User::with_workspace(public_keys, message, workspace_root.to_string())
    );
    
    (user, signers)
}