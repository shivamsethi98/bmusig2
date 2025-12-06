// Debug the BigAddModP circuit

const q_bjb = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;
const c_hash_bigint = 17236540288099286308827820955354586401879318503937809142515847696025088752230n;
const beta_bigint = 20011007027853561012464064858090397658090598304970059109896743041778752093387n;

// Split into 64-bit chunks
function splitIntoChunks(val, bits, k) {
    const mask = (1n << BigInt(bits)) - 1n;
    const chunks = [];
    let v = val;
    for (let i = 0; i < k; i++) {
        chunks.push(v & mask);
        v = v >> BigInt(bits);
    }
    return chunks;
}

function chunksToNumber(chunks, bits) {
    let result = 0n;
    for (let i = chunks.length - 1; i >= 0; i--) {
        result = (result << BigInt(bits)) + chunks[i];
    }
    return result;
}

const n = 64;
const k = 4;

const a_chunks = splitIntoChunks(c_hash_bigint, n, k);
const b_chunks = splitIntoChunks(beta_bigint, n, k);
const q_chunks = splitIntoChunks(q_bjb, n, k);

console.log("=== Chunks (64-bit) ===");
console.log("q chunks:", q_chunks.map(String));
console.log("a chunks:", a_chunks.map(String));
console.log("b chunks:", b_chunks.map(String));

// BigAdd: add chunks with carry
function bigAdd(a, b, n, k) {
    const out = [];
    let carry = 0n;
    const mask = (1n << BigInt(n)) - 1n;
    
    for (let i = 0; i < k; i++) {
        const sum = a[i] + b[i] + carry;
        out.push(sum & mask);
        carry = sum >> BigInt(n);
    }
    out.push(carry);
    return out;
}

// BigSub: subtract chunks with borrow
function bigSub(a, b, n, k) {
    const out = [];
    let borrow = 0n;
    const base = 1n << BigInt(n);
    
    for (let i = 0; i < k; i++) {
        const diff = a[i] - b[i] - borrow;
        if (diff < 0n) {
            out.push(diff + base);
            borrow = 1n;
        } else {
            out.push(diff);
            borrow = 0n;
        }
    }
    return { out, underflow: borrow };
}

// BigLessThan: compare a < b
function bigLessThan(a, b, n, k) {
    for (let i = k - 1; i >= 0; i--) {
        if (a[i] < b[i]) return 1;
        if (a[i] > b[i]) return 0;
    }
    return 0; // equal
}

const sum_chunks = bigAdd(a_chunks, b_chunks, n, k);
console.log("\n=== BigAdd (a + b) ===");
console.log("sum chunks:", sum_chunks.map(String));
console.log("sum value:", chunksToNumber(sum_chunks.slice(0, k+1), n).toString());

// Circuit compares p < (a+b) to decide if we need to subtract
// lt.a = p, lt.b = sum (extended with carry)
const p_extended = [...q_chunks, 0n];
console.log("\n=== BigLessThan comparison ===");
console.log("p_extended:", p_extended.map(String));
console.log("sum_chunks:", sum_chunks.map(String));

const lt_out = bigLessThan(p_extended, sum_chunks, n, k + 1);
console.log("lt.out (p < sum):", lt_out);

// BigSub: (a+b) - p
const sub_result = bigSub(sum_chunks.slice(0, k), q_chunks, n, k);
console.log("\n=== BigSub (sum - p) ===");
console.log("sub chunks:", sub_result.out.map(String));
console.log("sub value:", chunksToNumber(sub_result.out, n).toString());

// Final output: if lt_out=1, use sub, else use sum
console.log("\n=== Final output ===");
const final_chunks = lt_out ? sub_result.out : sum_chunks.slice(0, k);
console.log("final chunks:", final_chunks.map(String));
console.log("final value:", chunksToNumber(final_chunks, n).toString());

console.log("\n=== Expected ===");
console.log("(a + b) mod q =", ((c_hash_bigint + beta_bigint) % q_bjb).toString());

// What the circuit actually outputs
const circuit_output = 12623274085133662696264679350030549585344738436333266649514170890279584976959n;
console.log("\n=== Circuit output ===");
console.log("circuit c:", circuit_output.toString());

// Check if circuit output equals a+b (no mod)
const raw_sum = c_hash_bigint + beta_bigint;
console.log("raw sum:", raw_sum.toString());
console.log("circuit == raw_sum:", circuit_output === raw_sum);
