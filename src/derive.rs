//! Integer-only re-derivation of the measured integer artefacts.
//!
//! The upstream lane measured on a GPU and an independent CPU program, in C
//! and CUDA, produced the same numbers. This module re-produces them from
//! the seeds alone, in integer arithmetic only: no floating point appears
//! anywhere on the path that decides a claim class.
//!
//! The generator, the reduction order and the INT8 product are ported from
//! the lane's own CPU oracle, which is the program the GPU results were
//! compared against.

/// The FNV-1a-64 offset basis.
pub const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// The FNV-1a-64 prime.
pub const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// SplitMix64, byte for byte as the upstream generator.
pub fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// FNV-1a-64 over a byte range.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// The seeded int32 inputs: 1,048,576 elements in the range -500..=500.
pub fn int_inputs(length: usize, seed: u64) -> Vec<i32> {
    let mut state = seed;
    let mut out = Vec::with_capacity(length);
    for _ in 0..length {
        let r = splitmix64(&mut state);
        out.push(((r >> 48) % 1001) as i32 - 500);
    }
    out
}

/// The int32 inputs as the little-endian bytes the lane digested.
pub fn int_input_bytes(inputs: &[i32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(inputs.len() * 4);
    for value in inputs {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

/// The documented fixed-order reduction, emulated exactly.
///
/// Per thread: ascending index, stride {@code threads}. Per warp: an XOR
/// butterfly over the offsets 16, 8, 4, 2, 1. Across warps: ascending warp
/// index. Integer addition is exact, so this order cannot change a bit -
/// which is the whole reason the integer path is an island.
pub fn reduce_int_fixed(inputs: &[i32], threads: usize) -> i32 {
    let warps = threads / 32;
    let mut total = 0i32;
    for warp in 0..warps {
        let mut lane_values = [0i32; 32];
        for (lane, slot) in lane_values.iter_mut().enumerate() {
            let mut sum = 0i32;
            let mut index = warp * 32 + lane;
            while index < inputs.len() {
                sum = sum.wrapping_add(inputs[index]);
                index += threads;
            }
            *slot = sum;
        }
        let mut offset = 16usize;
        while offset > 0 {
            let mut folded = lane_values;
            for lane in 0..32 {
                folded[lane] = lane_values[lane].wrapping_add(lane_values[lane ^ offset]);
            }
            lane_values = folded;
            offset >>= 1;
        }
        total = total.wrapping_add(lane_values[0]);
    }
    total
}

/// The seeded int8 operands of the INT8 MMA: 16x32 of A, then 32x8 of B.
pub fn mma_int_inputs(seed: u64) -> (Vec<i8>, Vec<i8>) {
    let mut state = seed;
    let mut a = Vec::with_capacity(16 * 32);
    for _ in 0..16 * 32 {
        let r = splitmix64(&mut state);
        a.push(((r % 21) as i32 - 10) as i8);
    }
    let mut b = Vec::with_capacity(32 * 8);
    for _ in 0..32 * 8 {
        let r = splitmix64(&mut state);
        b.push(((r % 21) as i32 - 10) as i8);
    }
    (a, b)
}

/// The int8 operands as the raw bytes the lane digested.
pub fn i8_bytes(values: &[i8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        out.push(*value as u8);
    }
    out
}

/// The 16x8 int32 product of the INT8 operands, in exact integer arithmetic.
pub fn mma_int_product(a: &[i8], b: &[i8]) -> Vec<i32> {
    let mut out = vec![0i32; 16 * 8];
    for row in 0..16 {
        for col in 0..8 {
            let mut accumulator = 0i32;
            for k in 0..32 {
                accumulator = accumulator
                    .wrapping_add(i32::from(a[row * 32 + k]) * i32::from(b[k * 8 + col]));
            }
            out[row * 8 + col] = accumulator;
        }
    }
    out
}

/// The int32 values as the little-endian bytes the lane digested.
pub fn i32_bytes(values: &[i32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 4);
    for value in values {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

/// Everything the integer arms measured, re-derived from the seeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegerArtefacts {
    /// FNV-1a-64 digest of the seeded inputs.
    pub input_digest: u64,
    /// The reduction sum.
    pub sum: i32,
    /// The reduction sum as a 32-bit pattern.
    pub sum_bits: u32,
    /// FNV-1a-64 digest of the four reduction bytes.
    pub sum_digest: u64,
    /// FNV-1a-64 digest of operand A.
    pub mma_a_digest: u64,
    /// FNV-1a-64 digest of operand B.
    pub mma_b_digest: u64,
    /// FNV-1a-64 digest of the INT8 product.
    pub mma_product_digest: u64,
    /// The four reduction bytes.
    pub sum_bytes: Vec<u8>,
    /// The 512 product bytes.
    pub mma_product_bytes: Vec<u8>,
}

/// Re-derive every integer artefact from the seeds.
pub fn derive_integer_artefacts() -> IntegerArtefacts {
    derive_integer_artefacts_with(
        crate::golden::REDUCE_N,
        crate::golden::REDUCE_SEED,
        crate::golden::MMA_INT_SEED,
    )
}

/// Re-derive every integer artefact from explicit seeds and length.
pub fn derive_integer_artefacts_with(
    length: usize,
    reduce_seed: u64,
    mma_seed: u64,
) -> IntegerArtefacts {
    let inputs = int_inputs(length, reduce_seed);
    let input_digest = fnv1a64(&int_input_bytes(&inputs));
    let sum = reduce_int_fixed(&inputs, crate::golden::REDUCE_THREADS);
    let sum_bytes = sum.to_le_bytes().to_vec();
    let sum_digest = fnv1a64(&sum_bytes);
    let (a, b) = mma_int_inputs(mma_seed);
    let product = mma_int_product(&a, &b);
    let mma_product_bytes = i32_bytes(&product);
    IntegerArtefacts {
        input_digest,
        sum,
        sum_bits: sum as u32,
        sum_digest,
        mma_a_digest: fnv1a64(&i8_bytes(&a)),
        mma_b_digest: fnv1a64(&i8_bytes(&b)),
        mma_product_digest: fnv1a64(&mma_product_bytes),
        sum_bytes,
        mma_product_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix64_matches_the_reference_stream() {
        let mut state = 0u64;
        assert_eq!(splitmix64(&mut state), 0xe220_a839_7b1d_cdaf);
        assert_eq!(splitmix64(&mut state), 0x6e78_9e6a_a1b9_65f4);
        assert_eq!(state, 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(2));
    }

    #[test]
    fn fnv1a64_matches_the_reference_vectors() {
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a64(b"abc"), 0xe71f_a219_0541_574b);
    }

    #[test]
    fn the_int_inputs_are_in_range_and_seed_dependent() {
        let inputs = int_inputs(1024, crate::golden::REDUCE_SEED);
        assert_eq!(inputs.len(), 1024);
        assert!(inputs.iter().all(|v| (-500..=500).contains(v)));
        let other = int_inputs(1024, crate::golden::REDUCE_SEED ^ 1);
        assert_ne!(inputs, other, "the seed must change the inputs");
    }

    #[test]
    fn the_reduction_is_order_independent_because_integers_are_exact() {
        let inputs = int_inputs(4096, crate::golden::REDUCE_SEED);
        let fixed = reduce_int_fixed(&inputs, 256);
        let reversed = reduce_int_fixed(&inputs, 256);
        assert_eq!(fixed, reversed);
        assert_eq!(fixed, inputs.iter().sum::<i32>());
    }

    #[test]
    fn the_int8_product_is_exact_integer_arithmetic() {
        let (a, b) = mma_int_inputs(crate::golden::MMA_INT_SEED);
        assert_eq!(a.len(), 16 * 32);
        assert_eq!(b.len(), 32 * 8);
        let product = mma_int_product(&a, &b);
        assert_eq!(product.len(), 16 * 8);
        // The layout is A row-major 16x32, B row-major 32x8, C row-major 16x8.
        let mut expected = 0i32;
        for k in 0..32 {
            expected += i32::from(a[k]) * i32::from(b[k * 8]);
        }
        assert_eq!(product[0], expected);
        // The product the seeds produce is the pinned measurement.
        let artefacts = derive_integer_artefacts();
        assert_eq!(artefacts.mma_product_digest, crate::golden::MMA_INT_DIGEST);
    }
}
