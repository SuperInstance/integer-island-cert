//! The measured record, pinned.
//!
//! Every constant here was measured by the `gpu-mma-roofline` lane on
//! one NVIDIA GeForce RTX 4050 Laptop GPU, and every integer one of them is
//! re-derived from the seeds by {@link crate::derive}. Nothing here is a
//! target or a threshold: this module is what the card did.

/// The device a certificate names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    /// The device name as the driver reports it.
    pub name: &'static str,
    /// The device vendor.
    pub vendor: &'static str,
    /// The CUDA compute capability the lane compiled for.
    pub compute_capability: &'static str,
    /// The number of streaming multiprocessors the driver reports.
    pub sm_count: u32,
}

/// The device this crate certifies.
pub const DEVICE: Device = Device {
    name: "NVIDIA GeForce RTX 4050 Laptop GPU",
    vendor: "NVIDIA",
    compute_capability: "sm_89",
    sm_count: 20,
};

/// The reduction seed, fixed in the upstream program.
pub const REDUCE_SEED: u64 = 0x5EED_0000_C0FF_EE01;
/// The integer INT8-MMA seed, fixed in the upstream program.
pub const MMA_INT_SEED: u64 = 0x5EED_0000_C0FF_EE02;
/// The float FP16-MMA seed, fixed in the upstream program.
pub const MMA_FLOAT_SEED: u64 = 0x5EED_0000_C0FF_EE03;

/// The reduction length: 1,048,576 elements.
pub const REDUCE_N: usize = 1 << 20;
/// The threads per reduction block, and the warp count times 32.
pub const REDUCE_THREADS: usize = 256;

/// The pre-registered number of launches per arm.
pub const LAUNCHES: usize = 100;

/// FNV-1a-64 digest of the 1,048,576 int32 inputs.
pub const INPUT_DIGEST_INT: u64 = 0x3725_e3c1_c402_a365;
/// The int32 reduction sum, as the 32-bit pattern the lane printed.
pub const INT_SUM_BITS: u32 = 0xffdb_763b;
/// The same sum as a signed 64-bit integer.
pub const INT_SUM_I64: i64 = -2_394_565;
/// FNV-1a-64 digest of the four reduction bytes.
pub const INT_DIGEST_FNV: u64 = 0x3248_0f43_24cb_9a36;

/// FNV-1a-64 digest of the 16x32 int8 operand A.
pub const MMA_A_DIGEST: u64 = 0x48b2_1e98_6f26_42d2;
/// FNV-1a-64 digest of the 32x8 int8 operand B.
pub const MMA_B_DIGEST: u64 = 0x4281_4562_0f5d_cf77;
/// FNV-1a-64 digest of the 16x8 int32 INT8 MMA product.
pub const MMA_INT_DIGEST: u64 = 0x8d13_1e91_d99d_03b7;

/// FNV-1a-64 digest of the float inputs.
pub const INPUT_DIGEST_FLOAT: u64 = 0xa96c_05b9_a39b_bed3;
/// The float reduction result in the fixed order, as a 32-bit pattern.
pub const FLOAT_FIXED_BITS: u32 = 0xc412_e99c;
/// The float reduction result in the chunked order, as a 32-bit pattern.
pub const FLOAT_CHUNKED_BITS: u32 = 0xc412_e998;
/// Whether the two orders produced different bits. They did.
pub const FLOAT_ORDER_BITS_DIFFER: u32 = 1;
/// The upstream ULP distance between the two orders, exactly.
pub const FLOAT_ORDER_ULP: u64 = 2_147_483_648;
/// The upstream ULP distance as the lane printed it: six significant digits.
pub const FLOAT_ORDER_ULP_RENDERING: &str = "2.14748e+09";
/// The distance between the two orders counted in float32 ULPs.
pub const FLOAT_ORDER_ULP_FLOAT_GRID: u64 = 4;
/// The relative error of the fixed-order float sum, as the lane printed it.
pub const FLOAT_RELERR_FIXED: &str = "9.0935e-07";
/// The relative error of the chunked-order float sum, as the lane printed it.
pub const FLOAT_RELERR_CHUNKED: &str = "4.93898e-07";
/// The magnitude of the double-precision reference sum: the denominator of
/// every relative error the lane measured.
pub const FLOAT_REFERENCE_SCALE: &str = "587.64961210498586";
/// The denominator of both relative errors: the double-precision reference sum.
pub const FLOAT_REFERENCE_SUM_DECIMAL: &str = "-587.64961210498586";
/// FNV-1a-64 digest of the eight bytes of the double-precision reference sum.
pub const FLOAT_REFERENCE_SUM_DIGEST: u64 = 0xf4ff_eb95_5797_a3a7;
/// Whether the FP16 MMA changed bits with the accumulation granularity. It did not.
pub const FLOAT_MMA_ORDER_BITS_DIFFER: u32 = 0;
/// The upstream ULP distance for the FP16 MMA order change.
pub const FLOAT_MMA_ORDER_ULP: u64 = 0;
/// The largest absolute error of the FP16 MMA against the double reference.
pub const FLOAT_MMA_MAX_ABS_ERR: &str = "2.04781e+10";
/// The scale the same measurement used as its denominator.
pub const FLOAT_MMA_REFERENCE_SCALE: &str = "2.04781e+10";

/// The lane the measurements came from.
pub const SOURCE_LANE: &str = "breakthroughs/rnd/gpu-mma-roofline";
/// The log files the numbers were read out of.
pub const SOURCE_LOGS: [&str; 3] = ["logs/E3.txt", "logs/E4.txt", "logs/oracle.txt"];
/// The pre-registration the run was held to.
pub const SOURCE_RUNBOOK: &str = "RUNBOOK.md";

/// The sixteen-hex-digit rendering the upstream lane used.
pub fn hex16(value: u64) -> String {
    format!("{value:016x}")
}

/// The eight-hex-digit rendering the upstream lane used.
pub fn hex8(value: u32) -> String {
    format!("{value:08x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hex_renderings_match_the_upstream_lane() {
        assert_eq!(hex16(INPUT_DIGEST_INT), "3725e3c1c402a365");
        assert_eq!(hex8(INT_SUM_BITS), "ffdb763b");
        assert_eq!(hex8(FLOAT_FIXED_BITS), "c412e99c");
        assert_eq!(hex8(FLOAT_CHUNKED_BITS), "c412e998");
    }

    #[test]
    fn the_pinned_sum_is_the_pinned_bits() {
        assert_eq!(INT_SUM_BITS as i32 as i64, INT_SUM_I64);
    }

    #[test]
    fn the_upstream_ulp_metric_is_the_double_spacing_one() {
        // The lane divided the difference by the double-precision spacing,
        // which is 2^31 for this pair; the float32 grid distance is 4.
        assert_eq!(FLOAT_ORDER_ULP, 1u64 << 31);
        assert_eq!(FLOAT_ORDER_ULP_FLOAT_GRID, 4);
    }
}
