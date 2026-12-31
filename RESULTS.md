# integer-island-cert 0.1.0 — RESULTS

## 0. The pre-registered kill (FROZEN, never re-tuned)

This kill was written in the task brief, before this crate existed, before any
measurement was re-run, and before a line of the implementation was written.
The test suite implements it verbatim. It was not adjusted after any result
below was seen.

1. **A device record whose INT8 MMA diverges across launches OR disagrees
   with the CPU oracle MUST fail the bit-identical class.**
2. **The genuine RTX 4050 record MUST verify bit-identical for integer AND
   record the float control as order-sensitive.**
3. **A forged bit-identical float claim MUST be refused (float is the lossy
   control).**

**Kill status: NOT TRIGGERED.** All three clauses hold, and each is enforced
by a named test (§4).

## 1. What this crate is

A device determinism certificate for one GPU, packaged so that anyone can
check it without the machine that produced it.

The certificate names a device, states a claim class for each of two paths on
that device, and carries the observations the class was derived from. The
verifier re-derives the classes from the observations; the verdict stored in
the certificate is checked against the re-derived one, never believed.

Two paths, two classes, one device:

- the **integer path** — an int32 reduction over 1,048,576 seeded elements
  and an INT8 tensor-core product — is **bit-identical**;
- the **float control** — an f32 reduction over the same inputs — is
  **bounded-agreement**, and it *fails* the bit-identical claim.

The control is the point. A certificate that only said "the integer path is
deterministic" would be worth little; the certificate that also carries a
control which fails the stronger claim is what justifies restricting a claim
to the integer island.

## 2. Composition, not duplication

Zero third-party dependencies. `Cargo.lock` holds exactly **three** packages,
all ours:

| package | version | what it contributes here |
|---|---|---|
| determinism-cert | 0.1.3 | the JSON model and canonical emitter, the claim classes, the per-device verdict re-derivation, the certificate envelope, base64, SHA-256 |
| honest-core | 0.1.2 | the SHA-256 record digest and the closed refusal vocabulary (accept / refuse-with-a-named-reason / inconclusive / could-not-look) |
| integer-island-cert | 0.1.0 | this crate |

Nothing that determinism-cert or honest-core already does is re-implemented
here. This crate adds: the device record, the pinned measurement, the
integer-only re-derivation from the seeds, the rule that a control must
discriminate for an island to be justified, and the two-number rate type.

## 3. The certificate document

Schema `integer-island-cert/1`, canonical JSON, with:

- `device` — the name, vendor, compute capability and SM count;
- `claim` — the claimed class (`bit-identical`) and the scope;
- `arms` — three paths, each a `determinism-cert/2` certificate:
  - `integer_reduction`: 100 launch records + 1 CPU-oracle record, one int32
    each;
  - `integer_mma`: 100 launch records + 1 CPU-oracle record, 128 int32 each;
  - `float_control`: 100 fixed-order launch records + 1 chunked-order record
    + 2 CPU-oracle records, one f32 each; plus a second certificate in the
    `ulp` class carrying the bounded-agreement bound (4 float32 ULPs);
- `verdict` — the stored verdict, compared against the re-derived one;
- `integrity` — a SHA-256 over the canonical bytes of everything else;
- `provenance` — the lane, the logs, the runbook and the seeds.

**On the per-launch records.** The upstream run compared every launch against
launch 1 and reported a divergent *count*; it did not print 100 separate
digests. A divergent count of zero therefore means every launch emitted the
launch-1 bytes, and that is how the 100 per-launch records are built. The
rule is stated in the document (`observation_rule`) and the verifier
re-derives the count from the records, so a single edited launch record is
caught. The float control's chunked-order arm is the one place where this
does not hold: the upstream program ran the chunked order three times but
did not compare those three against each other, so **one** chunked-order
record is carried and the document says so
(`chunked_order_runs: 3`, `chunked_order_results_kept: 1`,
`chunked_order_divergence_checked: false`).

## 4. The kill, clause by clause

| clause | enforcing test | result |
|---|---|---|
| 1a — an INT8 MMA launch that diverges fails the bit-identical class | `a_divergent_int8_mma_launch_fails_the_bit_identical_class` | refused |
| 1b — an INT8 MMA record that disagrees with the CPU oracle fails the class | `an_int8_mma_record_that_disagrees_with_the_oracle_fails_the_class` | refused |
| 2 — the genuine record verifies bit-identical for integer, and the float control is order-sensitive | `the_genuine_record_verifies_as_bit_identical`, `the_float_control_fails_the_bitwise_claim` | accepted; control FAILs the bitwise claim |
| 3 — a forged bit-identical float claim is refused | `a_forged_bit_identical_float_claim_is_refused` | refused |
| 3b — a float control re-forged so that it no longer discriminates is refused | `a_float_control_that_stops_discriminating_is_refused` | refused |

Clause 3b is the strong one: the forger re-issues the control's certificate
so that its own stored verdict is consistent again, rewrites the class, and
re-seals the document. It is still refused, because a control that agrees
bit for bit does not justify an integer island.

## 5. The gate (measured)

Every command below was run with `TMPDIR=/home/proart/tmp`.

| gate | command | result |
|---|---|---|
| tests | `cargo test` (1.99.1) | **27 passed, 0 failed** — 8 unit + 17 integration + 2 doctests |
| tests | `cargo +1.101 test` | **27 passed, 0 failed** — 8 unit + 17 integration + 2 doctests |
| clippy | `cargo +1.101 clippy --all-targets -- -D warnings` | **clean** |
| clippy | `cargo +1.99.1 clippy --all-targets -- -D warnings` | **clean** |
| format | `cargo fmt --check` on 1.99.1, 1.101 and 1.70.0 | **clean** on all three |
| MSRV | `cargo +1.70.0 test --ignore-rust-version`, `Cargo.lock` moved aside | **27 passed, 0 failed** |
| MSRV lock | `Cargo.lock` restored afterwards | sha256 **before = after** = `f90eb14204f9b413cc2d9210fbdfa0eeb9733172d98881bd7be6c6f4ffd9b15e` |

**The one gate deviation, stated plainly.** The MSRV gate as literally
specified — `cargo +1.70.0 test`, no flags — **FAILS**:

```text
error: package `determinism-cert v0.1.3` cannot be built because it requires rustc 1.75 or newer,
while the currently active rustc version is 1.70.0
```

This is not a defect in this crate's source: determinism-cert 0.1.3 declares
`rust-version = "1.75"`, and every published determinism-cert version
(0.1.0 .. 0.1.3) declares 1.75 or more, so no published version satisfies a
1.70 floor. The dependency's **source** does compile under rustc 1.70 —
`cargo +1.70.0 test --ignore-rust-version` passes all 27 tests on 1.70,
which is the measurement above. The flag is only needed because the
dependency's *declared* floor is 1.75.

The house precedent for this case (`memory-lattice` mapping `bare-lattice`
out) is *map-without-depending*. It was not applied here, because the brief
requires composing determinism-cert by version and the conflict is a
**metadata** conflict rather than a source conflict: the alternative would
have meant re-implementing determinism-cert's JSON model, its claim classes
and its verdict re-derivation inside this crate — the duplication the house
rule exists to prevent. The conflict is recorded in `Cargo.toml` next to the
dependency, so nobody meets it for the first time at build time.

Consumers on rustc 1.70 must therefore pass `--ignore-rust-version`, or move
to 1.75. Raising this crate's own declared `rust-version` above 1.70 would
not change that, because the dependency's floor is what cargo enforces.

## 6. Honest notes about the upstream measurements

These are findings about the upstream lane's own reporting. They are recorded
here rather than propagated.

**6.1 — The float arm's two upstream "[FAIL]" lines are a print-width
artifact, not a byte mismatch.** The upstream `check_determinism.py` compares
the GPU's 16-hex-digit print of a u64 holding the f32 bits against the CPU
oracle's 8-hex-digit print:

```text
GPU  E4_FIXED_BITS  = 00000000c412e99c   (low 32 bits: c412e99c)
CPU  ORACLE_FLOAT_FIXED = c412e99c
string compare -> "00000000c412e99c" == "c412e99c" -> False -> [FAIL]
```

The 32-bit patterns are **identical**: under the same summation order the
float reduction is bit-identical between the GPU and the CPU oracle, for the
fixed order (`c412e99c`) and for the chunked order (`c412e998`). What
genuinely fails is the **bit-identical class across orders**: the same data
summed in a different order gives a different answer. The certificate records
it that way — the float control is bounded-agreement, and it is order-
sensitive, not "the GPU disagreed with the CPU".

**6.2 — The upstream ULP metric is not a float32 ULP.** The lane computed
`E4_D2_ORDER_ULP` by dividing the difference by the **double-precision**
spacing of the magnitude. For this pair that is exactly 2^31 = 2147483648,
printed as `2.14748e+09`. The distance in **float32** ULPs is **4** (the two
bit patterns `c412e99c` and `c412e998` differ by 4 in the mantissa). The
certificate carries both: the upstream rendering verbatim, the exact integer
2147483648, and the float-grid distance 4, which is the bound the
`ulp`-class certificate is issued against.

**6.3 — The upstream FP16 MMA absolute error equals its reference scale.**
`E4_D4_MMA_MAX_ABS_ERR_VS_DOUBLE` and `E4_D4_MMA_REF_SCALE` are both
`2.04781e+10`, i.e. the reported largest absolute error against the
double-precision reference is as large as the reference itself. That is
recorded as measured, with both numbers and their shared denominator, and is
not interpreted further here: this crate does not claim to explain it.

**6.4 — Every integer number is re-derived, not copied.** The input digest
(`3725e3c1c402a365`), the reduction sum (`-2394565` = `ffdb763b`), the
reduction digest (`32480f4324cb9a36`), and the three INT8-MMA digests
(`48b21e986f2642d2`, `428145620f5dcf77`, `8d131e91d99d03b7`) are
re-computed here from the seeds alone, in integer arithmetic only, and checked
against the pins. They all reproduce exactly. The float numbers are **not**
re-derived here: the claim class is decided by integer comparisons (the bit
patterns and the counts), and the float error figures are carried as the
measured decimal strings the lane printed.

## 7. What the certificate does not claim

- It does not prove which hardware ran. The device identity is what the
  issuer reported.
- It is not signed. It carries a SHA-256 integrity digest, not a signature.
  The digest catches corruption and catches edits that were not re-sealed; a
  determined forger who re-seals can defeat it. The defence against a
  re-sealed forgery is the pinned measurement and the seed re-derivation,
  which the forger cannot change without changing the code that checks them.
- One card, one run, one set of inputs. It says nothing about other cards,
  other drivers, other data sizes, or other kernels.
- The certificate reports what was measured on that device. The *reason* the
  integer path is expected to be exact — integer addition is exact, so no
  summation order can change a bit — is a design fact, recorded as such, and
  is not a substitute for the measurement.

## 8. Files

```text
Cargo.toml            the manifest: publish = false, rust-version = 1.70, two deps
Cargo.lock            three packages, all ours
LICENSE-MIT
LICENSE-APACHE
README.md              outsider-facing; its code block is doctested
RESULTS.md             this file
src/lib.rs             crate docs, module wiring, the README doctest
src/golden.rs          the pinned measurement
src/derive.rs          integer-only re-derivation from the seeds
src/verdict.rs         claim classes, the two-number rate, the re-derived verdict
src/certificate.rs     build, seal, verify
examples/summary.rs    prints the certificate's verdict
tests/certificate.rs   the 17 integration tests, including the kills
```

## 9. Verdict

**The island holds and is now portable.** On this card the integer path is
bit-identical — 0 divergent launches of 100 launches, for both the reduction
and the INT8 MMA, each matching an independent CPU implementation byte for
byte — and the float control fails the bit-identical class: 2 distinct results
of 103 records, with a relative error of 9.0935e-07 (fixed order) and
4.93898e-07 (chunked order) over a reference magnitude of 587.64961210498586.
The certificate that says so is re-derivable from its own contents, and a
forged bit-identical float claim is refused.
