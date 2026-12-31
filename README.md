# integer-island-cert

A certificate that says what one piece of hardware actually does, and refuses to say it unless the measurements back it up.

Computers are sold with numbers attached: throughput, latency, "deterministic
to the bit". Those numbers are usually a summary of one run, on one machine,
on one day, and nothing in them tells you whether running the same thing again
gives the same answer. This crate is for the other half of the job: it takes
the measurements of a device, states a **claim class** for each path on that
device, and then **re-derives** those classes from the observations every time
someone checks the certificate. The stored verdict is never the thing being
believed.

## What is in a certificate

- **the device**, named: what ran, and on which architecture;
- **a claim class per path**, drawn from a closed vocabulary of two;
- **the observations** the class was derived from, one record per launch,
  plus a record for an independent reference implementation;
- **a SHA-256 digest** of the whole document, so an edited certificate is
  noticed rather than quietly believed.

## The two claim classes

**bit-identical.** Every observation is the same, byte for byte, and it is the
same as what the reference implementation produced. Nothing was rounded away
and nothing raced. A claim in this class is as strong as a claim gets.

**bounded-agreement.** The observations agree, but only within a measured
bound, and the bound is recorded with the number it is a bound of. This is
the honest class for floating-point work: two runs of the same data in a
different order can produce different answers, and the difference is bounded
and measured rather than assumed away.

A certificate that only carried the first class would be worth little. The
one that also carries a second path in the second class - a **control** that
*fails* the stronger claim - is what shows the stronger claim is specific
rather than universal.

## Using it

```rust
use integer_island_cert::{issue, verify};

let certificate = issue().expect("the pinned record issues");
let report = verify(&certificate);

assert!(report.accepted());
println!("{}", report.summary());
```

The summary always prints a rate beside the population it was taken from:

```text
device: NVIDIA GeForce RTX 4050 Laptop GPU
integer_reduction: bit-identical - 0 divergent of 100 launches; 1 distinct result(s) of 101 records
integer_mma: bit-identical - 0 divergent of 100 launches; 1 distinct result(s) of 101 records
float_control: bounded-agreement - 1 divergent of 101 launches; 2 distinct result(s) of 103 records
claim class: bit-identical; the float control fires: true
```

## What was measured

[measured] On one NVIDIA GeForce RTX 4050 Laptop GPU (compute capability
sm_89), with the inputs, the seeds and the summation order fixed in advance:

- **the integer path is bit-identical.** An int32 reduction over 1,048,576
  seeded elements and an INT8 tensor-core matrix product were each launched
  100 times. Every launch produced the same 4 bytes and the same 512 bytes
  respectively: 0 divergent launches of 100 launches, for both. Both also
  matched an independent CPU implementation byte for byte.
- **the float control is bounded-agreement, not bit-identical.** The same
  1,048,576 elements summed in f32 gave different answers in two summation
  orders - 2 distinct results of 103 records - so a bit-identical claim for
  the float path is refused rather than made. It is also lossy: the relative
  error against a double-precision reference was 9.0935e-07 (fixed order) and
  4.93898e-07 (chunked order), over a reference magnitude of 587.64961210498586.
  The two orders differ by 4 float32 units in the last place.

[design] The integer path is expected to be exact, and the reason is
structural rather than lucky: addition of integers is exact, so no summation
order can change a bit. The certificate still records what was measured on
the device, because a device can fail in ways arithmetic does not promise.

[measured] Every integer number in the certificate is re-derived here from
the seeds alone, in integer arithmetic only, and checked against the pinned
measurement. A certificate that disagrees with the seeds is refused.

## What is not claimed

[unverified] The certificate does not prove which hardware ran. The device
identity is what the issuer reported; nothing here attests to it.

[unverified] The certificate is not signed. It carries a SHA-256 integrity
digest, not a signature: that digest catches corruption and catches edits
that were not re-computed, but a determined forger who re-seals the document
can defeat it. The defence against a re-sealed forgery is the pinned
measurement and the seed re-derivation, which a forger cannot change without
changing the code that checks them.

[unverified] One card, one run, one set of inputs. The certificate describes
this device on this data. It does not claim anything about other cards, other
drivers, other data sizes, or other kernels.

## How it is put together

The certificate is built out of two published crates rather than by
re-implementing them:

- **determinism-cert** carries each path as a claim-classed certificate whose
  verdict is re-derived from its device records, and whose stored verdict is
  checked against the re-derived one rather than believed;
- **honest-core** supplies the SHA-256 record digest and the closed refusal
  vocabulary the answers are given in: accept, refuse with a named reason,
  inconclusive, or could-not-look.

This crate adds the device record, the pinned measurement, the seed
re-derivation, and the rule that a control must fail for an island to be
justified. There are no third-party dependencies.

## License

MIT or Apache-2.0, at your option.
