//! # integer-island-cert
//!
//! A device determinism certificate for one GPU.
//!
//! The certificate names a device, states the claim class each of its two
//! paths earned, and **re-derives** both from the per-launch observations it
//! carries. It never trusts the verdict it stores: the stored verdict is
//! checked against the re-derived one and a mismatch is a refusal.
//!
//! Two paths, two classes, one device:
//!
//! - the **integer path** (INT8 tensor-core MMA and an int32 reduction) is
//!   **bit-identical**: every launch produced the same bits, and those bits
//!   are the bits the independent CPU oracle produced;
//! - the **float control** (an f32 reduction over the same inputs) is
//!   **bounded-agreement**, not bit-identical: the same data summed in a
//!   different order changes the answer, and the answer is lossy against the
//!   double-precision reference.
//!
//! The control is the point. A certificate that only said "the integer path
//! is deterministic" would be worth little; the certificate that also carries
//! a control which **fails** the stronger claim is what justifies restricting
//! a claim to the integer island.
//!
//! ## How the class is derived
//!
//! Every arm is issued as a `determinism-cert/2` certificate carrying
//! one device record per launch observation plus one record for the CPU
//! oracle. The verifier re-derives each arm's verdict from those records
//! with `determinism-cert`'s own machinery, compares the derived
//! verdict with the stored one, and then derives the claim class from the
//! observations themselves.
//!
//! ## What is pinned, and what is re-derived
//!
//! The measured digests are pinned in {@link golden}, and the integer
//! artefacts are **re-derived from the seeds** by {@link derive} using
//! integer arithmetic only. A certificate that disagrees with the pinned
//! measurement, or with what the seeds produce, is refused.
//!
//! ## What this does not do
//!
//! - It does not prove which hardware ran: the device identity is as
//!   reported by the issuer.
//! - It does not authenticate the issuer: the certificate carries a SHA-256
//!   integrity digest, not a signature. The digest detects corruption and
//!   naive edits; a determined forger who re-seals can defeat it. The
//!   defence against a re-sealed forgery is the pinned measurement and the
//!   seed re-derivation, not the digest.
//!
//! ```rust
//! use integer_island_cert::{issue, verify};
//!
//! let certificate = issue().expect("the pinned record issues");
//! let report = verify(&certificate);
//! assert!(report.accepted());
//! assert_eq!(report.claim_class().map(|c| c.as_str()), Some("bit-identical"));
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod certificate;
pub mod derive;
pub mod golden;
pub mod verdict;

pub use certificate::{issue, parse, seal, verify, Report};
pub use derive::IntegerArtefacts;
pub use golden::DEVICE;
pub use verdict::{ArmDerivation, ClaimClass, Derivation, Rate};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
