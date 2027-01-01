//! The certificate's behaviour, including the three pre-registered kills.

use determinism_cert::base64;
use determinism_cert::cert;
use determinism_cert::envelope;
use determinism_cert::json::Json;
use determinism_cert::sha256::sha256_hex;

use integer_island_cert::derive::derive_integer_artefacts;
use integer_island_cert::golden;
use integer_island_cert::verdict::ClaimClass;
use integer_island_cert::{issue, parse, seal, verify};

fn get_mut<'a>(document: &'a mut Json, key: &str) -> &'a mut Json {
    match document {
        Json::Obj(fields) => fields
            .iter_mut()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
            .unwrap_or_else(|| panic!("no field {key}")),
        _ => panic!("not an object"),
    }
}

fn arm_mut<'a>(document: &'a mut Json, arm: &str) -> &'a mut Json {
    get_mut(get_mut(document, "arms"), arm)
}

fn predicate_of(issued: &Json) -> Json {
    let (statement, _) = envelope::open_envelope(issued).expect("the arm envelope opens");
    statement
        .get("predicate")
        .cloned()
        .expect("the arm has a predicate")
}

fn reissue(predicate: &Json) -> Json {
    let (issued, _) = cert::issue(predicate).expect("the arm re-issues");
    issued
}

/// Replace one device record's bytes with a different pattern of the same
/// length, keeping the record well formed.
fn replace_device_bytes(predicate: &mut Json, index: usize, bytes: &[u8]) {
    let devices = get_mut(predicate, "devices");
    let items = match devices {
        Json::Arr(items) => items,
        _ => panic!("the predicate carries no device list"),
    };
    let device = &mut items[index];
    let values = get_mut(device, "values_b64");
    *values = Json::Str(base64::encode(bytes));
    let digest = get_mut(device, "output_sha256");
    *digest = Json::Str(sha256_hex(bytes));
}

#[test]
fn the_seeds_reproduce_the_pinned_measurement() {
    let artefacts = derive_integer_artefacts();
    assert_eq!(artefacts.input_digest, golden::INPUT_DIGEST_INT);
    assert_eq!(artefacts.sum_bits, golden::INT_SUM_BITS);
    assert_eq!(artefacts.sum as i64, golden::INT_SUM_I64);
    assert_eq!(artefacts.sum_digest, golden::INT_DIGEST_FNV);
    assert_eq!(artefacts.mma_a_digest, golden::MMA_A_DIGEST);
    assert_eq!(artefacts.mma_b_digest, golden::MMA_B_DIGEST);
    assert_eq!(artefacts.mma_product_digest, golden::MMA_INT_DIGEST);
    assert_eq!(artefacts.sum_bytes.len(), 4);
    assert_eq!(artefacts.mma_product_bytes.len(), 128 * 4);
}

#[test]
fn the_genuine_record_verifies_as_bit_identical() {
    let certificate = issue().expect("the pinned record issues");
    let report = verify(&certificate);
    assert!(report.accepted(), "refused: {}", report.detail());
    assert_eq!(report.claim_class(), Some(ClaimClass::BitIdentical));
    let derivation = report.derivation().expect("the derivation is reported");
    assert_eq!(derivation.device, golden::DEVICE.name);
    assert_eq!(derivation.control_class, ClaimClass::BoundedAgreement);
    assert!(derivation.control_fires);
}

#[test]
fn every_arm_carries_its_launch_observations() {
    let certificate = issue().expect("the pinned record issues");
    let report = verify(&certificate);
    let derivation = report.derivation().expect("the derivation is reported");
    let reduction = derivation
        .arm("integer_reduction")
        .expect("the reduction arm");
    let mma = derivation.arm("integer_mma").expect("the MMA arm");
    let float = derivation.arm("float_control").expect("the float arm");
    assert_eq!(reduction.launches, 100);
    assert_eq!(reduction.divergent.numerator(), 0);
    assert_eq!(reduction.divergent.denominator(), 100);
    assert_eq!(reduction.records, 101);
    assert_eq!(mma.launches, 100);
    assert_eq!(mma.divergent.numerator(), 0);
    assert_eq!(mma.divergent.denominator(), 100);
    assert_eq!(mma.records, 101);
    assert_eq!(float.distinct, 2);
    assert_eq!(float.divergent.numerator(), 1);
    assert_eq!(float.divergent.denominator(), 101);
}

#[test]
fn the_float_control_fails_the_bitwise_claim() {
    let mut certificate = issue().expect("the pinned record issues");
    let float = arm_mut(&mut certificate, "float_control");
    let issued = float.get("envelope").cloned().expect("the float envelope");
    let report = cert::verify(&issued);
    assert!(report.ok, "{:?}", report.errors);
    assert_eq!(report.decision.as_deref(), Some("FAIL"));
}

#[test]
fn the_summary_pairs_every_rate_with_its_denominator() {
    let certificate = issue().expect("the pinned record issues");
    let report = verify(&certificate);
    let summary = report.summary();
    assert!(summary.contains("0 divergent of 100 launches"), "{summary}");
    assert!(summary.contains("1 divergent of 101 launches"), "{summary}");
    assert!(
        summary.contains("reference magnitude of 587.64961210498586"),
        "{summary}"
    );
}

#[test]
fn the_certificate_names_the_device_and_the_class() {
    let certificate = issue().expect("the pinned record issues");
    let text = certificate.canonical();
    assert!(
        text.contains("NVIDIA GeForce RTX 4050 Laptop GPU"),
        "{text}"
    );
    assert!(text.contains("\"class\":\"bit-identical\""), "{text}");
    assert!(text.contains("\"class\":\"bounded-agreement\""), "{text}");
}

#[test]
fn the_certificate_carries_no_floats() {
    fn walk(value: &Json) -> bool {
        match value {
            Json::Float(_) => false,
            Json::Arr(items) => items.iter().all(walk),
            Json::Obj(fields) => fields.iter().all(|(_, value)| walk(value)),
            _ => true,
        }
    }
    let certificate = issue().expect("the pinned record issues");
    assert!(walk(&certificate), "a float reached the certificate");
}

#[test]
fn the_certificate_round_trips_through_text() {
    let certificate = issue().expect("the pinned record issues");
    let text = certificate.canonical();
    let reparsed = parse(&text).expect("the certificate parses");
    assert_eq!(reparsed.canonical(), text);
    assert!(verify(&reparsed).accepted());
}

#[test]
fn an_altered_certificate_fails_its_integrity_digest() {
    let mut certificate = issue().expect("the pinned record issues");
    let device = get_mut(&mut certificate, "device");
    let name = get_mut(device, "name");
    *name = Json::Str("NVIDIA GeForce RTX 4090".into());
    let report = verify(&certificate);
    assert!(!report.accepted(), "an altered certificate was accepted");
    assert!(
        report.detail().contains("integrity digest"),
        "{}",
        report.detail()
    );
}

// ---- kill 1: a record that diverges, or disagrees with the oracle ----

#[test]
fn a_divergent_int8_mma_launch_fails_the_bit_identical_class() {
    let mut certificate = issue().expect("the pinned record issues");
    let mma = arm_mut(&mut certificate, "integer_mma");
    let issued = mma.get("envelope").cloned().expect("the MMA envelope");
    let mut predicate = predicate_of(&issued);
    let artefacts = derive_integer_artefacts();
    let mut altered = artefacts.mma_product_bytes.clone();
    altered[0] = altered[0].wrapping_add(1);
    replace_device_bytes(&mut predicate, 0, &altered);
    let reissued = reissue(&predicate);
    *get_mut(mma, "envelope") = reissued;
    let certificate = seal(&certificate);
    let report = verify(&certificate);
    assert!(!report.accepted(), "a divergent launch was accepted");
    assert!(
        report.detail().contains("bit-identical") || report.detail().contains("re-derive"),
        "{}",
        report.detail()
    );
}

#[test]
fn an_int8_mma_record_that_disagrees_with_the_oracle_fails_the_class() {
    let mut certificate = issue().expect("the pinned record issues");
    let mma = arm_mut(&mut certificate, "integer_mma");
    let issued = mma.get("envelope").cloned().expect("the MMA envelope");
    let mut predicate = predicate_of(&issued);
    let artefacts = derive_integer_artefacts();
    let mut altered = artefacts.mma_product_bytes.clone();
    altered[7] = altered[7].wrapping_add(1);
    let oracle = predicate
        .get("devices")
        .and_then(|d| d.as_array())
        .map(|d| d.len())
        .unwrap_or(0)
        - 1;
    replace_device_bytes(&mut predicate, oracle, &altered);
    let reissued = reissue(&predicate);
    *get_mut(mma, "envelope") = reissued;
    let certificate = seal(&certificate);
    let report = verify(&certificate);
    assert!(
        !report.accepted(),
        "a record disagreeing with the oracle was accepted"
    );
}

// ---- kill 3: a forged bit-identical float claim ----

#[test]
fn a_forged_bit_identical_float_claim_is_refused() {
    let mut certificate = issue().expect("the pinned record issues");
    let float = arm_mut(&mut certificate, "float_control");
    let class = get_mut(float, "class");
    *class = Json::Str("bit-identical".into());
    let certificate = seal(&certificate);
    let report = verify(&certificate);
    assert!(!report.accepted(), "a forged float claim was accepted");
    assert!(
        report.detail().contains("claims bit-identical"),
        "{}",
        report.detail()
    );
}

#[test]
fn a_float_control_that_stops_discriminating_is_refused() {
    let mut certificate = issue().expect("the pinned record issues");
    let float = arm_mut(&mut certificate, "float_control");
    let issued = float.get("envelope").cloned().expect("the float envelope");
    let mut predicate = predicate_of(&issued);
    let fixed = golden::FLOAT_FIXED_BITS.to_le_bytes();
    let devices = get_mut(&mut predicate, "devices");
    let items = match devices {
        Json::Arr(items) => items,
        _ => panic!("the predicate carries no device list"),
    };
    for item in items.iter_mut() {
        let values = get_mut(item, "values_b64");
        *values = Json::Str(base64::encode(&fixed));
        let digest = get_mut(item, "output_sha256");
        *digest = Json::Str(sha256_hex(&fixed));
    }
    let reissued = reissue(&predicate);
    *get_mut(float, "envelope") = reissued;
    let class = get_mut(float, "class");
    *class = Json::Str("bit-identical".into());
    let certificate = seal(&certificate);
    let report = verify(&certificate);
    assert!(
        !report.accepted(),
        "a control that stopped discriminating was accepted"
    );
}

#[test]
fn the_stored_verdict_is_never_trusted() {
    let mut certificate = issue().expect("the pinned record issues");
    let verdict = get_mut(&mut certificate, "verdict");
    let control = get_mut(verdict, "control_fires");
    *control = Json::Bool(false);
    let certificate = seal(&certificate);
    let report = verify(&certificate);
    assert!(!report.accepted(), "a doctored verdict was accepted");
    assert!(report.detail().contains("verdict"), "{}", report.detail());
}

#[test]
fn the_claim_class_is_never_trusted() {
    let mut certificate = issue().expect("the pinned record issues");
    let claim = get_mut(&mut certificate, "claim");
    let class = get_mut(claim, "class");
    *class = Json::Str("bounded-agreement".into());
    let certificate = seal(&certificate);
    let report = verify(&certificate);
    assert!(!report.accepted(), "a doctored claim class was accepted");
}

#[test]
fn a_document_that_is_not_a_certificate_is_refused() {
    let report = verify(&Json::Obj(Vec::new()));
    assert!(!report.accepted());
    assert!(report.detail().contains("schema"), "{}", report.detail());
}

#[test]
fn the_crate_forbids_unsafe_code_and_declares_its_msrv() {
    // Contract corrected in 0.1.1 (stale-test repair): the manifest declares
    // rust-version 1.75 — the composed organs' maximum (determinism-cert 0.1.3
    // requires 1.75; honest-core 0.1.2 requires 1.70) — and publish = true.
    // unsafe_code is forbidden twice: [lints.rust] in the manifest and the
    // crate-level attribute below.
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("the manifest reads");
    assert!(manifest.contains("rust-version = \"1.75\""), "{manifest}");
    assert!(manifest.contains("publish = true"), "{manifest}");
    assert!(manifest.contains("[lints.rust]"), "{manifest}");
    assert!(manifest.contains("unsafe_code = \"forbid\""), "{manifest}");
    let lib = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs"))
        .expect("the library reads");
    assert!(lib.contains("#![forbid(unsafe_code)]"), "{lib}");
}
