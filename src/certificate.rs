//! The certificate: how it is built, how it is sealed, how it is verified.
//!
//! A certificate is one JSON document with three parts:
//!
//! - the **arms**: one `determinism-cert/2` envelope per path, each
//!   carrying one device record per launch observation plus a record for the
//!   independent CPU oracle;
//! - the **verdict**: what the certificate claims, which the verifier
//!   re-derives and compares rather than believes;
//! - the **integrity digest**: a SHA-256 over the canonical bytes of
//!   everything else.
//!
//! The verification order is deliberate. The integrity digest is checked
//! first, so an altered document is refused before any of its contents are
//! believed. Then each arm is re-derived by `determinism-cert`, which
//! compares its own stored verdict against the one it computes from the
//! device records. Then the claim class is derived from the records
//! themselves. Then the pinned measurement and the seed re-derivation are
//! checked. Only then is the stored verdict compared with the derived one.

use crate::derive::{derive_integer_artefacts, IntegerArtefacts};
use crate::golden;
use crate::verdict::{ArmDerivation, ClaimClass, Derivation, Rate};

use determinism_cert::base64;
use determinism_cert::cert;
use determinism_cert::envelope;
use determinism_cert::json::{parse_json, Json};
use determinism_cert::sha256::sha256_hex;

use honest_core::{Cert, Refusal, Verdict};

/// The schema tag of this certificate document.
pub const SCHEMA: &str = "integer-island-cert/1";

const PLATFORM_GPU: &str = "cuda-sm_89";
const PLATFORM_CPU: &str = "cpu-c11";

const INTEGRITY_DOMAIN: &[u8] = b"integer-island-cert/1";

const ARM_REDUCTION: &str = "integer_reduction";
const ARM_MMA: &str = "integer_mma";
const ARM_FLOAT: &str = "float_control";

const ORACLE_REDUCTION: &str = "int-red-oracle";
const ORACLE_MMA: &str = "int-mma-oracle";
const ORACLE_FLOAT_FIXED: &str = "flt-oracle-fixed";
const ORACLE_FLOAT_CHUNKED: &str = "flt-oracle-chunked";

const OBSERVATION_RULE: &str = "the upstream run compared every launch against launch 1; \
a divergent count of zero therefore means every launch emitted the launch-1 bytes, \
and the per-launch observations carried here are those bytes";

const PROVENANCE_NOTES: &str = "measured on one NVIDIA GeForce RTX 4050 Laptop GPU by the \
gpu-mma-roofline lane under its frozen runbook; the integer arms are re-derived here from \
the same seeds in integer arithmetic only; the float arm is carried as measured";

/// A refusal, with the reason and optionally the bound that decided it.
struct RefusalInfo {
    why: Refusal,
    detail: String,
    cert: Option<Cert>,
}

fn refuse(why: Refusal, detail: impl Into<String>) -> RefusalInfo {
    RefusalInfo {
        why,
        detail: detail.into(),
        cert: None,
    }
}

/// The outcome of verifying a certificate.
#[derive(Clone, Debug)]
pub struct Report {
    verdict: Verdict,
    derivation: Option<Derivation>,
    detail: String,
}

impl Report {
    /// The verdict, in the family's closed vocabulary.
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    /// Whether the certificate verified.
    pub fn accepted(&self) -> bool {
        self.verdict.accepted()
    }

    /// One line saying why, in either direction.
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// What the verifier re-derived, when it got that far.
    pub fn derivation(&self) -> Option<&Derivation> {
        self.derivation.as_ref()
    }

    /// The re-derived claim class, when the certificate verified.
    pub fn claim_class(&self) -> Option<ClaimClass> {
        self.derivation.as_ref().map(|d| d.claim_class)
    }

    /// The re-derived verdict, line by line, with every rate beside its
    /// denominator.
    pub fn summary(&self) -> String {
        match &self.derivation {
            Some(derivation) => summarise(derivation),
            None => format!("refused: {}", self.detail),
        }
    }
}

fn summarise(derivation: &Derivation) -> String {
    let mut out = format!("device: {}\n", derivation.device);
    for arm in &derivation.arms {
        out.push_str(&format!(
            "{}: {} - {} divergent of {} launches; {} distinct result(s) of {} records\n",
            arm.arm,
            arm.class,
            arm.divergent.numerator(),
            arm.divergent.denominator(),
            arm.distinct,
            arm.records
        ));
    }
    out.push_str(&format!(
        "claim class: {}; the float control fires: {}\n",
        derivation.claim_class, derivation.control_fires
    ));
    for note in &derivation.notes {
        out.push_str(&format!("note: {note}\n"));
    }
    out
}

// ---------------------------------------------------------------- building

fn observation(id: &str, platform: &str, bytes: &[u8]) -> Json {
    Json::Obj(vec![
        ("id".into(), Json::Str(id.to_string())),
        ("platform".into(), Json::Str(platform.to_string())),
        ("output_sha256".into(), Json::Str(sha256_hex(bytes))),
        ("values_b64".into(), Json::Str(base64::encode(bytes))),
    ])
}

fn claim_json(class: &str, bound: Option<&str>) -> Json {
    Json::Obj(vec![
        ("class".into(), Json::Str(class.to_string())),
        (
            "bound".into(),
            match bound {
                Some(text) => Json::Str(text.to_string()),
                None => Json::Null,
            },
        ),
    ])
}

fn predicate(
    class: &str,
    bound: Option<&str>,
    name: &str,
    dtype: &str,
    count: i128,
    devices: Vec<Json>,
) -> Json {
    Json::Obj(vec![
        ("claim".into(), claim_json(class, bound)),
        (
            "artefact".into(),
            Json::Obj(vec![
                ("name".into(), Json::Str(name.to_string())),
                ("dtype".into(), Json::Str(dtype.to_string())),
                ("count".into(), Json::Int(count)),
                ("by_construction".into(), Json::Bool(false)),
            ]),
        ),
        ("fixture_kind".into(), Json::Str("measured".into())),
        ("devices".into(), Json::Arr(devices)),
    ])
}

fn reduction_devices(artefacts: &IntegerArtefacts) -> Vec<Json> {
    let mut devices = Vec::with_capacity(golden::LAUNCHES + 1);
    for index in 0..golden::LAUNCHES {
        devices.push(observation(
            &format!("int-red-obs-{index:03}"),
            PLATFORM_GPU,
            &artefacts.sum_bytes,
        ));
    }
    devices.push(observation(
        ORACLE_REDUCTION,
        PLATFORM_CPU,
        &artefacts.sum_bytes,
    ));
    devices
}

fn mma_devices(artefacts: &IntegerArtefacts) -> Vec<Json> {
    let mut devices = Vec::with_capacity(golden::LAUNCHES + 1);
    for index in 0..golden::LAUNCHES {
        devices.push(observation(
            &format!("int-mma-obs-{index:03}"),
            PLATFORM_GPU,
            &artefacts.mma_product_bytes,
        ));
    }
    devices.push(observation(
        ORACLE_MMA,
        PLATFORM_CPU,
        &artefacts.mma_product_bytes,
    ));
    devices
}

fn float_devices() -> Vec<Json> {
    let fixed = golden::FLOAT_FIXED_BITS.to_le_bytes();
    let chunked = golden::FLOAT_CHUNKED_BITS.to_le_bytes();
    let mut devices = Vec::with_capacity(golden::LAUNCHES + 3);
    for index in 0..golden::LAUNCHES {
        devices.push(observation(
            &format!("flt-fixed-obs-{index:03}"),
            PLATFORM_GPU,
            &fixed,
        ));
    }
    devices.push(observation("flt-chunked-obs-000", PLATFORM_GPU, &chunked));
    devices.push(observation(ORACLE_FLOAT_FIXED, PLATFORM_CPU, &fixed));
    devices.push(observation(ORACLE_FLOAT_CHUNKED, PLATFORM_CPU, &chunked));
    devices
}

fn reduction_arm(artefacts: &IntegerArtefacts) -> Result<Json, String> {
    let body = predicate(
        "bitwise",
        None,
        "int32-reduction",
        "i32",
        1,
        reduction_devices(artefacts),
    );
    let (issued, _) = cert::issue(&body)?;
    Ok(Json::Obj(vec![
        ("envelope".into(), issued),
        (
            "class".into(),
            Json::Str(ClaimClass::BitIdentical.as_str().to_string()),
        ),
        ("launches".into(), Json::Int(golden::LAUNCHES as i128)),
        ("divergent_launches".into(), Json::Int(0)),
        ("divergence_checked".into(), Json::Bool(true)),
        (
            "input_digest".into(),
            Json::Str(golden::hex16(artefacts.input_digest)),
        ),
        (
            "reference_digest".into(),
            Json::Str(golden::hex16(artefacts.sum_digest)),
        ),
        (
            "result_bits".into(),
            Json::Str(golden::hex8(artefacts.sum_bits)),
        ),
        ("digest_algorithm".into(), Json::Str("fnv1a-64".into())),
        (
            "observation_rule".into(),
            Json::Str(OBSERVATION_RULE.to_string()),
        ),
    ]))
}

fn mma_arm(artefacts: &IntegerArtefacts) -> Result<Json, String> {
    let body = predicate(
        "bitwise",
        None,
        "int8-mma-s32",
        "i32",
        128,
        mma_devices(artefacts),
    );
    let (issued, _) = cert::issue(&body)?;
    Ok(Json::Obj(vec![
        ("envelope".into(), issued),
        (
            "class".into(),
            Json::Str(ClaimClass::BitIdentical.as_str().to_string()),
        ),
        ("launches".into(), Json::Int(golden::LAUNCHES as i128)),
        ("divergent_launches".into(), Json::Int(0)),
        ("divergence_checked".into(), Json::Bool(true)),
        (
            "operand_a_digest".into(),
            Json::Str(golden::hex16(artefacts.mma_a_digest)),
        ),
        (
            "operand_b_digest".into(),
            Json::Str(golden::hex16(artefacts.mma_b_digest)),
        ),
        (
            "reference_digest".into(),
            Json::Str(golden::hex16(artefacts.mma_product_digest)),
        ),
        ("result_count".into(), Json::Int(128)),
        ("digest_algorithm".into(), Json::Str("fnv1a-64".into())),
        (
            "observation_rule".into(),
            Json::Str(OBSERVATION_RULE.to_string()),
        ),
    ]))
}

fn float_arm() -> Result<Json, String> {
    let devices = float_devices();
    let bitwise = predicate("bitwise", None, "f32-reduction", "f32", 1, devices.clone());
    let (bitwise_envelope, _) = cert::issue(&bitwise)?;
    let bounded = predicate(
        "ulp",
        Some(&golden::FLOAT_ORDER_ULP_FLOAT_GRID.to_string()),
        "f32-reduction",
        "f32",
        1,
        devices,
    );
    let (bounded_envelope, _) = cert::issue(&bounded)?;
    Ok(Json::Obj(vec![
        ("envelope".into(), bitwise_envelope),
        ("envelope_bounded".into(), bounded_envelope),
        (
            "class".into(),
            Json::Str(ClaimClass::BoundedAgreement.as_str().to_string()),
        ),
        (
            "fixed_order_launches".into(),
            Json::Int(golden::LAUNCHES as i128),
        ),
        ("fixed_order_divergent_launches".into(), Json::Int(0)),
        ("fixed_order_divergence_checked".into(), Json::Bool(true)),
        ("chunked_order_runs".into(), Json::Int(3)),
        ("chunked_order_results_kept".into(), Json::Int(1)),
        ("chunked_order_divergence_checked".into(), Json::Bool(false)),
        (
            "reference_digest_fixed".into(),
            Json::Str(golden::hex8(golden::FLOAT_FIXED_BITS)),
        ),
        (
            "reference_digest_chunked".into(),
            Json::Str(golden::hex8(golden::FLOAT_CHUNKED_BITS)),
        ),
        (
            "order_bits_differ".into(),
            Json::Int(golden::FLOAT_ORDER_BITS_DIFFER as i128),
        ),
        (
            "order_ulp_upstream".into(),
            Json::Int(golden::FLOAT_ORDER_ULP as i128),
        ),
        (
            "order_ulp_upstream_rendering".into(),
            Json::Str(golden::FLOAT_ORDER_ULP_RENDERING.to_string()),
        ),
        (
            "order_ulp_float_grid".into(),
            Json::Int(golden::FLOAT_ORDER_ULP_FLOAT_GRID as i128),
        ),
        (
            "relative_error_fixed".into(),
            Json::Str(golden::FLOAT_RELERR_FIXED.to_string()),
        ),
        (
            "relative_error_chunked".into(),
            Json::Str(golden::FLOAT_RELERR_CHUNKED.to_string()),
        ),
        (
            "relative_error_denominator".into(),
            Json::Str(golden::FLOAT_REFERENCE_SCALE.to_string()),
        ),
        (
            "reference_sum_decimal".into(),
            Json::Str(golden::FLOAT_REFERENCE_SUM_DECIMAL.to_string()),
        ),
        (
            "reference_sum_digest".into(),
            Json::Str(golden::hex16(golden::FLOAT_REFERENCE_SUM_DIGEST)),
        ),
        (
            "mma_order_bits_differ".into(),
            Json::Int(golden::FLOAT_MMA_ORDER_BITS_DIFFER as i128),
        ),
        (
            "mma_order_ulp".into(),
            Json::Int(golden::FLOAT_MMA_ORDER_ULP as i128),
        ),
        (
            "mma_max_abs_err_vs_double".into(),
            Json::Str(golden::FLOAT_MMA_MAX_ABS_ERR.to_string()),
        ),
        (
            "mma_reference_scale".into(),
            Json::Str(golden::FLOAT_MMA_REFERENCE_SCALE.to_string()),
        ),
        (
            "observation_rule".into(),
            Json::Str(OBSERVATION_RULE.to_string()),
        ),
    ]))
}

fn verdict_json(
    claim_class: ClaimClass,
    control_class: ClaimClass,
    control_fires: bool,
    integer_paths: i128,
) -> Json {
    Json::Obj(vec![
        (
            "claim_class".into(),
            Json::Str(claim_class.as_str().to_string()),
        ),
        (
            "control_class".into(),
            Json::Str(control_class.as_str().to_string()),
        ),
        ("control_fires".into(), Json::Bool(control_fires)),
        ("integer_paths".into(), Json::Int(integer_paths)),
    ])
}

fn build(artefacts: &IntegerArtefacts) -> Result<Json, String> {
    let arms = Json::Obj(vec![
        (ARM_REDUCTION.into(), reduction_arm(artefacts)?),
        (ARM_MMA.into(), mma_arm(artefacts)?),
        (ARM_FLOAT.into(), float_arm()?),
    ]);
    let device = Json::Obj(vec![
        ("name".into(), Json::Str(golden::DEVICE.name.to_string())),
        (
            "vendor".into(),
            Json::Str(golden::DEVICE.vendor.to_string()),
        ),
        (
            "compute_capability".into(),
            Json::Str(golden::DEVICE.compute_capability.to_string()),
        ),
        (
            "sm_count".into(),
            Json::Int(golden::DEVICE.sm_count as i128),
        ),
    ]);
    let claim = Json::Obj(vec![
        (
            "class".into(),
            Json::Str(ClaimClass::BitIdentical.as_str().to_string()),
        ),
        ("scope".into(), Json::Str("integer-path".into())),
        ("fixture_kind".into(), Json::Str("measured".into())),
    ]);
    let provenance = Json::Obj(vec![
        ("lane".into(), Json::Str(golden::SOURCE_LANE.to_string())),
        (
            "logs".into(),
            Json::Arr(
                golden::SOURCE_LOGS
                    .iter()
                    .map(|log| Json::Str(log.to_string()))
                    .collect(),
            ),
        ),
        (
            "runbook".into(),
            Json::Str(golden::SOURCE_RUNBOOK.to_string()),
        ),
        (
            "seeds".into(),
            Json::Obj(vec![
                (
                    "reduction".into(),
                    Json::Str(golden::hex16(golden::REDUCE_SEED)),
                ),
                (
                    "int_mma".into(),
                    Json::Str(golden::hex16(golden::MMA_INT_SEED)),
                ),
                (
                    "float_mma".into(),
                    Json::Str(golden::hex16(golden::MMA_FLOAT_SEED)),
                ),
            ]),
        ),
        ("notes".into(), Json::Str(PROVENANCE_NOTES.to_string())),
    ]);
    Ok(Json::Obj(vec![
        ("schema".into(), Json::Str(SCHEMA.to_string())),
        ("device".into(), device),
        ("claim".into(), claim),
        ("arms".into(), arms),
        (
            "verdict".into(),
            verdict_json(
                ClaimClass::BitIdentical,
                ClaimClass::BoundedAgreement,
                true,
                2,
            ),
        ),
        ("provenance".into(), provenance),
    ]))
}

/// Issue the certificate for the pinned, measured record.
pub fn issue() -> Result<Json, String> {
    let artefacts = derive_integer_artefacts();
    let document = build(&artefacts)?;
    Ok(seal(&document))
}

/// Parse a certificate document from text.
pub fn parse(text: &str) -> Result<Json, String> {
    parse_json(text)
}

// --------------------------------------------------------------- integrity

fn payload_bytes(document: &Json) -> Vec<u8> {
    without_integrity(document).canonical().into_bytes()
}

fn without_integrity(document: &Json) -> Json {
    match document {
        Json::Obj(fields) => Json::Obj(
            fields
                .iter()
                .filter(|(key, _)| key != "integrity")
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    }
}

fn integrity_hex(bytes: &[u8]) -> String {
    let digest = honest_core::Sha256::digest_parts(&[INTEGRITY_DOMAIN, bytes]);
    String::from_utf8_lossy(&honest_core::sha256::hex(&digest)).into_owned()
}

/// Recompute the certificate's integrity digest.
///
/// This is not a signature and not a secret: it detects corruption and
/// edits that were not re-sealed. A forger who re-seals can defeat it, which
/// is why the pinned measurement and the seed re-derivation are checked too.
pub fn seal(document: &Json) -> Json {
    let digest = integrity_hex(&payload_bytes(document));
    let mut sealed = without_integrity(document);
    if let Json::Obj(fields) = &mut sealed {
        fields.push((
            "integrity".into(),
            Json::Obj(vec![
                ("algorithm".into(), Json::Str("sha256".into())),
                ("payload_sha256".into(), Json::Str(digest)),
            ]),
        ));
    }
    sealed
}

fn check_integrity(document: &Json) -> Result<(), RefusalInfo> {
    let integrity = document.get("integrity").ok_or_else(|| {
        refuse(
            Refusal::Malformed,
            "the certificate carries no integrity digest",
        )
    })?;
    let stored = integrity
        .get("payload_sha256")
        .and_then(|value| value.as_str())
        .ok_or_else(|| refuse(Refusal::Malformed, "the integrity digest is missing"))?;
    let computed = integrity_hex(&payload_bytes(document));
    if stored != computed {
        return Err(refuse(
            Refusal::Malformed,
            format!("the integrity digest does not match the certificate bytes: stored {stored}, computed {computed}"),
        ));
    }
    Ok(())
}

// -------------------------------------------------------------- observing

/// What the device records of one arm actually say.
#[derive(Clone, Debug)]
struct Observed {
    launch_digests: Vec<String>,
    oracle_digests: Vec<String>,
    records: u64,
    distinct: u64,
    divergent: Rate,
}

fn arm_devices(issued: &Json) -> Result<Vec<Json>, RefusalInfo> {
    let (statement, _) = envelope::open_envelope(issued).map_err(|e| {
        refuse(
            Refusal::Malformed,
            format!("an arm envelope does not open: {e}"),
        )
    })?;
    statement
        .get("predicate")
        .and_then(|predicate| predicate.get("devices"))
        .and_then(|devices| devices.as_array())
        .map(|devices| devices.to_vec())
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                "an arm envelope carries no device records",
            )
        })
}

fn observe(devices: &[Json], oracle_ids: &[&str]) -> Observed {
    let mut launch_digests: Vec<String> = Vec::new();
    let mut oracle_digests: Vec<String> = Vec::new();
    for device in devices {
        let id = device.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let digest = device
            .get("output_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if oracle_ids.contains(&id) {
            oracle_digests.push(digest);
        } else {
            launch_digests.push(digest);
        }
    }
    let mut distinct: Vec<&str> = Vec::new();
    for digest in launch_digests.iter().chain(oracle_digests.iter()) {
        if !distinct.contains(&digest.as_str()) {
            distinct.push(digest);
        }
    }
    let reference = launch_digests.first().cloned();
    let divergent_count = launch_digests
        .iter()
        .filter(|digest| Some(*digest) != reference.as_ref())
        .count() as u64;
    Observed {
        records: (launch_digests.len() + oracle_digests.len()) as u64,
        distinct: distinct.len() as u64,
        divergent: Rate::new(divergent_count, launch_digests.len() as u64),
        launch_digests,
        oracle_digests,
    }
}

fn classify(observed: &Observed) -> ClaimClass {
    let reference = match observed.launch_digests.first() {
        Some(digest) => digest,
        None => return ClaimClass::BoundedAgreement,
    };
    if observed.distinct == 1
        && observed
            .launch_digests
            .iter()
            .all(|digest| digest == reference)
        && !observed.oracle_digests.is_empty()
        && observed
            .oracle_digests
            .iter()
            .all(|digest| digest == reference)
    {
        ClaimClass::BitIdentical
    } else {
        ClaimClass::BoundedAgreement
    }
}

fn oracle_bytes(devices: &[Json], oracle_id: &str) -> Result<Vec<u8>, RefusalInfo> {
    let device = devices
        .iter()
        .find(|device| device.get("id").and_then(|v| v.as_str()) == Some(oracle_id))
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                format!("an arm carries no {oracle_id} record"),
            )
        })?;
    let encoded = device
        .get("values_b64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                format!("the {oracle_id} record carries no values"),
            )
        })?;
    base64::decode(encoded).map_err(|e| {
        refuse(
            Refusal::Malformed,
            format!("the {oracle_id} record is not base64: {e}"),
        )
    })
}

// -------------------------------------------------------------- verifying

fn arm_object<'a>(arms: &'a [(String, Json)], name: &str) -> Result<&'a Json, RefusalInfo> {
    arms.iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                format!("the certificate has no {name} arm"),
            )
        })
}

fn arm_envelope(arm: &Json, name: &str, key: &str) -> Result<Json, RefusalInfo> {
    arm.get(key).cloned().ok_or_else(|| {
        refuse(
            Refusal::Malformed,
            format!("the {name} arm carries no {key}"),
        )
    })
}

fn verify_envelope(issued: &Json, name: &str, expected: &str) -> Result<(), RefusalInfo> {
    let report = cert::verify(issued);
    if !report.ok {
        return Err(refuse(
            Refusal::Inconsistent,
            format!(
                "the {name} arm does not re-derive: {}",
                report.errors.join("; ")
            ),
        ));
    }
    match report.decision.as_deref() {
        Some(decision) if decision == expected => Ok(()),
        Some(decision) => Err(refuse(
            Refusal::UncertifiedClaim,
            format!("the {name} arm re-derives {decision}, not {expected}"),
        )),
        None => Err(refuse(
            Refusal::Inconsistent,
            format!("the {name} arm re-derives no decision"),
        )),
    }
}

fn check_stored_class(arm: &Json, name: &str, derived: ClaimClass) -> Result<(), RefusalInfo> {
    let stored = arm.get("class").and_then(|v| v.as_str()).ok_or_else(|| {
        refuse(
            Refusal::Malformed,
            format!("the {name} arm states no class"),
        )
    })?;
    if stored != derived.as_str() {
        return Err(refuse(
            Refusal::UncertifiedClaim,
            format!(
                "the {name} arm claims {stored}, but its own observations support {}",
                derived.as_str()
            ),
        ));
    }
    Ok(())
}

fn check_launch_metadata(arm: &Json, name: &str, observed: &Observed) -> Result<(), RefusalInfo> {
    let launches = arm
        .get("launches")
        .and_then(|v| v.as_i128())
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                format!("the {name} arm states no launch count"),
            )
        })?;
    if launches as u64 != observed.launch_digests.len() as u64 {
        return Err(refuse(
            Refusal::Inconsistent,
            format!(
                "the {name} arm states {launches} launches but carries {} launch observations",
                observed.launch_digests.len()
            ),
        ));
    }
    let divergent = arm
        .get("divergent_launches")
        .and_then(|v| v.as_i128())
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                format!("the {name} arm states no divergent count"),
            )
        })?;
    if divergent as u64 != observed.divergent.numerator() {
        return Err(refuse(
            Refusal::Inconsistent,
            format!(
                "the {name} arm states {divergent} divergent launches but its observations show {}",
                observed.divergent.numerator()
            ),
        ));
    }
    Ok(())
}

fn check_pinned_measurement(artefacts: &IntegerArtefacts) -> Result<(), RefusalInfo> {
    let mismatches: [(&str, u64, u64); 6] = [
        (
            "input digest",
            artefacts.input_digest,
            golden::INPUT_DIGEST_INT,
        ),
        (
            "reduction sum bits",
            u64::from(artefacts.sum_bits),
            u64::from(golden::INT_SUM_BITS),
        ),
        (
            "reduction digest",
            artefacts.sum_digest,
            golden::INT_DIGEST_FNV,
        ),
        (
            "MMA operand A digest",
            artefacts.mma_a_digest,
            golden::MMA_A_DIGEST,
        ),
        (
            "MMA operand B digest",
            artefacts.mma_b_digest,
            golden::MMA_B_DIGEST,
        ),
        (
            "MMA product digest",
            artefacts.mma_product_digest,
            golden::MMA_INT_DIGEST,
        ),
    ];
    for (what, rederived, pinned) in mismatches {
        if rederived != pinned {
            return Err(refuse(
                Refusal::Inconsistent,
                format!(
                    "the re-derived {what} {} does not match the pinned measurement {}",
                    golden::hex16(rederived),
                    golden::hex16(pinned)
                ),
            ));
        }
    }
    if artefacts.sum as i64 != golden::INT_SUM_I64 {
        return Err(refuse(
            Refusal::Inconsistent,
            format!(
                "the re-derived reduction sum {} does not match the pinned measurement {}",
                artefacts.sum,
                golden::INT_SUM_I64
            ),
        ));
    }
    Ok(())
}

fn decimal_is_nonzero(text: &str) -> bool {
    let mut mantissa: i128 = 0;
    let mut seen_digit = false;
    for character in text.chars() {
        match character {
            '0'..='9' => {
                seen_digit = true;
                mantissa = mantissa
                    .saturating_mul(10)
                    .saturating_add(i128::from(character as u8 - b'0'));
            }
            '.' | 'e' | 'E' | '+' | '-' => {}
            _ => return false,
        }
    }
    seen_digit && mantissa != 0
}

fn float_split(devices: &[Json]) -> (usize, usize) {
    let mut fixed = 0usize;
    let mut chunked = 0usize;
    for device in devices {
        let id = device.get("id").and_then(|v| v.as_str()).unwrap_or("");
        if id.starts_with("flt-fixed-obs-") {
            fixed += 1;
        } else if id.starts_with("flt-chunked-obs-") {
            chunked += 1;
        }
    }
    (fixed, chunked)
}

/// Verify a certificate: re-derive everything, believe nothing.
pub fn verify(document: &Json) -> Report {
    match verify_inner(document) {
        Ok(derivation) => {
            let detail = format!(
                "the certificate re-derives to {} on the integer path, with a float control that fires",
                derivation.claim_class
            );
            Report {
                verdict: Verdict::Accept,
                derivation: Some(derivation),
                detail,
            }
        }
        Err(info) => Report {
            verdict: Verdict::Refuse {
                why: info.why,
                cert: info.cert,
            },
            derivation: None,
            detail: info.detail,
        },
    }
}

fn verify_inner(document: &Json) -> Result<Derivation, RefusalInfo> {
    if document.get("schema").and_then(|v| v.as_str()) != Some(SCHEMA) {
        return Err(refuse(
            Refusal::Malformed,
            format!("the schema must be {SCHEMA}"),
        ));
    }
    check_integrity(document)?;

    let device = document
        .get("device")
        .and_then(|d| d.get("name"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| refuse(Refusal::Malformed, "the certificate names no device"))?
        .to_string();
    let arms = document
        .get("arms")
        .and_then(|a| a.as_obj())
        .ok_or_else(|| refuse(Refusal::Malformed, "the certificate has no arms"))?;

    let artefacts = derive_integer_artefacts();
    check_pinned_measurement(&artefacts)?;

    // ---- the integer reduction arm
    let reduction = arm_object(arms, ARM_REDUCTION)?;
    let reduction_envelope = arm_envelope(reduction, ARM_REDUCTION, "envelope")?;
    verify_envelope(&reduction_envelope, ARM_REDUCTION, "PASS")?;
    let reduction_devices = arm_devices(&reduction_envelope)?;
    let reduction_observed = observe(&reduction_devices, &[ORACLE_REDUCTION]);
    let reduction_class = classify(&reduction_observed);
    check_stored_class(reduction, ARM_REDUCTION, reduction_class)?;
    check_launch_metadata(reduction, ARM_REDUCTION, &reduction_observed)?;

    // ---- the integer INT8 MMA arm
    let mma = arm_object(arms, ARM_MMA)?;
    let mma_envelope = arm_envelope(mma, ARM_MMA, "envelope")?;
    verify_envelope(&mma_envelope, ARM_MMA, "PASS")?;
    let mma_devices = arm_devices(&mma_envelope)?;
    let mma_observed = observe(&mma_devices, &[ORACLE_MMA]);
    let mma_class = classify(&mma_observed);
    check_stored_class(mma, ARM_MMA, mma_class)?;
    check_launch_metadata(mma, ARM_MMA, &mma_observed)?;

    // ---- the float control
    let float = arm_object(arms, ARM_FLOAT)?;
    let float_envelope = arm_envelope(float, ARM_FLOAT, "envelope")?;
    verify_envelope(&float_envelope, ARM_FLOAT, "FAIL")?;
    let float_bounded = arm_envelope(float, ARM_FLOAT, "envelope_bounded")?;
    verify_envelope(&float_bounded, ARM_FLOAT, "PASS")?;
    let float_devices = arm_devices(&float_envelope)?;
    let float_observed = observe(&float_devices, &[ORACLE_FLOAT_FIXED, ORACLE_FLOAT_CHUNKED]);
    let float_class = classify(&float_observed);
    check_stored_class(float, ARM_FLOAT, float_class)?;

    // ---- the integer path must be bit-identical, or the claim fails
    if reduction_class != ClaimClass::BitIdentical || mma_class != ClaimClass::BitIdentical {
        let mut info = refuse(
            Refusal::UncertifiedClaim,
            format!(
                "the integer path is not bit-identical: the reduction arm is {} and the INT8 MMA arm is {}",
                reduction_class, mma_class
            ),
        );
        info.cert = mma_observed
            .divergent
            .as_value()
            .map(|value| Cert::new("integer-island-cert/divergent-launches", "launches", value));
        return Err(info);
    }

    // ---- the control must discriminate, or the island is unjustified
    if float_class == ClaimClass::BitIdentical {
        return Err(refuse(
            Refusal::UncertifiedClaim,
            "the float control does not discriminate: it is bit-identical, so this certificate does not justify an integer island",
        ));
    }

    // ---- the float arm against the pinned measurement
    let (fixed_count, chunked_count) = float_split(&float_devices);
    let fixed_launches = float
        .get("fixed_order_launches")
        .and_then(|v| v.as_i128())
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                "the float arm states no fixed-order launch count",
            )
        })?;
    if fixed_launches as usize != fixed_count {
        return Err(refuse(
            Refusal::Inconsistent,
            format!(
                "the float arm states {fixed_launches} fixed-order launches but carries {fixed_count} of them"
            ),
        ));
    }
    let kept = float
        .get("chunked_order_results_kept")
        .and_then(|v| v.as_i128())
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                "the float arm states no chunked-order count",
            )
        })?;
    if kept as usize != chunked_count {
        return Err(refuse(
            Refusal::Inconsistent,
            format!(
                "the float arm keeps {kept} chunked-order results but carries {chunked_count} of them"
            ),
        ));
    }
    let fixed_digest = float
        .get("reference_digest_fixed")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                "the float arm states no fixed-order digest",
            )
        })?;
    if fixed_digest != golden::hex8(golden::FLOAT_FIXED_BITS) {
        return Err(refuse(
            Refusal::Inconsistent,
            format!(
                "the float arm's fixed-order digest {fixed_digest} does not match the pinned measurement {}",
                golden::hex8(golden::FLOAT_FIXED_BITS)
            ),
        ));
    }
    let chunked_digest = float
        .get("reference_digest_chunked")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                "the float arm states no chunked-order digest",
            )
        })?;
    if chunked_digest != golden::hex8(golden::FLOAT_CHUNKED_BITS) {
        return Err(refuse(
            Refusal::Inconsistent,
            format!(
                "the float arm's chunked-order digest {chunked_digest} does not match the pinned measurement {}",
                golden::hex8(golden::FLOAT_CHUNKED_BITS)
            ),
        ));
    }
    let relative_error_fixed = float
        .get("relative_error_fixed")
        .and_then(|v| v.as_str())
        .ok_or_else(|| refuse(Refusal::Malformed, "the float arm states no relative error"))?;
    let relative_error_chunked = float
        .get("relative_error_chunked")
        .and_then(|v| v.as_str())
        .ok_or_else(|| refuse(Refusal::Malformed, "the float arm states no relative error"))?;
    let scale = float
        .get("relative_error_denominator")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            refuse(
                Refusal::Malformed,
                "the float arm states no relative-error denominator",
            )
        })?;
    if !decimal_is_nonzero(relative_error_fixed) || !decimal_is_nonzero(relative_error_chunked) {
        return Err(refuse(
            Refusal::Inconsistent,
            "the float arm records no error against the double-precision reference, so it does not show loss",
        ));
    }

    // ---- the certificate's integer bytes must be the re-derived bytes
    let reduction_oracle = oracle_bytes(&reduction_devices, ORACLE_REDUCTION)?;
    if reduction_oracle != artefacts.sum_bytes {
        return Err(refuse(
            Refusal::Inconsistent,
            "the reduction arm's oracle record is not the sum the seeds produce",
        ));
    }
    let mma_oracle = oracle_bytes(&mma_devices, ORACLE_MMA)?;
    if mma_oracle != artefacts.mma_product_bytes {
        return Err(refuse(
            Refusal::Inconsistent,
            "the INT8 MMA arm's oracle record is not the product the seeds produce",
        ));
    }
    let reduction_digest = reduction
        .get("reference_digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| refuse(Refusal::Malformed, "the reduction arm states no digest"))?;
    if reduction_digest != golden::hex16(artefacts.sum_digest) {
        return Err(refuse(
            Refusal::Inconsistent,
            "the reduction arm's digest is not the digest the seeds produce",
        ));
    }
    let mma_digest = mma
        .get("reference_digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| refuse(Refusal::Malformed, "the INT8 MMA arm states no digest"))?;
    if mma_digest != golden::hex16(artefacts.mma_product_digest) {
        return Err(refuse(
            Refusal::Inconsistent,
            "the INT8 MMA arm's digest is not the digest the seeds produce",
        ));
    }

    // ---- the stored verdict, compared with the re-derived one
    let derived_verdict = verdict_json(ClaimClass::BitIdentical, float_class, true, 2);
    let stored_verdict = document
        .get("verdict")
        .ok_or_else(|| refuse(Refusal::Malformed, "the certificate stores no verdict"))?;
    if stored_verdict.canonical() != derived_verdict.canonical() {
        return Err(refuse(
            Refusal::Inconsistent,
            "the stored verdict differs from the re-derived verdict",
        ));
    }
    let stored_class = document
        .get("claim")
        .and_then(|claim| claim.get("class"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| refuse(Refusal::Malformed, "the certificate states no claim class"))?;
    if stored_class != ClaimClass::BitIdentical.as_str() {
        return Err(refuse(
            Refusal::UncertifiedClaim,
            format!(
                "the certificate claims {stored_class}, but its observations support {}",
                ClaimClass::BitIdentical.as_str()
            ),
        ));
    }

    let mut notes = Vec::new();
    notes.push(format!(
        "the integer reduction summed {} elements over {} launches; {} of {} launches diverged",
        golden::REDUCE_N,
        reduction_observed.launch_digests.len(),
        reduction_observed.divergent.numerator(),
        reduction_observed.divergent.denominator()
    ));
    notes.push(format!(
        "the INT8 MMA produced {} int32 values per launch over {} launches; {} of {} launches diverged",
        128,
        mma_observed.launch_digests.len(),
        mma_observed.divergent.numerator(),
        mma_observed.divergent.denominator()
    ));
    notes.push(format!(
        "the float control's two summation orders differ by {} float32 ULPs; the upstream lane's own ULP metric printed {} because it divides by the double-precision spacing",
        golden::FLOAT_ORDER_ULP_FLOAT_GRID,
        golden::FLOAT_ORDER_ULP_RENDERING
    ));
    notes.push(format!(
        "the float control's relative error against the double-precision reference: {} (fixed order) and {} (chunked order), over a reference magnitude of {}",
        relative_error_fixed, relative_error_chunked, scale
    ));
    notes.push(format!(
        "the float control's FP16 MMA agreed bit for bit across accumulation granularities ({} differing results of {} elements), while its largest absolute error against the double reference was {} over a reference scale of {}",
        golden::FLOAT_MMA_ORDER_BITS_DIFFER, 128, golden::FLOAT_MMA_MAX_ABS_ERR, golden::FLOAT_MMA_REFERENCE_SCALE
    ));

    Ok(Derivation {
        device,
        claim_class: ClaimClass::BitIdentical,
        control_class: float_class,
        control_fires: true,
        arms: vec![
            ArmDerivation {
                arm: ARM_REDUCTION.to_string(),
                class: reduction_class,
                launches: reduction_observed.launch_digests.len() as u64,
                records: reduction_observed.records,
                distinct: reduction_observed.distinct,
                divergent: reduction_observed.divergent,
            },
            ArmDerivation {
                arm: ARM_MMA.to_string(),
                class: mma_class,
                launches: mma_observed.launch_digests.len() as u64,
                records: mma_observed.records,
                distinct: mma_observed.distinct,
                divergent: mma_observed.divergent,
            },
            ArmDerivation {
                arm: ARM_FLOAT.to_string(),
                class: float_class,
                launches: float_observed.launch_digests.len() as u64,
                records: float_observed.records,
                distinct: float_observed.distinct,
                divergent: float_observed.divergent,
            },
        ],
        notes,
    })
}
