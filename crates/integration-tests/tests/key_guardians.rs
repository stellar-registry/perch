//! Key guardians (spec D17) through the doc compiler: a key guardian's
//! `verifier-name` is resolved in `perch/verifiers` like a named external
//! signer's, its key must already be the verifier's canonical form, it is
//! never also a signer of the same document, and it is bound by
//! `config_hash`. This controller collects no key-guardian evidence yet, so
//! it refuses a configuration that has any (`InvalidConfiguration`).

mod support;

use ed25519_dalek::SigningKey;
use perch_account::PerchAccountError;
use perch_doc_compiler::{CompiledKeyGuardian, CompiledRecoveryMode, DocCompilerError};
use perch_ed25519_verifier::PerchEd25519Verifier;
use perch_recovery::RecoveryError;
use perch_testkit::verifiers;
use sha2::{Digest, Sha256};
use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env, Vec};
use std::collections::BTreeSet;
use std::format;
use std::string::{String, ToString};
use support::*;

const ED: &str = "perch-ed25519-verifier@1.0.0";

/// `perch_recovery_interface::config::CONFIG_DOMAIN`, restated from the spec
/// (§3.2) so the expected hash does not depend on it.
const CONFIG_DOMAIN: &[u8] = b"perch/recovery/config";

/// A verifier whose canonical form of a key clears its last byte: a key
/// ending in anything but `0x00` is not canonical.
#[contract]
struct ClearingVerifier;

#[contractimpl]
impl ClearingVerifier {
    pub fn batch_canonicalize_key(e: Env, keys: Vec<BytesN<32>>) -> Vec<Bytes> {
        let mut out = Vec::new(&e);
        for key in keys.iter() {
            let mut raw = key.to_array();
            raw[31] = 0;
            out.push_back(Bytes::from_array(&e, &raw));
        }
        out
    }
}

/// A contract with no key canonicalization at all.
#[contract]
struct NotAVerifier;

#[contractimpl]
impl NotAVerifier {
    pub fn ping(_e: Env) {}
}

/// An ed25519 public key: a key the ed25519 verifier holds canonical.
fn ed_key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

/// A key guardian's document spelling.
fn key_guardian(name: &str, verifier: &soroban_sdk::Address, key: &[u8; 32]) -> String {
    format!(
        r#"{{"verifier-name":"{name}","verifier":"{}","key":"{}"}}"#,
        strkey(verifier),
        hex::encode(key)
    )
}

/// The world's default document with `recovery`, its mode carrying
/// `key_guardians` beside (or, with `guardians: Some(vec![])`, instead of)
/// the address guardians.
fn doc_with(w: &World, mut r: Recovery, key_guardians: &[String]) -> String {
    let address_guardians = r.guardians.clone().unwrap_or_else(|| w.guardians.clone());
    r.guardians = Some(address_guardians.clone());
    let mut json = w.doc(Some(r)).json(w);
    if address_guardians.is_empty() {
        json = json.replacen(r#""guardians":[],"#, "", 1);
    }
    if !key_guardians.is_empty() {
        json = json.replacen(
            r#"{"type":"guardian-only","#,
            &format!(
                r#"{{"type":"guardian-only","key-guardians":[{}],"#,
                key_guardians.join(",")
            ),
            1,
        );
    }
    json
}

fn compile(w: &World, json: &str) -> Result<perch_doc_compiler::CompiledDoc, DocCompilerError> {
    match w
        .compiler()
        .try_compile_doc(&Bytes::from_slice(&w.env, json.as_bytes()))
    {
        Ok(Ok(c)) => Ok(c),
        Err(Ok(e)) => Err(e),
        other => panic!("compile_doc: {other:?}"),
    }
}

fn config_hash(text: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CONFIG_DOMAIN);
    h.update(text.as_bytes());
    h.finalize().into()
}

#[test]
fn a_key_guardian_compiles_to_its_verifier_and_key() {
    let w = world();
    let ed = verifiers::deploy_named(&w.env, PerchEd25519Verifier, ED);
    let key = ed_key(7);
    let mut r = w.recovery("loss", Mode::Guardian);
    r.quorum = 2;
    let json = doc_with(&w, r, &[key_guardian(ED, &ed, &key)]);

    let c = compile(&w, &json).unwrap();
    let rec = c.recovery.get(0).unwrap();
    let CompiledRecoveryMode::GuardianOnly(set) = rec.mode;
    assert_eq!(
        set.keys,
        soroban_sdk::vec![
            &w.env,
            CompiledKeyGuardian {
                verifier: ed.clone(),
                key: BytesN::from_array(&w.env, &key),
            }
        ]
    );
    assert_eq!(set.guardians.len(), 3);
    assert_eq!(set.quorum, 2);

    // The configuration identity covers the key guardian, spelled as the
    // canonical form (RFC 8785 member order) gives it.
    let guardians: std::vec::Vec<String> = w
        .guardians
        .iter()
        .map(|g| format!(r#""{}""#, strkey(g)))
        .collect();
    let text = format!(
        r#"{{"controller":"{}","delay-ledgers":{DELAY},"expiry-ledgers":{EXPIRY},"max-cancels":3,"mode":{{"guardians":[{}],"key-guardians":[{{"key":"{}","verifier":"{}","verifier-name":"{ED}"}}],"quorum":2,"type":"guardian-only"}},"profile":"loss","replaceable":["owner"]}}"#,
        strkey(&w.controller),
        guardians.join(","),
        hex::encode(key),
        strkey(&ed),
    );
    assert_eq!(rec.config_hash.to_array(), config_hash(&text));

    // Key guardians alone are a guardian set.
    let mut r = w.recovery("protected", Mode::Guardian);
    r.guardians = Some(std::vec![]);
    r.quorum = 1;
    let c = compile(&w, &doc_with(&w, r, &[key_guardian(ED, &ed, &key)])).unwrap();
    let CompiledRecoveryMode::GuardianOnly(set) = c.recovery.get(0).unwrap().mode;
    assert!(set.guardians.is_empty());
    assert_eq!(set.keys.len(), 1);
}

#[test]
fn a_key_guardian_names_its_verifier_in_perch_verifiers() {
    let w = world();
    let ed = verifiers::deploy_named(&w.env, PerchEd25519Verifier, ED);
    let other = verifiers::deploy_named(&w.env, ClearingVerifier, "clearing-verifier@1.0.0");
    let key = ed_key(7);
    let doc = |name: &str, verifier: &soroban_sdk::Address| {
        doc_with(
            &w,
            w.recovery("loss", Mode::Guardian),
            &[key_guardian(name, verifier, &key)],
        )
    };
    assert!(compile(&w, &doc(ED, &ed)).is_ok());
    for (name, verifier) in [
        // A version nobody published.
        ("perch-ed25519-verifier@1.0.1", &ed),
        // A name nobody published.
        ("nobody-verifier@1.0.0", &ed),
        // A published name that is another verifier's.
        ("clearing-verifier@1.0.0", &ed),
        (ED, &other),
    ] {
        assert_eq!(
            compile(&w, &doc(name, verifier)).err(),
            Some(DocCompilerError::DocInvalid),
            "{name}"
        );
    }
    // A key guardian without a name is not a key guardian.
    let unnamed = doc(ED, &ed).replacen(&format!(r#""verifier-name":"{ED}","#), "", 1);
    assert_eq!(
        compile(&w, &unnamed).err(),
        Some(DocCompilerError::DocParse)
    );
}

#[test]
fn a_key_guardian_key_must_be_its_verifiers_canonical_form() {
    let w = world();
    let clearing = verifiers::deploy_named(&w.env, ClearingVerifier, "clearing-verifier@1.0.0");
    let none = verifiers::deploy_named(&w.env, NotAVerifier, "not-a-verifier@1.0.0");
    let doc = |name: &str, verifier: &soroban_sdk::Address, key: [u8; 32]| {
        doc_with(
            &w,
            w.recovery("loss", Mode::Guardian),
            &[key_guardian(name, verifier, &key)],
        )
    };
    let mut canonical = [5u8; 32];
    canonical[31] = 0;
    assert!(compile(&w, &doc("clearing-verifier@1.0.0", &clearing, canonical)).is_ok());
    assert_eq!(
        compile(&w, &doc("clearing-verifier@1.0.0", &clearing, [5u8; 32])).err(),
        Some(DocCompilerError::KeyNotCanonicalizable)
    );
    assert_eq!(
        compile(&w, &doc("not-a-verifier@1.0.0", &none, canonical)).err(),
        Some(DocCompilerError::KeyNotCanonicalizable)
    );
}

#[test]
fn a_key_is_one_guardian_and_never_a_signer_of_the_same_document() {
    let w = world();
    let ed = verifiers::deploy_named(&w.env, PerchEd25519Verifier, ED);
    let key = ed_key(7);
    let guardian = key_guardian(ED, &ed, &key);

    let twice = doc_with(
        &w,
        w.recovery("loss", Mode::Guardian),
        &[guardian.clone(), guardian.clone()],
    );
    assert_eq!(
        compile(&w, &twice).err(),
        Some(DocCompilerError::DocInvalid)
    );

    // The same credential as an external signer of the document.
    let doc = doc_with(&w, w.recovery("loss", Mode::Guardian), &[guardian]);
    let signer = format!(
        r#"{{"id":"backup","verifier":"{}","verifier-name":"{ED}","key":"{}"}}"#,
        strkey(&ed),
        hex::encode(key)
    );
    let as_signer = doc.replacen(r#""signers":["#, &format!(r#""signers":[{signer},"#), 1);
    assert_eq!(
        compile(&w, &as_signer).err(),
        Some(DocCompilerError::DocInvalid)
    );
    // Another key as that signer is fine.
    let other = as_signer.replacen(&hex::encode(key), &hex::encode(ed_key(8)), 1);
    assert!(compile(&w, &other).is_ok(), "{other}");
}

#[test]
fn the_quorum_counts_address_and_key_guardians_together() {
    let w = world();
    let ed = verifiers::deploy_named(&w.env, PerchEd25519Verifier, ED);
    let keys = [
        key_guardian(ED, &ed, &ed_key(1)),
        key_guardian(ED, &ed, &ed_key(2)),
    ];
    for (quorum, ok) in [(5, true), (6, false)] {
        let mut r = w.recovery("loss", Mode::Guardian);
        r.quorum = quorum;
        assert_eq!(
            compile(&w, &doc_with(&w, r, &keys)).is_ok(),
            ok,
            "quorum {quorum} of 3 address and 2 key guardians"
        );
    }
}

/// Every key-guardian field is configuration text: changing any of them
/// changes `config_hash`, to the domain-separated hash of the new text.
#[test]
fn every_key_guardian_field_is_bound_by_the_configuration_hash() {
    let w = world();
    let ed = verifiers::deploy_named(&w.env, PerchEd25519Verifier, ED);
    // The same verifier, also published as a later version.
    verifiers::name(&w.env, "perch-ed25519-verifier@1.0.1", &ed);
    let other = verifiers::deploy_named(&w.env, ClearingVerifier, "clearing-verifier@1.0.0");
    let mut cleared = ed_key(7);
    cleared[31] = 0;

    let base = [key_guardian(ED, &ed, &ed_key(7))];
    let cases: [(&str, std::vec::Vec<String>); 5] = [
        ("the key guardian", base.to_vec()),
        ("its key", std::vec![key_guardian(ED, &ed, &ed_key(8))]),
        (
            "its verifier-name",
            std::vec![key_guardian(
                "perch-ed25519-verifier@1.0.1",
                &ed,
                &ed_key(7)
            )],
        ),
        (
            "its verifier",
            std::vec![key_guardian("clearing-verifier@1.0.0", &other, &cleared)],
        ),
        (
            "a second key guardian",
            std::vec![base[0].clone(), key_guardian(ED, &ed, &ed_key(9))],
        ),
    ];
    let mut seen = BTreeSet::new();
    let without = compile(&w, &doc_with(&w, w.recovery("loss", Mode::Guardian), &[])).unwrap();
    seen.insert(without.recovery.get(0).unwrap().config_hash.to_array());
    for (label, keys) in cases {
        let json = doc_with(&w, w.recovery("loss", Mode::Guardian), &keys);
        let c = compile(&w, &json).unwrap();
        let recovery = perch_ir::from_json(&json).unwrap().recovery.unwrap();
        let hash = c.recovery.get(0).unwrap().config_hash.to_array();
        assert_eq!(
            hash,
            config_hash(&perch_ir::recovery_canonical_json(&recovery)),
            "{label}"
        );
        assert!(seen.insert(hash), "{label}: config_hash did not change");
    }
}

#[test]
fn this_controller_refuses_a_configuration_with_key_guardians() {
    let w = world();
    let ed = verifiers::deploy_named(&w.env, PerchEd25519Verifier, ED);
    let with_key = doc_with(
        &w,
        w.recovery("loss", Mode::Guardian),
        &[key_guardian(ED, &ed, &ed_key(7))],
    );
    assert!(compile(&w, &with_key).is_ok());
    assert_eq!(
        err(w.apply_bytes(&w.json(with_key.to_string()), 0)),
        PerchAccountError::Recovery(RecoveryError::InvalidConfiguration)
    );
    // The same configuration without the key guardian enrolls.
    let without = doc_with(&w, w.recovery("loss", Mode::Guardian), &[]);
    assert!(w.apply_bytes(&w.json(without), 0).is_ok());
}
