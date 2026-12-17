//! The any-contract admin rule through `compose`, `verify` and `apply`'s
//! admin lookup, against an account whose constructor installed it (rule 0,
//! OZ `Default`). The account's views are read from a unit `Env` as the
//! ScVals an RPC simulation returns.

use perch_deploy::apply::admin_of;
use perch_deploy::compose::{compose, ContextTypeJson};
use perch_deploy::tx::ReadOutcome;
use perch_deploy::verify::{configuration_of, reconcile, Reads, Row};
use perch_testkit::delta::strkey;
use perch_testkit::{Bootstrap, World, FIXTURE_NETWORK, FIXTURE_REGISTRY, FIXTURE_VERIFIER_NAMES};
use soroban_sdk::xdr::ToXdr;
use soroban_sdk::{Bytes, Env};
use stellar_xdr::{Limits, ReadXdr, ScVal};

const ADMIN_KEY: [u8; 32] = [9; 32];
const DUMMY: &str = "CCA7QAA6OD6LQJTU2MKN6EAS5I52QIFPAYMMQYSU7KHWTGT26AN6N2AL";

fn testdata(file: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn world() -> World {
    Bootstrap::native()
        .network(FIXTURE_NETWORK)
        .admin_ed25519(ADMIN_KEY)
        .build()
}

/// `testdata/any-contract.json` as an account document can hold it: its
/// admin signer's verifier named, at this world's stand-in for it.
fn document(w: &World) -> String {
    let mut doc: serde_json::Value = serde_json::from_str(&testdata("any-contract.json")).unwrap();
    let admin = &mut doc["signers"][0];
    admin["verifier"] = strkey(&w.fixture_verifiers[0]).into();
    admin["verifier-name"] = FIXTURE_VERIFIER_NAMES[0].into();
    doc.to_string()
}

fn scval(env: &Env, v: impl ToXdr) -> ScVal {
    let bytes: Vec<u8> = v.to_xdr(env).iter().collect();
    ScVal::from_xdr(bytes, Limits::none()).unwrap()
}

/// What `verify` reads from the account.
fn reads(w: &World) -> Reads {
    let account = w.account_client();
    let (_, rules) = configuration_of(scval(&w.env, account.configuration())).unwrap();
    let ScVal::Vec(Some(stored)) = scval(&w.env, account.rule_set()) else {
        panic!("rule_set is a vec");
    };
    Reads {
        rules,
        applied_doc_hash: ReadOutcome::Value(scval(&w.env, account.applied_doc_hash())),
        stored: Some((
            stored.to_vec(),
            ReadOutcome::Value(scval(&w.env, account.rule_signers())),
        )),
    }
}

fn admin_row(rows: &[Row]) -> &Row {
    rows.iter()
        .find(|r| r.name == "admin" && r.check == "context+name")
        .expect("the admin rule's row")
}

#[test]
fn compose_names_the_default_context_of_an_any_contract_admin_rule() {
    let out = compose(&Env::default(), &testdata("any-contract.json"), DUMMY).unwrap();
    assert_eq!(out.doc_hash, testdata("any-contract.doc-hash").trim_end());

    let admin = out.genesis_rule.as_ref().expect("the admin rule");
    assert_eq!(admin.name, "admin");
    assert_eq!(admin.expected_rule_id, 0);
    assert_eq!(admin.context_type, ContextTypeJson::Default);
    assert_eq!(out.apply.len(), 1);
    assert_eq!(
        out.apply[0].context_type,
        ContextTypeJson::CallContract(FIXTURE_REGISTRY.to_string())
    );

    // The written form: a contract-scoped rule's is unchanged, and the
    // output reads back.
    let json = serde_json::to_value(&out).unwrap();
    assert_eq!(json["genesis_rule"]["context_type"], "default");
    assert_eq!(
        json["apply"][0]["context_type"],
        serde_json::json!({ "call_contract": FIXTURE_REGISTRY })
    );
    let back: perch_deploy::compose::ComposeOutput = serde_json::from_value(json).unwrap();
    assert_eq!(
        back.genesis_rule.unwrap().context_type,
        ContextTypeJson::Default
    );
}

#[test]
fn apply_finds_the_admin_rule_the_constructor_installed() {
    let w = world();
    let account = strkey(&w.account);
    let rules = reads(&w).rules;

    let (id, verifier) = admin_of(&rules, &account, &ADMIN_KEY).unwrap();
    assert_eq!(id, 0);
    assert_eq!(verifier, strkey(&w.verifier));

    assert!(admin_of(&rules, &account, &[1; 32]).is_err());
}

#[test]
fn verify_accepts_the_document_and_applying_it_keeps_rule_0() {
    let w = world();
    let account = strkey(&w.account);
    let doc = document(&w);
    let mut out = compose(&Env::default(), &doc, &account).unwrap();

    // Before the apply the account holds the constructor's rule alone.
    let before = reconcile(&out, &reads(&w)).unwrap();
    assert_eq!(admin_row(&before).rule_id, Some(0));
    assert!(before.iter().any(|r| r.mismatch.is_some()));

    w.account_client()
        .apply_doc(&Bytes::from_slice(&w.env, doc.as_bytes()), &0, &None);

    let after = reads(&w);
    assert_eq!(after.rules.len(), 2);
    let rows = reconcile(&out, &after).unwrap();
    for row in &rows {
        assert_eq!(row.mismatch, None, "{} {}", row.name, row.check);
    }
    // The constructor's rule, not one added in its place.
    assert_eq!(admin_row(&rows).rule_id, Some(0));

    // An expectation of the self-admin rule does not describe this account.
    out.genesis_rule.as_mut().unwrap().context_type = ContextTypeJson::CallContract(account);
    let rows = reconcile(&out, &after).unwrap();
    assert_eq!(
        admin_row(&rows).mismatch.as_deref(),
        Some("context_type mismatch")
    );
}
