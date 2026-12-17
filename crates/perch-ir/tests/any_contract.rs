//! The any-contract scope: the admin rule on every contract but the
//! document's recovery contracts.
mod common;

use common::{assert_accepts, assert_rejects, base_doc, REGISTRY};
use perch_ir::{
    canonical_json, from_json, is_account_document, validate, ArgConstraint, ArgPred, AuthRoot,
    CapConstraint, Principals, Scope, ThresholdPrincipals, ValidationError,
};

fn admin_doc() -> perch_ir::PolicyDoc {
    let mut doc = base_doc();
    doc.rules[0].scope = Scope::any_contract();
    doc
}

fn refused(doc: &perch_ir::PolicyDoc) {
    assert_rejects(
        doc,
        &ValidationError::AnyContractNotAdmin {
            rule: doc.rules[0].name.clone(),
        },
    );
}

#[test]
fn an_any_contract_admin_rule_is_an_account_document() {
    let doc = admin_doc();
    assert_accepts(&doc);
    assert!(doc.rules[0].scope.is_admin());
    assert!(is_account_document(&doc));
    let mut grant = base_doc();
    grant.rules[0].scope = Scope::contract(REGISTRY);
    assert!(!is_account_document(&grant));
}

#[test]
fn an_any_contract_rule_must_be_an_admin_rule() {
    let mut doc = admin_doc();
    doc.rules[0].functions = Some(vec!["transfer".into()]);
    refused(&doc);

    let mut doc = admin_doc();
    doc.rules[0].not_after_ledger = Some(100);
    refused(&doc);

    let mut doc = admin_doc();
    doc.rules[0].principals = Principals::Threshold(ThresholdPrincipals {
        signers: vec!["admin".into()],
        m: 1,
    });
    refused(&doc);

    let mut doc = admin_doc();
    doc.rules[0].cap = Some(CapConstraint {
        token: Some(REGISTRY.into()),
        limit: "1".into(),
        period_ledgers: 1,
    });
    refused(&doc);

    let mut doc = admin_doc();
    doc.rules[0].args = Some(vec![ArgConstraint {
        index: 0,
        pred: ArgPred::is_self(),
    }]);
    refused(&doc);

    let mut doc = admin_doc();
    doc.rules[0].auth_root = Some(AuthRoot {
        contract: REGISTRY.into(),
        function: "publish".into(),
    });
    refused(&doc);
}

#[test]
fn the_scope_parses_strictly_and_canonicalizes_to_its_tag() {
    let json = r#"{"rules":[{"name":"admin","principals":{"signers":["admin"],"type":"all"},"scope":{"type":"any-contract"}}],"signers":[{"address":"GALZMP2YGMVP6N57D2E6YVKMK3AONEOSC3F2RAXPOAKRIQVTSHJOOBVH","id":"admin"}],"version":1}"#;
    let doc = from_json(json).unwrap();
    assert_eq!(doc.rules[0].scope, Scope::any_contract());
    assert_eq!(canonical_json(&doc), json);
    let extra = json.replace(
        r#"{"type":"any-contract"}"#,
        r#"{"type":"any-contract","address":"CCA7QAA6OD6LQJTU2MKN6EAS5I52QIFPAYMMQYSU7KHWTGT26AN6N2AL"}"#,
    );
    assert!(from_json(&extra).is_err());
}

#[test]
fn shared_any_contract_canonical_vector() {
    let doc = from_json(include_str!("../../../testdata/any-contract.json")).unwrap();
    validate(&doc).unwrap();
    assert_eq!(
        canonical_json(&doc),
        include_str!("../../../testdata/any-contract.canonical.json").trim_end()
    );
    assert_eq!(
        perch_ir::doc_hash_hex(&doc),
        include_str!("../../../testdata/any-contract.doc-hash").trim_end()
    );
}

#[test]
fn self_admin_documents_keep_their_bytes() {
    // A document without the new scope canonicalizes exactly as before it.
    let doc = from_json(include_str!("../../../testdata/auth-root.json")).unwrap();
    assert_eq!(
        canonical_json(&doc),
        include_str!("../../../testdata/auth-root.canonical.json").trim_end()
    );
}
