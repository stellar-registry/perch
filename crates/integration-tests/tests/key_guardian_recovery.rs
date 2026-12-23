//! Recovery through key guardians, end to end at the account (spec D17, §7,
//! §8): lost-key and compromise recoveries that key guardians authorize,
//! alone or beside address guardians, under `Loss` and `Protected`, and
//! completed through the account's recovery rule.
//!
//! Every account call runs the account's real `__check_auth` with hand-built
//! auth entries (`support/mod.rs`). Key guardians sign with ML-DSA-65 and
//! perch-mldsa-verifier checks them (`support/mldsa.rs`).

mod support;

use perch_account::PerchAccountError;
use perch_recovery::{AttemptState, RecoveryError};
use perch_recovery_interface::credential::{Credential, Replacement, ReplacementSet};
use perch_recovery_interface::RecoveryAction;
use soroban_sdk::{vec, Address, Bytes, BytesN, String};
use support::mldsa::{deploy_verifier, guardians, verifier_name, MlDsaGuardian};
use support::*;

use perch_recovery::EvidenceDomain::{Cancel, Initiate};

fn fingerprint(w: &World, key: &Address) -> BytesN<32> {
    Credential::Delegated(key.clone())
        .fingerprint(&w.env)
        .unwrap()
}

fn state(w: &World, id: u64) -> AttemptState {
    w.ctl().attempt(&w.account, &id).unwrap().state
}

/// The world's recovery member under `profile` with `keys` as key guardians
/// under `verifier`, beside the world's address guardians with
/// `with_address`, otherwise in place of them; quorum 2.
fn recovery(
    w: &World,
    profile: &'static str,
    verifier: &Address,
    keys: &[MlDsaGuardian],
    with_address: bool,
) -> Recovery {
    let mut r = w.recovery(profile, Mode::Guardian);
    if !with_address {
        r.guardians = Some(std::vec![]);
    }
    r.key_guardians = keys
        .iter()
        .map(|k| k.decl(&w.env, &verifier_name(), verifier))
        .collect();
    r.quorum = 2;
    r
}

/// The owner signs `cancel_recovery(id)` through the admin rule.
fn owner_cancels(
    w: &World,
    id: u64,
) -> Result<(), Result<PerchAccountError, soroban_sdk::InvokeError>> {
    let cancel = w.invocation(&w.account, "cancel_recovery", std::vec![w.sc(id)]);
    w.env.set_auths(&[w.owner_entry("admin", cancel)]);
    let out = w.client().try_cancel_recovery(&id);
    w.env.set_auths(&[]);
    out.map(|r| r.unwrap())
}

/// Spec §3.5, §7, §8 through key guardians alone: a thief with the owner
/// key adds a signer, two key guardians authorize a compromise recovery to
/// the published baseline, the account is frozen until it completes, and the
/// completion revokes the stolen and the added keys.
#[test]
fn key_guardians_recover_from_a_compromise() {
    let w = world();
    let verifier = deploy_verifier(&w);
    let keys = guardians();
    let baseline = w.doc(None);
    let mut r = recovery(&w, "protected", &verifier, &keys, false);
    r.baseline = Some(w.doc_hash(&baseline));
    w.enroll(&w.doc(Some(r.clone())));

    let thief = w.new_key();
    let mut stolen = w.doc(Some(r));
    stolen.signers.push(("thief", thief.clone()));
    w.enroll(&stolen);

    w.ctl().publish_baseline(&w.account, &baseline.bytes(&w));
    let new_owner = w.new_key();
    let replacements = w.replacements(&new_owner);
    let id = w.ctl().begin_compromise(&w.account, &replacements);
    let source = w.ctl().baseline(&w.account).unwrap();
    let target = w.target_bytes(RecoveryAction::Compromise, &source, &replacements);

    keys[0]
        .submit(&w, id, Initiate)
        .expect("first key guardian");
    assert!(w.activity(), "collecting attempts freeze nothing");
    keys[2]
        .submit(&w, id, Initiate)
        .expect("second key guardian");
    assert_eq!(state(&w, id), AttemptState::Authorized);
    assert!(!w.activity(), "Protected: frozen once authorized");

    assert!(w.complete(&target).is_err(), "timelock not elapsed");
    w.advance(DELAY);
    w.complete(&target).expect("compromise completion");
    assert_eq!(state(&w, id), AttemptState::Completed);
    assert!(w.client().is_revoked(&fingerprint(&w, &w.owner)));
    assert!(
        w.client().is_revoked(&fingerprint(&w, &thief)),
        "added since the baseline"
    );
    assert!(!w.client().is_revoked(&fingerprint(&w, &w.device)));
    assert!(w.activity_as(&new_owner));
}

/// Address and key guardians fill one quorum under `Loss`, where an
/// authorized attempt freezes nothing and the owner's veto is never capped:
/// the owner vetoes one mixed authorization and the next completes.
#[test]
fn a_mixed_quorum_recovers_a_lost_key_under_loss_unless_the_owner_vetoes() {
    let w = world();
    let verifier = deploy_verifier(&w);
    let keys = guardians();
    w.enroll(&w.doc(Some(recovery(&w, "loss", &verifier, &keys, true))));

    let new_owner = w.new_key();
    let replacements = w.replacements(&new_owner);
    let source = w.client().applied_doc().unwrap();
    let target = w.target_bytes(RecoveryAction::LostKey, &source, &replacements);

    let vetoed = w.ctl().begin_lost_key(&w.account, &replacements);
    w.guardian(0, vetoed, Initiate);
    keys[0].submit(&w, vetoed, Initiate).expect("key guardian");
    assert_eq!(state(&w, vetoed), AttemptState::Authorized);
    assert!(w.activity(), "Loss: an authorized attempt freezes nothing");
    owner_cancels(&w, vetoed).expect("the owner's veto");
    assert_eq!(state(&w, vetoed), AttemptState::Cancelled);
    w.advance(DELAY);
    assert!(
        w.complete(&target).is_err(),
        "a vetoed attempt completes nothing"
    );

    let id = w.ctl().begin_lost_key(&w.account, &replacements);
    keys[1].submit(&w, id, Initiate).expect("key guardian");
    w.guardian(2, id, Initiate);
    assert_eq!(state(&w, id), AttemptState::Authorized);
    w.advance(DELAY);
    w.complete(&target).expect("completion");
    assert!(w.activity_as(&new_owner));
    assert!(!w.activity_as(&w.owner));
    assert!(w.client().is_revoked(&fingerprint(&w, &w.owner)));
}

/// Under `Protected`, a mixed quorum's cancellation lifts the freeze a mixed
/// quorum's authorization set, and the owner alone cannot: the owner key may
/// be the stolen one.
#[test]
fn a_mixed_quorum_cancels_under_protected() {
    let w = world();
    let verifier = deploy_verifier(&w);
    let keys = guardians();
    w.enroll(&w.doc(Some(recovery(&w, "protected", &verifier, &keys, true))));

    let replacements = w.replacements(&w.new_key());
    let id = w.ctl().begin_lost_key(&w.account, &replacements);
    keys[2].submit(&w, id, Initiate).expect("key guardian");
    w.guardian(1, id, Initiate);
    assert!(!w.activity(), "Protected: frozen once authorized");
    assert!(
        owner_cancels(&w, id).is_err(),
        "the owner alone, while frozen"
    );

    w.guardian(0, id, Cancel);
    assert!(
        w.ctl().attempt_live(&w.account, &id),
        "one short of the quorum"
    );
    keys[0]
        .submit(&w, id, Cancel)
        .expect("key guardian cancels");
    assert_eq!(state(&w, id), AttemptState::Cancelled);
    assert!(w.activity(), "the freeze is lifted");
}

/// A key guardian's key is never a signer's key (D17), and a recovery
/// target is re-validated like any document (§7.3): a replacement that
/// would give a signer slot a key guardian's key is refused when the
/// attempt opens. The same slot takes any other key.
#[test]
fn a_replacement_cannot_take_a_key_guardians_key() {
    let w = world();
    let verifier = deploy_verifier(&w);
    let keys = guardians();
    let mut r = recovery(&w, "loss", &verifier, &keys, false);
    r.replaceable = std::vec!["owner", "pq"];
    let doc = w.doc(Some(r)).json(&w);
    let pq_key = MlDsaGuardian::new(9);
    let decl = pq_key.decl(&w.env, &verifier_name(), &verifier);
    let signer = std::format!(
        r#"{{"id":"pq","verifier":"{}","verifier-name":"{}","key":"{}"}}"#,
        strkey(&verifier),
        decl.name,
        hex::encode(decl.key)
    );
    let doc = doc.replacen(
        r#""signers":["#,
        &std::format!(r#""signers":[{signer},"#),
        1,
    );
    w.apply_bytes(&Bytes::from_slice(&w.env, doc.as_bytes()), 0)
        .expect("an external ML-DSA signer beside three key guardians");

    let replace_pq = |key: &MlDsaGuardian| ReplacementSet {
        signers: vec![
            &w.env,
            Replacement {
                signer_id: String::from_str(&w.env, "pq"),
                credential: Credential::External(verifier.clone(), key.key(&w.env).into()),
            },
        ],
    };
    assert_eq!(
        w.ctl()
            .try_begin_lost_key(&w.account, &replace_pq(&keys[1])),
        Err(Ok(RecoveryError::InvalidReplacements))
    );
    let id = w
        .ctl()
        .begin_lost_key(&w.account, &replace_pq(&MlDsaGuardian::new(10)));
    assert_eq!(state(&w, id), AttemptState::Collecting);
}
