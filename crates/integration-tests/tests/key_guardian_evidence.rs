//! Key guardians' evidence at the recovery controller (spec D17, T2k): an
//! ML-DSA-65 key guardian signs the statement digest, anyone submits the
//! signature, and it counts toward the same quorum as address guardians once
//! the key guardian's verifier accepts it.
//!
//! The verifier is perch-mldsa-verifier 0.1.1 as released, which verifies in
//! guest wasm; the crate's own source verifies with the protocol-30 host
//! function, which this workspace's protocol-29 test host cannot run (see
//! `mldsa_signer.rs`). Its key commitment, signature encoding and context are
//! the same. The account, compiler and controller are the real contracts, and
//! address guardians authorize through enforcing auth (`support/mod.rs`).

mod support;

use perch_account::PerchAccountError;
use perch_recovery::{
    AttemptState, EvidenceDomain, KeyApproval, PerchRecovery, PerchRecoveryClient, RecoveryError,
    SyncOutcome,
};
use perch_recovery_interface::config::{
    CompiledGuardianSet, CompiledKeyGuardian, CompiledRecoveryConfig, CompiledRecoveryMode,
    RecoveryProfile,
};
use perch_recovery_interface::{ConfigChange, RecoveryAction, StatementSubject};
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{vec, Address, Bytes, BytesN, Env, InvokeError, String};
use support::mldsa::{sig_data, MlDsaGuardian as Guardian, VERIFIER};
use support::*;

use EvidenceDomain::{Cancel, Initiate};

struct Setup {
    w: World,
    keys: [Guardian; 3],
}

/// The world, enrolled under `profile` with three ML-DSA key guardians
/// beside the world's three address guardians (or, without
/// `address_guardians`, instead of them), at `quorum`.
fn setup(profile: &'static str, address_guardians: bool, quorum: u32) -> Setup {
    let w = world();
    let verifier = perch_testkit::verifiers::deploy_wasm_named(
        &w.env,
        VERIFIER,
        &std::format!(
            "{}@{}",
            support::mldsa::VERIFIER_PACKAGE,
            support::mldsa::VERIFIER_VERSION
        ),
    );
    let keys = [Guardian::new(1), Guardian::new(2), Guardian::new(3)];
    let mut r = w.recovery(profile, Mode::Guardian);
    if !address_guardians {
        r.guardians = Some(std::vec![]);
    }
    r.key_guardians = keys.iter().map(|k| k.decl(&w.env, &verifier)).collect();
    r.quorum = quorum;
    w.enroll(&w.doc(Some(r)));
    Setup { w, keys }
}

type Refusal = Result<(), Result<RecoveryError, InvokeError>>;

/// Submit `sig_data` as `key`'s evidence on an attempt's statement.
fn submit_raw(
    w: &World,
    key: &BytesN<32>,
    sig_data: &Bytes,
    attempt: u64,
    domain: EvidenceDomain,
) -> Refusal {
    w.ctl()
        .try_submit_key_guardian(&w.account, &attempt, &domain, key, sig_data)
        .map(|r| r.unwrap())
}

/// `g` signs the attempt's statement in `domain`, and anyone submits it.
fn submit(w: &World, g: &Guardian, attempt: u64, domain: EvidenceDomain) -> Refusal {
    let digest = w.digest(&w.statement(attempt, domain));
    submit_raw(
        w,
        &g.key(&w.env),
        &g.sign(&w.env, &digest, 0),
        attempt,
        domain,
    )
}

/// `g` signs a change statement, and anyone submits it.
fn approve(w: &World, g: &Guardian, subject: &StatementSubject, valid_until: u32) -> Refusal {
    let statement = w.ctl().change_statement(&w.account, subject, &valid_until);
    let sig = g.sign(&w.env, &w.digest(&statement), 0);
    w.ctl()
        .try_approve_change_key(&w.account, subject, &valid_until, &g.key(&w.env), &sig)
        .map(|r| r.unwrap())
}

/// Open a lost-key attempt replacing `owner`. Returns the attempt id, the
/// new owner key, and the target bytes a completer submits.
fn open_lost_key(w: &World) -> (u64, Address, Bytes) {
    let new_owner = w.new_key();
    let replacements = w.replacements(&new_owner);
    let source = w.client().applied_doc().unwrap();
    let id = w.ctl().begin_lost_key(&w.account, &replacements);
    let target = w.target_bytes(RecoveryAction::LostKey, &source, &replacements);
    (id, new_owner, target)
}

fn state(w: &World, id: u64) -> AttemptState {
    w.ctl().attempt(&w.account, &id).unwrap().state
}

#[test]
fn key_guardians_alone_recover_a_lost_key() {
    let Setup { w, keys } = setup("loss", false, 2);
    let set = w.ctl().config(&w.account).unwrap().guardians().clone();
    assert!(set.guardians.is_empty());
    assert_eq!(set.keys.len(), 3);
    assert_eq!(
        set.key_guardian(&keys[0].key(&w.env)).unwrap().key,
        keys[0].key(&w.env)
    );

    let (id, new_owner, target) = open_lost_key(&w);
    submit(&w, &keys[0], id, Initiate).expect("first key guardian");
    let attempt = w.ctl().attempt(&w.account, &id).unwrap();
    assert_eq!(attempt.state, AttemptState::Collecting);
    assert_eq!(
        attempt.keys,
        vec![
            &w.env,
            KeyApproval {
                domain: Initiate,
                key: keys[0].key(&w.env),
            }
        ]
    );
    // A key counts once, whatever its signature bytes: a fresh randomized
    // signature by the same key is refused.
    let digest = w.digest(&w.statement(id, Initiate));
    let again = keys[0].sign(&w.env, &digest, 7);
    assert_ne!(again, keys[0].sign(&w.env, &digest, 0));
    assert_eq!(
        submit_raw(&w, &keys[0].key(&w.env), &again, id, Initiate),
        Err(Ok(RecoveryError::AlreadyCounted))
    );

    submit(&w, &keys[1], id, Initiate).expect("second key guardian");
    let attempt = w.ctl().attempt(&w.account, &id).unwrap();
    assert_eq!(attempt.state, AttemptState::Authorized);
    assert_eq!(attempt.executable_after, w.ledger() + DELAY);
    assert_eq!(
        submit(&w, &keys[2], id, Initiate),
        Err(Ok(RecoveryError::AttemptNotCollecting))
    );

    assert!(w.complete(&target).is_err(), "timelock not elapsed");
    w.advance(DELAY);
    w.complete(&target).expect("completion");
    assert_eq!(state(&w, id), AttemptState::Completed);
    assert!(w.activity_as(&new_owner));
    assert!(!w.activity_as(&w.owner));
    // A completed attempt takes no more evidence.
    assert_eq!(
        submit_raw(&w, &keys[2].key(&w.env), &again, id, Cancel),
        Err(Ok(RecoveryError::AttemptNotLive))
    );
}

#[test]
fn address_and_key_guardians_fill_one_quorum() {
    let Setup { w, keys } = setup("protected", true, 2);

    let (id, _, _) = open_lost_key(&w);
    w.guardian(0, id, Initiate);
    assert_eq!(state(&w, id), AttemptState::Collecting);
    submit(&w, &keys[0], id, Initiate).expect("key guardian");
    assert_eq!(state(&w, id), AttemptState::Authorized);
    assert!(w.client().recovery_gate().is_some(), "Protected freezes");

    // Cancellation is its own domain: a key that approved the attempt may
    // also approve its cancellation, and counts once there.
    submit(&w, &keys[0], id, Cancel).expect("cancel by key");
    assert_eq!(
        submit(&w, &keys[0], id, Cancel),
        Err(Ok(RecoveryError::AlreadyCounted))
    );
    assert_eq!(state(&w, id), AttemptState::Authorized);
    w.guardian(1, id, Cancel);
    assert_eq!(state(&w, id), AttemptState::Cancelled);
    assert_eq!(w.client().recovery_gate(), None);

    // Two key guardians alone fill the same quorum.
    let (id, _, _) = open_lost_key(&w);
    submit(&w, &keys[1], id, Initiate).unwrap();
    submit(&w, &keys[2], id, Initiate).unwrap();
    assert_eq!(state(&w, id), AttemptState::Authorized);
}

#[test]
fn key_guardian_evidence_counts_only_when_its_verifier_accepts_it() {
    let Setup { w, keys } = setup("loss", false, 2);
    let (id, _, _) = open_lost_key(&w);
    let (other_id, _, _) = open_lost_key(&w);
    let key = keys[0].key(&w.env);
    let digest = w.digest(&w.statement(id, Initiate));

    // A key no configuration names, with its own valid signature.
    let stranger = Guardian::new(9);
    assert_eq!(
        submit(&w, &stranger, id, Initiate),
        Err(Ok(RecoveryError::NotAGuardian))
    );

    let rejected = |sig: &Bytes, label: &str| {
        assert_eq!(
            submit_raw(&w, &key, sig, id, Initiate),
            Err(Ok(RecoveryError::KeyEvidenceRejected)),
            "{label}"
        );
    };
    // Another key's signature: its public key does not hash to `key`.
    rejected(&keys[1].sign(&w.env, &digest, 0), "another key guardian's");
    // The key's signature over another statement: the attempt's cancel
    // statement, and another attempt's initiation.
    let cancel = w.digest(&w.statement(id, Cancel));
    rejected(
        &keys[0].sign(&w.env, &cancel, 0),
        "over the cancel statement",
    );
    let other = w.digest(&w.statement(other_id, Initiate));
    rejected(&keys[0].sign(&w.env, &other, 0), "over another attempt");
    // A tampered signature, and signature data that does not decode.
    let mut signature = keys[0].signature(&digest, 0);
    signature[100] ^= 1;
    rejected(
        &sig_data(&w.env, &keys[0].public_key, &signature),
        "tampered",
    );
    rejected(&Bytes::from_array(&w.env, &[0; 8]), "not signature data");

    // A refusal records nothing: the key's valid signature still counts.
    submit(&w, &keys[0], id, Initiate).expect("the valid signature");
    assert_eq!(state(&w, id), AttemptState::Collecting);
    assert_eq!(
        w.ctl().attempt(&w.account, &id).unwrap().keys.len(),
        1,
        "only the accepted signature"
    );
}

#[test]
fn key_guardian_evidence_needs_a_live_attempt_at_an_enrolled_account() {
    let Setup { w, keys } = setup("loss", false, 2);
    let (id, _, _) = open_lost_key(&w);
    let sig = keys[0].sign(&w.env, &w.digest(&w.statement(id, Initiate)), 0);
    let key = keys[0].key(&w.env);

    assert_eq!(
        submit_raw(&w, &key, &sig, id + 10, Initiate),
        Err(Ok(RecoveryError::NoSuchAttempt))
    );
    let elsewhere = w.new_key();
    assert_eq!(
        w.ctl()
            .try_submit_key_guardian(&elsewhere, &id, &Initiate, &key, &sig)
            .map(|r| r.unwrap()),
        Err(Ok(RecoveryError::NotEnrolled))
    );
    // Past its evidence deadline the attempt is dead.
    let deadline = w.ctl().attempt(&w.account, &id).unwrap().evidence_deadline;
    w.advance(deadline - w.ledger() + 1);
    assert_eq!(
        submit_raw(&w, &key, &sig, id, Initiate),
        Err(Ok(RecoveryError::AttemptNotLive))
    );
}

#[test]
fn key_guardians_approve_a_protected_reconfiguration() {
    let Setup { w, keys } = setup("protected", true, 2);
    let mut quorum_one = w.recovery("protected", Mode::Guardian);
    quorum_one.quorum = 1;
    let next = w.doc(Some(quorum_one));
    let change = StatementSubject::Reconfigure(ConfigChange::Set(w.config_hash(&next)));
    let until = w.ledger() + 50;

    approve(&w, &keys[0], &change, until).expect("key guardian approval");
    assert_eq!(
        approve(&w, &keys[0], &change, until),
        Err(Ok(RecoveryError::AlreadyCounted))
    );
    assert_eq!(
        err(w.apply(&next, until)),
        PerchAccountError::Recovery(RecoveryError::ConditionNotMet),
        "1 of 2"
    );
    // The approval binds its freshness bound: another bound is another
    // statement, which the key did not sign.
    let statement = w.ctl().change_statement(&w.account, &change, &until);
    let sig = keys[1].sign(&w.env, &w.digest(&statement), 0);
    assert_eq!(
        w.ctl()
            .try_approve_change_key(
                &w.account,
                &change,
                &(until + 1),
                &keys[1].key(&w.env),
                &sig
            )
            .map(|r| r.unwrap()),
        Err(Ok(RecoveryError::KeyEvidenceRejected))
    );
    assert_eq!(
        approve(&w, &Guardian::new(9), &change, until),
        Err(Ok(RecoveryError::NotAGuardian))
    );
    assert_eq!(
        approve(&w, &keys[1], &change, w.ledger() + EXPIRY + 1),
        Err(Ok(RecoveryError::EvidenceExpired))
    );
    // An attempt subject is not a change subject, even signed.
    let attempt = w.statement(open_lost_key(&w).0, Initiate);
    let sig = keys[1].sign(&w.env, &w.digest(&attempt), 0);
    assert_eq!(
        w.ctl()
            .try_approve_change_key(
                &w.account,
                &attempt.subject,
                &(w.ledger() + 1),
                &keys[1].key(&w.env),
                &sig
            )
            .map(|r| r.unwrap()),
        Err(Ok(RecoveryError::InvalidStatement))
    );

    // An address guardian completes the quorum the key guardian started.
    w.approve_change(0, &change, until);
    let evidence = w.ctl().change_evidence(&w.account, &w.digest(&statement));
    assert_eq!(evidence.keys, vec![&w.env, keys[0].key(&w.env)]);
    assert_eq!(evidence.guardians.len(), 1);
    w.apply(&next, until).expect("approved reconfiguration");
    let set = w.ctl().config(&w.account).unwrap().guardians().clone();
    assert!(set.keys.is_empty(), "the new configuration has none");
}

#[test]
fn key_guardians_approve_nothing_while_an_attempt_is_authorized() {
    let Setup { w, keys } = setup("protected", false, 2);
    let (id, _, _) = open_lost_key(&w);
    submit(&w, &keys[0], id, Initiate).unwrap();
    submit(&w, &keys[1], id, Initiate).unwrap();
    assert_eq!(state(&w, id), AttemptState::Authorized);

    let change = StatementSubject::Reconfigure(ConfigChange::Remove);
    assert_eq!(
        approve(&w, &keys[2], &change, w.ledger() + 10),
        Err(Ok(RecoveryError::AttemptAuthorized))
    );
}

/// The controller re-checks a configuration's key guardians, as it does its
/// quorum, because any contract can call `rcv_sync` for itself with a
/// configuration no compiler produced: keys must be distinct, and the quorum
/// counts address and key guardians together.
#[test]
fn the_controller_checks_key_guardians_in_any_configuration() {
    let env = Env::default();
    env.mock_all_auths();
    let controller = env.register(PerchRecovery, ());
    let ctl = PerchRecoveryClient::new(&env, &controller);
    let verifier = Address::generate(&env);
    let key = |b: u8| CompiledKeyGuardian {
        verifier: verifier.clone(),
        key: BytesN::from_array(&env, &[b; 32]),
    };
    let config = |keys: soroban_sdk::Vec<CompiledKeyGuardian>, quorum: u32| {
        vec![
            &env,
            CompiledRecoveryConfig {
                config_hash: BytesN::from_array(&env, &[7; 32]),
                profile: RecoveryProfile::Loss,
                mode: CompiledRecoveryMode::GuardianOnly(CompiledGuardianSet {
                    guardians: vec![&env, Address::generate(&env)],
                    keys,
                    quorum,
                }),
                controller: controller.clone(),
                baseline: None,
                replaceable: vec![&env, String::from_str(&env, "owner")],
                delay_ledgers: DELAY,
                expiry_ledgers: EXPIRY,
                max_cancels: 3,
            },
        ]
    };
    let sync = |recovery| {
        let account = Address::generate(&env);
        ctl.try_rcv_sync(&account, &BytesN::from_array(&env, &[1; 32]), &recovery, &0)
            .map(|r| r.unwrap())
    };

    assert_eq!(
        sync(config(vec![&env, key(1), key(2)], 3)),
        Ok(SyncOutcome::Enrolled),
        "1 address and 2 key guardians fill a quorum of 3"
    );
    assert_eq!(
        sync(config(vec![&env, key(1), key(2)], 4)),
        Err(Ok(RecoveryError::InvalidConfiguration)),
        "a quorum above both kinds together"
    );
    let mut other_verifier = key(1);
    other_verifier.verifier = Address::generate(&env);
    assert_eq!(
        sync(config(vec![&env, key(1), other_verifier], 2)),
        Err(Ok(RecoveryError::InvalidConfiguration)),
        "one key under two verifiers"
    );
}
