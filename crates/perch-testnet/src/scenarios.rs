//! The testnet scenarios: the flows of
//! `crates/integration-tests/tests/release_stack.rs`, on the deployed
//! contracts, with real G-account guardians, and a perch-account guardian's
//! approval carried by the relay. A step that must fail is simulated under
//! enforcing authorization and never submitted.

use anyhow::{ensure, Result};
use perch_account::PerchAccountError;
use perch_recovery::{EvidenceDomain, RecoveryError};
use perch_recovery_interface::{ConfigChange, StatementSubject, UpgradeSubject};
use soroban_sdk::BytesN;
use soroban_sdk_tools::ContractError as _;

use crate::world::{Rec, World, DELAY, EXPIRY};

fn code(e: RecoveryError) -> Option<u32> {
    Some(e.into_code())
}

/// `GuardianOnly` under `Protected`: G-account guardians authorize an
/// attempt, the account freezes on every path, the guardians' cancellation
/// lifts it, and a reconfiguration needs the guardians' approvals.
pub fn guardian_protected(w: &World<'_>) -> Result<()> {
    let c = w.c;
    c.begin_scenario("guardian-only / protected: freeze, cancellation, reconfiguration");
    let guardians = [
        w.g_account("protected/g0")?,
        w.g_account("protected/g1")?,
        w.g_account("protected/g2")?,
    ];
    let a = w.new_account("guardian-protected", w.passkey("protected/owner"))?;
    let rec = Rec {
        profile: "protected",
        guardians: guardians.iter().map(|g| g.account()).collect(),
        delay: DELAY,
        baseline: None,
    };
    w.apply(
        "enroll GuardianOnly Protected through apply_doc",
        &a,
        &a.owner,
        &w.doc(&a.owner, Some(&rec)),
        0,
    )?;

    let thief = w.passkey("protected/thief");
    let r = w.replacements(&thief);
    let attempt = w.begin_lost_key("begin_lost_key", &a, &r)?;
    w.guardian(
        "submit_guardian (G-account, 1 of 2)",
        &guardians[0],
        &a,
        attempt,
        EvidenceDomain::Initiate,
    )?;
    w.activity("activity before the condition is met", &a, &a.owner)?;
    w.guardian(
        "submit_guardian (G-account, 2 of 2, promoting; sets the freeze)",
        &guardians[1],
        &a,
        attempt,
        EvidenceDomain::Initiate,
    )?;

    w.activity_refused("frozen: direct authorization", &a, &a.owner)?;
    w.was_frozen()?;
    w.execute_refused("frozen: execute", &a, &a.owner)?;
    w.was_frozen()?;
    w.apply_refused_at_auth("frozen: apply_doc", &a, &a.owner, &w.doc(&a.owner, None))?;
    w.was_frozen()?;

    w.guardian(
        "cancel: guardian 1 of 2",
        &guardians[0],
        &a,
        attempt,
        EvidenceDomain::Cancel,
    )?;
    w.activity_refused("frozen: one cancellation short", &a, &a.owner)?;
    w.guardian(
        "cancel: guardian 2 of 2 (completes it, clears the freeze)",
        &guardians[2],
        &a,
        attempt,
        EvidenceDomain::Cancel,
    )?;
    w.activity("activity after the cancellation", &a, &a.owner)?;
    w.execute("execute after the cancellation", &a, &a.owner)?;

    // Reconfiguring a Protected account needs the guardians' quorum.
    let next = Rec {
        delay: DELAY * 2,
        ..rec.clone()
    };
    let next_doc = w.doc(&a.owner, Some(&next));
    let valid_until = c.latest_ledger()? + EXPIRY - 20;
    let subject = StatementSubject::Reconfigure(ConfigChange::Set(w.config_hash(&next_doc)?));
    w.approve_change(
        "approve_change (G-account, 1 of 2)",
        &guardians[0],
        &a,
        &subject,
        valid_until,
    )?;
    w.apply_refused(
        "reconfiguration one approval short of the quorum",
        &a,
        &a.owner,
        &next_doc,
        valid_until,
        Some(PerchAccountError::Recovery(RecoveryError::ConditionNotMet)),
    )?;
    w.approve_change(
        "approve_change (G-account, 2 of 2)",
        &guardians[1],
        &a,
        &subject,
        valid_until,
    )?;
    w.apply(
        "Protected reconfiguration apply_doc",
        &a,
        &a.owner,
        &next_doc,
        valid_until,
    )?;
    Ok(())
}

/// `GuardianOnly` under `Protected`: a reconfiguration and an upgrade each
/// need the guardians' approvals of their own statement.
pub fn guardian_protected_changes(w: &World<'_>) -> Result<()> {
    let c = w.c;
    c.begin_scenario("guardian-only / protected: reconfiguration and upgrade approvals");
    let guardians = [
        w.g_account("changes/g0")?,
        w.g_account("changes/g1")?,
        w.g_account("changes/g2")?,
    ];
    let a = w.new_account("guardian-changes", w.passkey("changes/owner"))?;
    let rec = Rec {
        profile: "protected",
        guardians: guardians.iter().map(|g| g.account()).collect(),
        delay: DELAY,
        baseline: None,
    };
    w.apply(
        "enroll GuardianOnly Protected",
        &a,
        &a.owner,
        &w.doc(&a.owner, Some(&rec)),
        0,
    )?;

    let next = Rec {
        delay: DELAY * 2,
        ..rec.clone()
    };
    let next_doc = w.doc(&a.owner, Some(&next));
    let valid_until = c.latest_ledger()? + EXPIRY - 20;
    w.apply_refused(
        "owner alone cannot reconfigure",
        &a,
        &a.owner,
        &next_doc,
        valid_until,
        Some(PerchAccountError::Recovery(RecoveryError::ConditionNotMet)),
    )?;
    // A quorum's approvals of another configuration approve only that one.
    let other = Rec {
        delay: DELAY * 3,
        ..rec.clone()
    };
    let other_subject = StatementSubject::Reconfigure(ConfigChange::Set(
        w.config_hash(&w.doc(&a.owner, Some(&other)))?,
    ));
    for (i, g) in guardians[..2].iter().enumerate() {
        w.approve_change(
            &format!("approve_change for another configuration ({} of 2)", i + 1),
            g,
            &a,
            &other_subject,
            valid_until,
        )?;
    }
    w.apply_refused(
        "a quorum for another configuration",
        &a,
        &a.owner,
        &next_doc,
        valid_until,
        Some(PerchAccountError::Recovery(RecoveryError::ConditionNotMet)),
    )?;
    let subject = StatementSubject::Reconfigure(ConfigChange::Set(w.config_hash(&next_doc)?));
    for (i, g) in guardians[..2].iter().enumerate() {
        w.approve_change(
            &format!("approve_change (Reconfigure, {} of 2)", i + 1),
            g,
            &a,
            &subject,
            valid_until,
        )?;
    }
    w.apply(
        "Protected reconfiguration apply_doc",
        &a,
        &a.owner,
        &next_doc,
        valid_until,
    )?;

    // An upgrade request names the exact wasm and request id.
    let wasm = BytesN::from_array(&c.env, &w.s.account_wasm);
    let request_id: u64 = c.read_as(&a.address, "next_upgrade_request_id", vec![])?;
    let valid_until = c.latest_ledger()? + EXPIRY - 20;
    let schedule_args = vec![c.sc(wasm.clone()), c.sc(valid_until)];
    let owner = w.owner_auth(&a, &a.owner, "admin")?;
    c.refused(
        "owner alone cannot schedule an upgrade",
        &a.address,
        "schedule_upgrade",
        schedule_args.clone(),
        &[owner],
        None,
    )?;
    let subject = StatementSubject::Upgrade(UpgradeSubject {
        request_id,
        wasm_hash: wasm,
    });
    for (i, g) in guardians[..2].iter().enumerate() {
        w.approve_change(
            &format!("approve_change (Upgrade, {} of 2)", i + 1),
            g,
            &a,
            &subject,
            valid_until,
        )?;
    }
    let owner = w.owner_auth(&a, &a.owner, "admin")?;
    c.call(
        "Protected schedule_upgrade",
        &a.address,
        "schedule_upgrade",
        schedule_args,
        &[owner],
    )?;
    let owner = w.owner_auth(&a, &a.owner, "admin")?;
    c.refused(
        "execute_upgrade before the seven-day delay",
        &a.address,
        "execute_upgrade",
        vec![c.sc(request_id)],
        &[owner],
        Some(PerchAccountError::UpgradeNotReady.into_code()),
    )?;
    Ok(())
}

/// `GuardianOnly` under `Loss`: the owner's veto, then a completion.
pub fn guardian_loss(w: &World<'_>) -> Result<()> {
    let c = w.c;
    c.begin_scenario("guardian-only / loss: veto and completion");
    let guardians = [
        w.g_account("guardian/g0")?,
        w.g_account("guardian/g1")?,
        w.g_account("guardian/g2")?,
    ];
    let a = w.new_account("guardian-loss", w.passkey("guardian/owner"))?;
    let rec = Rec {
        profile: "loss",
        guardians: guardians.iter().map(|g| g.account()).collect(),
        delay: DELAY,
        baseline: None,
    };
    w.apply(
        "enroll GuardianOnly through apply_doc",
        &a,
        &a.owner,
        &w.doc(&a.owner, Some(&rec)),
        0,
    )?;
    let new_owner = w.passkey("guardian/new-owner");
    let r = w.replacements(&new_owner);

    let vetoed = w.begin_lost_key("begin_lost_key", &a, &r)?;
    w.guardian(
        "submit_guardian (1 of 2)",
        &guardians[0],
        &a,
        vetoed,
        EvidenceDomain::Initiate,
    )?;
    w.guardian(
        "submit_guardian (2 of 2, promoting)",
        &guardians[1],
        &a,
        vetoed,
        EvidenceDomain::Initiate,
    )?;
    c.refused(
        "a third guardian on an authorized attempt",
        &w.s.controller,
        "submit_guardian",
        vec![
            c.sc(c.address(&a.address)),
            c.sc(vetoed),
            c.sc(EvidenceDomain::Initiate),
            c.sc(c.address(&guardians[2].account())),
        ],
        &[crate::chain::Auth::Account(&guardians[2])],
        code(RecoveryError::AttemptNotCollecting),
    )?;
    let owner = w.owner_auth(&a, &a.owner, "admin")?;
    c.call(
        "Loss owner cancel_recovery (the veto)",
        &a.address,
        "cancel_recovery",
        vec![c.sc(vetoed)],
        &[owner],
    )?;

    let attempt = w.begin_lost_key("begin_lost_key (again)", &a, &r)?;
    w.guardian(
        "submit_guardian (1 of 2)",
        &guardians[1],
        &a,
        attempt,
        EvidenceDomain::Initiate,
    )?;
    w.guardian(
        "submit_guardian (2 of 2, promoting)",
        &guardians[2],
        &a,
        attempt,
        EvidenceDomain::Initiate,
    )?;
    let target = w.target_bytes(&a, &r)?;
    c.wait_for_ledger(w.attempt(&a, attempt)?.executable_after)?;
    w.complete("completion apply_doc (GuardianOnly)", &a, &target)?;
    w.activity_refused("the lost passkey after recovery", &a, &a.owner)?;
    w.activity("the new passkey after recovery", &a, &new_owner)?;
    Ok(())
}

/// `GuardianOnly` under `Protected`, compromise recovery: a thief with the
/// owner key adds a signer; the guardians restore the published baseline
/// with a new owner key; the stolen key and the thief's signer are revoked.
pub fn guardian_protected_compromise(w: &World<'_>) -> Result<()> {
    let c = w.c;
    c.begin_scenario("guardian-only / protected: compromise recovery from the baseline");
    let guardians = [
        w.g_account("compromise/g0")?,
        w.g_account("compromise/g1")?,
        w.g_account("compromise/g2")?,
    ];
    let a = w.new_account("guardian-protected", w.passkey("compromise/owner"))?;
    let baseline = w.doc(&a.owner, None);
    let rec = Rec {
        profile: "protected",
        guardians: guardians.iter().map(|g| g.account()).collect(),
        delay: DELAY,
        baseline: Some(w.doc_hash(&baseline)?.to_array()),
    };
    w.apply(
        "enroll GuardianOnly Protected with a baseline",
        &a,
        &a.owner,
        &w.doc(&a.owner, Some(&rec)),
        0,
    )?;
    let thief = w.passkey("compromise/thief");
    let stolen = w.doc_with(&a.owner, Some(&thief), Some(&rec));
    w.apply(
        "the thief adds a signer with the stolen owner key",
        &a,
        &a.owner,
        &stolen,
        0,
    )?;
    w.activity_via("the thief's signer moves XLM", &a, &thief, "thief")?;

    let new_owner = w.passkey("compromise/new-owner");
    let r = w.replacements(&new_owner);
    let account = c.sc(c.address(&a.address));
    c.refused(
        "begin_compromise before the baseline is published",
        &w.s.controller,
        "begin_compromise",
        vec![account.clone(), c.sc(r.clone())],
        &[],
        code(RecoveryError::BaselineNotPublished),
    )?;
    c.refused(
        "publish_baseline of another document",
        &w.s.controller,
        "publish_baseline",
        vec![account.clone(), c.sc(stolen.clone())],
        &[],
        code(RecoveryError::BaselineMismatch),
    )?;
    c.call(
        "publish_baseline",
        &w.s.controller,
        "publish_baseline",
        vec![account.clone(), c.sc(baseline)],
        &[],
    )?;
    let out = c.call(
        "begin_compromise",
        &w.s.controller,
        "begin_compromise",
        vec![account, c.sc(r.clone())],
        &[],
    )?;
    let attempt: u64 = c.decode(&out.value)?;
    w.guardian(
        "submit_guardian (1 of 2)",
        &guardians[0],
        &a,
        attempt,
        EvidenceDomain::Initiate,
    )?;
    w.guardian(
        "submit_guardian (2 of 2, promoting; sets the freeze)",
        &guardians[1],
        &a,
        attempt,
        EvidenceDomain::Initiate,
    )?;
    w.activity_refused_via("frozen: the thief's signer", &a, &thief, "thief")?;
    w.was_frozen()?;
    w.activity_refused("frozen: the owner key", &a, &a.owner)?;
    w.was_frozen()?;
    let target = w.compromise_target(&a, &r)?;
    c.wait_for_ledger(w.attempt(&a, attempt)?.executable_after)?;
    w.complete(
        "completion apply_doc (compromise: revokes the stolen and added keys)",
        &a,
        &target,
    )?;
    w.activity("the new owner after recovery", &a, &new_owner)?;
    w.activity_refused("the stolen owner key after recovery", &a, &a.owner)?;
    ensure!(
        w.rule_id(&a, "thief").is_err(),
        "the baseline has no thief rule"
    );
    w.apply_refused(
        "re-adding the thief's key, signed by the new owner",
        &a,
        &new_owner,
        &w.doc_with(&new_owner, Some(&thief), Some(&rec)),
        0,
        Some(PerchAccountError::RevokedCredential),
    )?;
    Ok(())
}

/// A guardian that is itself a perch account, approving through a CAP-0071
/// delegated signer, its approval carried by the relay
/// (`packages/perch-relay`) and submitted by someone else. The relay admits
/// an entry only after simulating the whole `submit_guardian` under
/// enforcing authorization, so forgeries posted first never take the
/// guardian's slot.
pub fn relayed_delegated_guardian(w: &World<'_>) -> Result<()> {
    use stellar_xdr::{ScVal, SorobanAuthorizedFunction, SorobanCredentials};
    let c = w.c;
    c.begin_scenario("relay: a delegated perch guardian's approval, relayed");
    let relay = crate::relay::Relay::start(&w.s.controller, &c.passphrase, &c.rpc_url)?;

    // The guardian: a factory account whose `approve` rule lets a delegated
    // G-account sign calls to the controller.
    let approver = w.g_account("relay/approver")?;
    let attacker = w.g_account("relay/attacker")?;
    let guardian = w.new_account("relay-guardian", w.passkey("relay/guardian-owner"))?;
    w.apply(
        "guardian account: a delegated approver for the controller",
        &guardian,
        &guardian.owner,
        &w.guardian_doc(&guardian.owner, &approver.account()),
        0,
    )?;
    let approve_rule = w.rule_id(&guardian, "approve")?;
    let admin_rule = w.rule_id(&guardian, "admin")?;

    let g0 = w.g_account("relay/g0")?;
    let a = w.new_account("relay-loss", w.passkey("relay/owner"))?;
    let rec = Rec {
        profile: "loss",
        guardians: vec![g0.account(), guardian.address.clone()],
        delay: DELAY,
        baseline: None,
    };
    w.apply(
        "enroll GuardianOnly (a perch account among the guardians)",
        &a,
        &a.owner,
        &w.doc(&a.owner, Some(&rec)),
        0,
    )?;
    let new_owner = w.passkey("relay/new-owner");
    let r = w.replacements(&new_owner);
    let attempt = w.begin_lost_key("begin_lost_key", &a, &r)?;
    w.guardian(
        "submit_guardian (1 of 2)",
        &g0,
        &a,
        attempt,
        EvidenceDomain::Initiate,
    )?;

    // The guardian's wallet: the entry recording-mode simulation asks for,
    // signed by the delegate.
    let args = vec![
        c.sc(c.address(&a.address)),
        c.sc(attempt),
        c.sc(EvidenceDomain::Initiate),
        c.sc(c.address(&guardian.address)),
    ];
    let templates = c.templates(&w.s.controller, "submit_guardian", args.clone())?;
    ensure!(
        templates.len() == 1,
        "submit_guardian asks for {} entries",
        templates.len()
    );
    let template = &templates[0];
    let SorobanAuthorizedFunction::ContractFn(call) = &template.root_invocation.function else {
        anyhow::bail!("the template does not authorize a contract call");
    };
    let digest = match call.args.first() {
        Some(ScVal::Bytes(b)) => hex::encode(b.as_slice()),
        other => anyhow::bail!("the template's argument is not the digest: {other:?}"),
    };
    let statement = w.statement(&a, attempt, EvidenceDomain::Initiate)?;
    let expected = statement
        .digest(&c.env)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    ensure!(
        digest == hex::encode(expected.to_array()),
        "the guardian is asked to sign {digest}, not the statement's digest"
    );
    let genuine = c.delegated_entry(template, &approver, approve_rule)?;

    // An attacker posts nine forgeries first, three rounds of: another
    // delegate, the approver under a rule it is not in, and the genuine entry
    // with its delegate signature tampered with.
    let tampered = {
        let mut e = genuine.clone();
        let SorobanCredentials::AddressWithDelegates(d) = &mut e.credentials else {
            anyhow::bail!("the delegated entry is not AddressWithDelegates");
        };
        let mut delegates = d.delegates.to_vec();
        delegates[0].signature = flip_last_byte(&delegates[0].signature)?;
        d.delegates = delegates.try_into()?;
        e
    };
    let forgeries = [
        (
            "another delegate",
            c.delegated_entry(template, &attacker, approve_rule)?,
        ),
        (
            "the approver under a rule it is not in",
            c.delegated_entry(template, &approver, admin_rule)?,
        ),
        ("a tampered delegate signature", tampered),
    ];
    for round in 0..3 {
        for (what, forged) in &forgeries {
            let (status, body) = relay.put(&digest, forged, &args)?;
            ensure!(
                status == 403,
                "relay admitted a forged approval ({what}): {status} {body}"
            );
            if round == 0 {
                let error: serde_json::Value = serde_json::from_str(&body)?;
                c.note_refusal(
                    &format!("relay: forged approval, {what}"),
                    &format!("{status} {}", error["error"].as_str().unwrap_or(&body)),
                    "relay",
                );
            }
        }
    }
    let (status, body) = relay.put(&digest, &genuine, &args)?;
    ensure!(
        status == 201,
        "relay refused the genuine approval: {status} {body}"
    );

    // A collector fetches it and submits it as served.
    let relayed = relay.get(&digest)?;
    ensure!(
        relayed.len() == 1,
        "relay serves {} approvals, expected the genuine one",
        relayed.len()
    );
    let got = &relayed[0];
    ensure!(
        got.guardian == guardian.address && got.entry == genuine && got.admitted_by == "simulation",
        "relay served something other than the genuine approval, unchanged"
    );
    c.call_with(
        "submit_guardian (2 of 2, promoting; a delegated perch guardian, relayed)",
        &w.s.controller,
        "submit_guardian",
        got.args.clone(),
        &[],
        crate::chain::Entries::Given(vec![got.entry.clone()]),
    )?;
    let at = w.attempt(&a, attempt)?;
    ensure!(
        at.guardians.contains(c.address(&guardian.address)),
        "the controller did not record the perch guardian's approval"
    );
    let target = w.target_bytes(&a, &r)?;
    c.wait_for_ledger(at.executable_after)?;
    w.complete("completion apply_doc (GuardianOnly)", &a, &target)?;
    w.activity("the new passkey after recovery", &a, &new_owner)?;
    Ok(())
}

/// `sig` with its final byte changed, wherever the bytes are nested.
fn flip_last_byte(sig: &stellar_xdr::ScVal) -> Result<stellar_xdr::ScVal> {
    use stellar_xdr::{Limits, ReadXdr, WriteXdr};
    let mut bytes = sig.to_xdr(Limits::none())?;
    // The XDR of the account signature ends with the 64 signature bytes.
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    Ok(stellar_xdr::ScVal::from_xdr(bytes, Limits::none())?)
}
