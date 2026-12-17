//! The account's rule sets as rule-core's evaluator reads them.
//!
//! `apply_doc` lowers the compiled account document's model with
//! `rule_eval::lower`, and `apply_grant` a grant document's with
//! `rule_eval::lower_scoped` under the account's excluded set and the current
//! grant generation. Each drops the rules `rules::desired` drops as expired
//! and stores the rest as `perch_rule_eval::StoredRule`s, aligned with the
//! records the document installs: the stored rule at index `i` is what the
//! installed rule at index `i` enforces, the account document's recovery rule
//! last when there is one. The constructor stores its admin rule the same
//! way: the any-contract shape of the admin rule, as rule-eval lowers it for
//! a document with no recovery member. `__check_auth` decides an authorization with `rule_eval::check_auth`
//! over the rules its payload chooses (`gate`).

use perch_account_types::Signer;
use perch_doc_compiler::CompiledDoc;
use perch_rule_eval::convert::{host_address, host_symbol, Addresses};
use perch_rule_eval::{
    admin_declared, admin_survives, any_contract_admin, doc_of_in, guarded, CompiledModel,
    StoredFunctions, StoredRule, NO_CONTRACT,
};
use soroban_sdk::{Address, Env, Vec};

use crate::{rules, PerchAccountError, TOKEN_ADMIN_FNS};
use perch_recovery_interface::account::GUARDIAN_APPROVAL_FNS;

/// The compiled document's one model, if it matches the compiled rules and
/// recovery one for one.
fn model(compiled: &CompiledDoc) -> Result<CompiledModel, PerchAccountError> {
    if compiled.model.len() != 1 {
        return Err(PerchAccountError::ModelInvalid);
    }
    let model = compiled.model.get_unchecked(0);
    if model.rules.len() != compiled.rules.len() || model.recovery.len() != compiled.recovery.len()
    {
        return Err(PerchAccountError::ModelInvalid);
    }
    if model
        .rules
        .iter()
        .zip(compiled.rules.iter())
        .any(|(m, r)| m.auth_root != r.auth_root)
    {
        return Err(PerchAccountError::ModelInvalid);
    }
    Ok(model)
}

/// `lowered` (one rule per compiled document rule, then any recovery rule)
/// less the document rules `rules::desired` drops as expired. Refuses a
/// document rule that asks for no signer (INV-1).
fn kept(
    e: &Env,
    compiled: &CompiledDoc,
    lowered: alloc::vec::Vec<rule_eval::Rule>,
) -> Result<alloc::vec::Vec<rule_eval::Rule>, PerchAccountError> {
    let documented = compiled.rules.len() as usize;
    let mut kept = alloc::vec::Vec::new();
    for (i, rule) in lowered.into_iter().enumerate() {
        if i < documented {
            if rules::expired(e, compiled.rules.get_unchecked(i as u32).valid_until) {
                continue;
            }
            if !guarded(&rule) {
                return Err(PerchAccountError::UnguardedRule);
            }
        }
        kept.push(rule);
    }
    Ok(kept)
}

/// A document's rules as stored: the signer table, each signer once in the
/// order the rules first name it, and the rules naming their signers by
/// position in it.
pub(crate) type Stored = (Vec<Signer>, Vec<StoredRule>);

/// `rules` as stored, every address converted back from `known`.
fn stored(
    e: &Env,
    rules: &[rule_eval::Rule],
    known: &Addresses,
) -> Result<Stored, PerchAccountError> {
    let mut signers = Vec::new(e);
    let mut out = Vec::new(e);
    for rule in rules {
        out.push_back(
            StoredRule::from_rule_in(e, rule, known, &mut signers)
                .ok_or(PerchAccountError::ModelInvalid)?,
        );
    }
    Ok((signers, out))
}

/// The rule set the account document `compiled` asks for on this account, as
/// stored.
///
/// Refuses with `ModelInvalid` when the compiled document carries no model
/// (or more than one), a model soroban-facade cannot read, one whose rules
/// or recovery do not match the compiled document's one for one, one with an
/// exact root on a rule that reaches the account, or one with an
/// any-contract rule that is not an admin rule (it reaches the account, so
/// it may only be the admin rule; the compiler's validation refuses it
/// first, `AnyContractNotAdmin`); with
/// `UnguardedRule` when a rule other than the recovery rule asks for no
/// signer (INV-1); and with `AdminLockout` when no rule lets its signers
/// manage the account unconditionally and for good, or the document
/// declares no such rule as an admin rule, self-admin or any-contract (the
/// compiled document's anti-brick check, `perch_doc_compiler::admin_survives`).
pub(crate) fn lowered(e: &Env, compiled: &CompiledDoc) -> Result<Stored, PerchAccountError> {
    let model = model(compiled)?;
    // Every address a lowered rule holds is the account's or one the model
    // names, so the rules convert back to host values by lookup.
    let mut known = Addresses::default();
    let me = known
        .read(e, &e.current_contract_address())
        .ok_or(PerchAccountError::ModelInvalid)?;
    let doc = doc_of_in(e, &model, &mut known).ok_or(PerchAccountError::ModelInvalid)?;
    if !any_contract_admin(&doc) {
        return Err(PerchAccountError::ModelInvalid);
    }
    let kept = kept(e, compiled, rule_eval::lower(&doc, &me))?;
    if kept
        .iter()
        .any(|r| rule_eval::target_match(&r.target, &me) && r.auth_root.is_some())
    {
        return Err(PerchAccountError::ModelInvalid);
    }
    if !admin_survives(&kept, &me) || !admin_declared(&doc) {
        return Err(PerchAccountError::AdminLockout);
    }
    stored(e, &kept, &known)
}

/// The rule set the grant document `compiled` asks for on this account
/// under the grant generation `gen`, as stored: every rule carries `gen`.
/// `excluded` is the account's excluded set beyond the account itself: its
/// adopted recovery controller and its ZK factor's adapter and pool.
///
/// Refuses with `ModelInvalid` as [`lowered`] does, with `GrantEscalation`
/// when a rule's `functions` names a guardian approval (spec §2) or a
/// token-admin function (`TOKEN_ADMIN_FNS`, spec §7.6), or when
/// rule-eval's scoped lowering refuses the document (a recovery member, or a
/// rule on the account or a contract of the excluded set), and with
/// `UnguardedRule` when a rule asks for no signer (INV-1).
pub(crate) fn lowered_grant(
    e: &Env,
    compiled: &CompiledDoc,
    excluded: &[Address],
    gen: u64,
) -> Result<Stored, PerchAccountError> {
    let model = model(compiled)?;
    let mut known = Addresses::default();
    let me = known
        .read(e, &e.current_contract_address())
        .ok_or(PerchAccountError::ModelInvalid)?;
    let mut set = alloc::vec![me.clone()];
    for a in excluded {
        set.push(known.read(e, a).ok_or(PerchAccountError::ModelInvalid)?);
    }
    let doc = doc_of_in(e, &model, &mut known).ok_or(PerchAccountError::ModelInvalid)?;
    if names_refused(&doc) {
        return Err(PerchAccountError::GrantEscalation);
    }
    let lowered = rule_eval::lower_scoped(&doc, &me, &set, gen)
        .map_err(|_| PerchAccountError::GrantEscalation)?;
    stored(e, &kept(e, compiled, lowered)?, &known)
}

/// Whether a rule of `d` names a guardian approval
/// (`perch_recovery_interface::account::GUARDIAN_APPROVAL_FNS`) or a
/// token-admin function (`TOKEN_ADMIN_FNS`) in its `functions`.
fn names_refused(d: &rule_eval::Doc) -> bool {
    d.rules.iter().any(|r| {
        r.functions.as_ref().is_some_and(|names| {
            names.iter().any(|name| {
                GUARDIAN_APPROVAL_FNS
                    .iter()
                    .chain(&TOKEN_ADMIN_FNS)
                    .any(|g| name.as_slice() == g.as_bytes())
            })
        })
    })
}

/// The constructor's admin rule, as stored with `signers` as its table: the
/// any-contract admin rule of a document with no recovery member, as
/// rule-eval lowers it. Every contract, the account included; every function
/// but `rule_eval::any_contract_excluded_functions`, which the account does
/// not expose; no condition, no cap, no last ledger, and every signer
/// required.
pub(crate) fn admin(e: &Env, signers: &Vec<Signer>) -> StoredRule {
    let mut excluded = Vec::new(e);
    for name in rule_eval::any_contract_excluded_functions() {
        excluded.push_back(host_symbol(e, &name).expect("an excluded function is a symbol"));
    }
    StoredRule(
        host_address(e, &NO_CONTRACT).expect("the all-zero contract id is an address"),
        StoredFunctions::AnyContract(Vec::new(e), excluded),
        Vec::new(e),
        crate::rules::positions(e, signers.len()),
        signers.len(),
        Vec::new(e),
        None,
        None,
        None,
    )
}
