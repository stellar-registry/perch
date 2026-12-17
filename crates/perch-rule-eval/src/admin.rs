//! The account's rule-set invariants, read on rule-eval's rules.
//!
//! The account's admin rule has two shapes, and both count: a self-admin
//! rule, on the account itself, and an any-contract rule, on every contract
//! but the document's recovery contracts, the account included
//! (`rule_eval::is_admin_rule`). On the account, an any-contract rule does
//! what a self-admin rule does, since the account exposes none of the
//! functions it leaves out (`rule_eval::any_contract_excluded_functions`;
//! `perch-account`'s test `exposes_no_any_contract_excluded_function`).
//!
//! - [`admin_survives`]: the set keeps a rule that lets its signers manage
//!   the account with nothing else asked of them, and that never lapses
//!   (`rule_eval::manages_account`).
//! - [`admin_declared`]: the document declares such a rule as an admin rule,
//!   which is what Perch's anti-brick check on a compiled document
//!   (`perch_doc_compiler::admin_survives`) asks; a `threshold` rule asking
//!   all of its signers lowers to the same rule and does not count.
//! - [`any_contract_admin`]: every any-contract rule of the document is an
//!   admin rule. An any-contract rule reaches the account, so one with any
//!   other limit would be a second, weaker way to manage it.
//! - [`guarded`]: a rule asks for at least one signer, so no authorization
//!   with no signer at all satisfies it (Perch's INV-1). The recovery rule is
//!   the one rule that asks for none: its controller decides its calls.

use rule_eval::{is_admin_rule, manages_account, Doc, Rule, Scope};

/// Whether `rules`, on the account `me` (its `ScAddress` XDR), keep a rule
/// that lets its signers manage the account with nothing else asked of them
/// and that never lapses.
///
/// A rule with a last ledger never counts: once that ledger passes, the
/// account could no longer be managed through it.
#[must_use]
pub fn admin_survives(rules: &[Rule], me: &[u8]) -> bool {
    rules.iter().any(|r| manages_account(r, me))
}

/// Whether `d` has an admin rule: a self-admin or any-contract rule with
/// `all` principals naming at least one signer, and no functions,
/// arguments, cap, root or `not-after-ledger`. A validated document names
/// only declared signers, so such a rule lowers to a rule with signers.
#[must_use]
pub fn admin_declared(d: &Doc) -> bool {
    d.rules.iter().any(is_admin_rule)
}

/// Whether every any-contract rule of `d` is an admin rule.
#[must_use]
pub fn any_contract_admin(d: &Doc) -> bool {
    d.rules
        .iter()
        .all(|r| !matches!(r.scope, Scope::AnyContract) || is_admin_rule(r))
}

/// Whether `r` asks for at least one signer.
#[must_use]
pub fn guarded(r: &Rule) -> bool {
    r.threshold >= 1
}
