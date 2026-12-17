#![cfg_attr(not(feature = "std"), no_std)]
//! Lowering from `perch_ir::PolicyDoc` to an executable [`Plan`] — the ordered
//! set of OZ smart-account rules a document becomes, each either policy-free or
//! carrying an interpreter program.
//!
//! Two invariants are the security core of this crate:
//!
//! - **INV-1 (signer sufficiency).** In OZ, attaching any policy to a rule
//!   defers signer-sufficiency checking entirely to the policies, so
//!   `matched_signers` may be empty. Every lowered rule must fail a
//!   zero-signature authorization. Mechanism: a policy-free rule relies on OZ's
//!   native all-signers-must-match; an interpreter-attached rule folds
//!   `MinSigners(n>=1)` into its program.
//! - **INV-2 (liveness).** The admin rule is the proven exact lowering of a
//!   constraint-free rule, and completions never depend on the evaluator. A
//!   constraint-free rule (no function/arg limits) lowers *policy-free*: it
//!   allows every function of its scope to all of its signers, with no
//!   interpreter program. The account stores rule-core's lowering of the
//!   same rule and decides it with rule-eval's `check_auth`
//!   (`perch-smart-account`'s `rule_set` and `gate`). A recovery completion
//!   is left to OZ and the recovery controller, so no deny bug in the
//!   evaluator can keep an account from recovering.
//!
//! Rule expiry lowers to OZ's native `valid_until` (a ledger sequence),
//! enforced before any policy runs; in-program ledger ops are reserved for
//! windows within a live rule.
//!
//! Tracking issue: <https://github.com/stellar-registry/perch/issues/7>

extern crate alloc;
#[cfg(not(feature = "std"))]
use alloc::{string::String, vec::Vec};

use perch_ir::{ArgPred, PolicyDoc, Principals, Rule, Scope};
use perch_program::{rpn, InstallParams, Op, RpnProgram, ValidationError, PROGRAM_VERSION};
use soroban_sdk::{Bytes, BytesN, Env, String as SString, Symbol, Vec as SVec};

/// A rule's provenance hash computed with the host `sha256` — the same digest
/// as the std-only `perch_ir::rule_hash`: `sha256(RULE_HASH_DOMAIN ||
/// rule_canonical_json(rule))`. An interpreter program records it, so a rule
/// whose text is unchanged keeps an identical program across documents.
pub fn rule_hash_onchain(env: &Env, rule: &Rule) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(env, perch_ir::RULE_HASH_DOMAIN.as_bytes());
    preimage.append(&Bytes::from_slice(
        env,
        perch_ir::rule_canonical_json(rule).as_bytes(),
    ));
    env.crypto().sha256(&preimage).to_bytes()
}

/// `doc_hash` computed with the host `sha256` over the canonical bytes — the
/// same digest as the std-only `perch_ir::doc_hash`, but no_std and far cheaper
/// on-chain than the `sha2` software impl.
pub(crate) fn doc_hash_onchain(env: &Env, doc: &PolicyDoc) -> BytesN<32> {
    let canonical = perch_ir::canonical_json(doc);
    env.crypto()
        .sha256(&Bytes::from_slice(env, canonical.as_bytes()))
        .to_bytes()
}

pub mod analysis;
pub use analysis::{
    can_ever_authorize, program_bounds, reachable_calls, FnSet, ProgramBounds, ReachableScope,
};

pub mod activation;
pub use activation::{verify_plan_matches_doc, ActivationError};

pub mod attenuation;
pub use attenuation::{attenuate, is_narrowing, Attenuation, AttenuationError};

/// Where a lowered rule applies. `SelfAdmin` is account-agnostic — the applier
/// resolves it to the account's own address at apply time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopeSpec {
    Contract(String),
    SelfAdmin,
}

/// A signer on a lowered rule, mirroring the doc's [`perch_ir::SignerMethod`].
/// The applier maps these onto OZ `Signer::External` / `Signer::Delegated`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignerSpec {
    /// Raw key checked by a verifier contract.
    External { verifier: String, key_hex: String },
    /// Address authenticated by the host via CAP-0071 delegation.
    Delegated { address: String },
}

/// A cumulative spend cap lowered from a rule's `cap`. The applier attaches OZ's
/// `spending_limit` policy to the same context rule with these parameters
/// (`SpendingLimitAccountParams { spending_limit: limit, period_ledgers }`,
/// pinned to `token`). perch-compile stays free of the OZ policy types — the
/// applier maps this spec onto them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapSpec {
    /// Token contract (C-address) the cap is denominated in. `None` → the rule's
    /// scope contract (guaranteed a `Contract` scope by validation).
    pub token: Option<String>,
    /// Cumulative amount limit over the window (parsed from the decimal string).
    pub limit: i128,
    /// Rolling-window length in ledgers.
    pub period_ledgers: u32,
}

/// One OZ context rule the document lowers to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoweredRule {
    pub name: String,
    pub scope: ScopeSpec,
    pub signers: Vec<SignerSpec>,
    /// From `not-after-ledger`; lowers to OZ `valid_until`.
    pub valid_until: Option<u32>,
    /// `Some` → the interpreter program the rule's constraints compile to;
    /// `None` → policy-free (INV-2): every signer must sign, nothing else.
    pub install: Option<InstallParams>,
    /// `Some` → also attach OZ's `spending_limit` policy (a stateful cumulative
    /// cap) alongside the interpreter on this rule. A capped rule always carries
    /// an interpreter too, so INV-1's `MinSigners(n)` floor holds independently
    /// of `spending_limit`'s own single-signer floor.
    pub cap: Option<CapSpec>,
}

/// The lowered document: the rules plus the pinned interpreter wasm hash
/// (present iff any rule attaches the interpreter).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub rules: Vec<LoweredRule>,
    pub interpreter_wasm_hash: Option<BytesN<32>>,
}

/// Configuration the compiler needs beyond the document.
pub struct CompileConfig {
    /// The interpreter contract's wasm hash — pinned into the plan so the
    /// interpreter address is derivable (registry id + this hash).
    pub interpreter_wasm_hash: BytesN<32>,
}

/// Anything a document can express that v1 cannot lower is a typed error rather
/// than a silently degraded rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LowerError {
    /// A rule references a signer id not declared in `doc.signers`.
    UnknownSignerRef { rule: String, id: String },
    /// A rule shape v1 cannot express (e.g. self-authenticating — needs a
    /// policy-call op the frozen v1 program set does not have).
    Unsupported { rule: String, reason: &'static str },
    /// The lowered program failed structural validation.
    InvalidProgram { rule: String, err: ValidationError },
    /// A rule's `cap.limit` does not parse as an `i128` (validation should have
    /// caught this; a defense-in-depth typed error rather than a panic).
    InvalidCap { rule: String },
}

/// Lower a validated document. Precondition: `perch_ir::validate(doc).is_ok()`.
pub fn compile(env: &Env, doc: &PolicyDoc, cfg: &CompileConfig) -> Result<Plan, LowerError> {
    let mut rules = Vec::with_capacity(doc.rules.len());
    let mut any_interpreter = false;

    for rule in &doc.rules {
        let lowered = lower_rule(env, doc, rule)?;
        if lowered.install.is_some() {
            any_interpreter = true;
        }
        rules.push(lowered);
    }

    Ok(Plan {
        rules,
        interpreter_wasm_hash: any_interpreter.then(|| cfg.interpreter_wasm_hash.clone()),
    })
}

fn lower_rule(env: &Env, doc: &PolicyDoc, rule: &Rule) -> Result<LoweredRule, LowerError> {
    if rule.auth_root.is_some() {
        return Err(LowerError::Unsupported {
            rule: rule.name.clone(),
            reason: "auth-root requires the account batch evaluator; the legacy per-call interpreter cannot enforce it",
        });
    }
    let scope = match &rule.scope {
        Scope::Contract(c) => ScopeSpec::Contract(c.address.clone()),
        Scope::SelfAdmin(_) => ScopeSpec::SelfAdmin,
        Scope::AnyContract(_) => {
            return Err(LowerError::Unsupported {
                rule: rule.name.clone(),
                reason: "any-contract requires the account batch evaluator; the legacy per-call interpreter scopes a rule to one contract",
            });
        }
    };

    // Resolve the referenced signer ids to their declared verifier + key, and
    // the interpreter's signer floor: N-of-N for `all`, M-of-N for `threshold`.
    let (signer_ids, min_signers): (&[String], u32) = match &rule.principals {
        Principals::All(all) => (&all.signers, all.signers.len() as u32),
        Principals::Threshold(t) => (&t.signers, t.m),
        Principals::SelfAuthenticating(_) => {
            return Err(LowerError::Unsupported {
                rule: rule.name.clone(),
                reason: "self-authenticating rules need a policy-call op not in program v1",
            });
        }
    };
    let mut signers = Vec::with_capacity(signer_ids.len());
    for id in signer_ids {
        let decl = doc.signers.iter().find(|s| &s.id == id).ok_or_else(|| {
            LowerError::UnknownSignerRef {
                rule: rule.name.clone(),
                id: id.clone(),
            }
        })?;
        signers.push(match &decl.method {
            perch_ir::SignerMethod::External { verifier, key, .. } => SignerSpec::External {
                verifier: verifier.clone(),
                key_hex: key.clone(),
            },
            perch_ir::SignerMethod::Delegated { address } => SignerSpec::Delegated {
                address: address.clone(),
            },
        });
    }

    // Lower a cumulative cap (if any) to a spending_limit attachment spec.
    let cap = match &rule.cap {
        None => None,
        Some(c) => {
            let limit = c
                .limit
                .parse::<i128>()
                .map_err(|_| LowerError::InvalidCap {
                    rule: rule.name.clone(),
                })?;
            Some(CapSpec {
                token: c.token.clone(),
                limit,
                period_ledgers: c.period_ledgers,
            })
        }
    };

    // INV-2: only a bare `all` (N-of-N) rule lowers policy-free, requiring
    // every signer. It must also be function/arg/cap-free — a capped
    // rule always attaches the interpreter so INV-1's `MinSigners(n)` floor
    // enforces the full signer set (spending_limit's own single-signer floor is
    // not a substitute). A `threshold` rule is never constraint-free: it must
    // attach the interpreter so `MinSigners(m)` — not OZ's N-of-N — is the
    // quorum, otherwise a bare threshold would silently enforce N-of-N.
    let constraint_free = matches!(rule.principals, Principals::All(_))
        && rule.functions.is_none()
        && rule.args.is_none()
        && cap.is_none();
    let install = if constraint_free {
        None
    } else {
        let program = build_program(env, rule, min_signers)?;
        // Provenance is the rule's own canonical hash, held in the
        // interpreter type's `doc_hash` field.
        Some(InstallParams {
            program,
            doc_hash: rule_hash_onchain(env, rule),
        })
    };

    Ok(LoweredRule {
        name: rule.name.clone(),
        scope,
        signers,
        // `not_after_ledger` is "dead AT OR AFTER this sequence" (valid while
        // sequence < X). OZ's `valid_until` is inclusive — it expires only when
        // `valid_until < sequence`, so it stays valid at `sequence == valid_until`.
        // Lower to X-1 to honor the documented boundary; validation guarantees
        // X >= 1, so this never underflows.
        valid_until: rule.not_after_ledger.map(|x| x - 1),
        install,
        cap,
    })
}

/// Build the interpreter program for a constrained rule: `All(` MinSigners(m) +
/// the function allowlist + each argument predicate `)`, where `m` is the signer
/// floor — N for an `all` rule, the quorum M for a `threshold` rule.
fn build_program(env: &Env, rule: &Rule, min_signers: u32) -> Result<RpnProgram, LowerError> {
    let mut ops: SVec<Op> = SVec::new(env);

    // INV-1: a constrained (interpreter-attached) rule must fail zero-signature
    // auth. `min_signers` is >= 1 because validation rejects empty principals
    // and a zero threshold; `.max(1)` is a defensive floor either way.
    ops.push_back(Op::MinSigners(min_signers.max(1)));
    let mut leaves = 1u32;

    if let Some(funcs) = &rule.functions {
        let mut syms: SVec<Symbol> = SVec::new(env);
        for f in funcs {
            syms.push_back(Symbol::new(env, f));
        }
        ops.push_back(Op::FnIn(syms));
        leaves += 1;
    }

    if let Some(args) = &rule.args {
        for c in args {
            ops.push_back(lower_arg_pred(env, c.index, &c.pred));
            leaves += 1;
        }
    }

    ops.push_back(Op::All(leaves));

    let program = RpnProgram {
        version: PROGRAM_VERSION,
        ops,
    };
    rpn::validate(&program).map_err(|err| LowerError::InvalidProgram {
        rule: rule.name.clone(),
        err,
    })?;
    Ok(program)
}

fn lower_arg_pred(env: &Env, index: u32, pred: &ArgPred) -> Op {
    match pred {
        ArgPred::IsSelf(_) => Op::ArgAddrIsSelf(index),
        ArgPred::AddressEq(p) => {
            Op::ArgAddrEq(index, soroban_sdk::Address::from_str(env, &p.address))
        }
        ArgPred::U32Eq(p) => Op::ArgU32Eq(index, p.value),
        ArgPred::StringIn(p) => {
            let mut set: SVec<SString> = SVec::new(env);
            for v in &p.values {
                set.push_back(SString::from_str(env, v));
            }
            Op::ArgStrIn(index, set)
        }
        ArgPred::StringPrefix(p) => Op::ArgStrPrefix(index, SString::from_str(env, &p.prefix)),
    }
}

#[cfg(test)]
mod tests;
