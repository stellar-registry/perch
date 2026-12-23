//! The account-facing half of the recovery controller: the invoker-only
//! hooks the account calls (spec §10, §12, §15), what they return, and every
//! refusal a controller can produce.
//!
//! **No hook calls back into the account.** Soroban refuses to re-enter a
//! contract already on the call stack, and the account is on the stack for
//! every hook it calls. The account therefore passes each hook what it needs
//! (the compiled document hash and configuration, the approval freshness
//! bound, the upgrade step, its recovery rule and the context a completion
//! authorizes), and the controller reaches the account only from its own
//! external entry points (evidence submission, `begin_*`,
//! `publish_baseline`) through [`crate::account::RecoveryAccountClient`].

use crate::config::CompiledRecoveryConfig;
use crate::credential::Credential;
use crate::statement::UpgradeSubject;
use soroban_sdk::auth::Context;
use soroban_sdk::{contractclient, contracttype, Address, BytesN, Env, Vec};
use soroban_sdk_tools::scerr;

/// Everything a recovery controller can refuse. Codes are sequential from 1
/// in declaration order and are wire format: append new variants at the
/// end, never reorder or remove. A retired variant stays as a placeholder
/// (codes 10, 11, 13, 21, 25 and 26 were the retired ZK modes' refusals); a
/// wrapping enum (`#[from_contract_client]`) sizes its range by the variant
/// count, so the codes must stay contiguous. Code 12, the ZK adapter's
/// refusal of a proof, is a key guardian's verifier refusing its signature:
/// the same refusal for another kind of evidence, taken in place so that no
/// account error code moves.
#[scerr]
pub enum RecoveryError {
    /// No configuration is enrolled for this account at this controller.
    NotEnrolled,
    /// An attempt is authorized and live, which blocks begin, policy
    /// changes, and upgrades.
    // Until it completes, is cancelled, or expires.
    AttemptAuthorized,
    /// No attempt with this id exists for the account.
    NoSuchAttempt,
    /// The attempt is terminal, expired, from an older epoch, or
    /// invalidated by a sibling's authorization.
    AttemptNotLive,
    /// Initiation evidence for an attempt that is no longer collecting.
    AttemptNotCollecting,
    /// Completion before `executable_after`.
    NotExecutableYet,
    /// The completion context, or the compiled document hash, does not match
    /// the authorized attempt's target.
    WrongTarget,
    /// The address is not an enrolled guardian.
    NotAGuardian,
    /// This guardian already counted for this statement.
    AlreadyCounted,
    /// Retired: never returned. Holds code 10 so later codes keep their
    /// numbers.
    Retired10,
    /// Retired: never returned. Holds code 11 so later codes keep their
    /// numbers.
    Retired11,
    /// A key guardian's verifier did not accept its signature over the
    /// statement digest.
    // The verifier returned false (the key does not match) or trapped (a bad
    // signature or malformed signature data).
    KeyEvidenceRejected,
    /// Retired: never returned. Holds code 13 so later codes keep their
    /// numbers.
    Retired13,
    /// The statement's freshness bound has passed or reaches too far.
    EvidenceExpired,
    /// The statement cannot be encoded (a non-contract account or
    /// controller).
    InvalidStatement,
    /// Recorded approvals do not satisfy the enrolled condition for this
    /// reconfiguration or upgrade.
    ConditionNotMet,
    /// The account's `max-cancels` is used up.
    MaxCancelsReached,
    /// Owner cancellation is only available under `Loss`.
    OwnerCancelRefused,
    /// The replacement set breaks a §7.3 rule, or derivation refused it.
    InvalidReplacements,
    /// The target or a replacement contains a revoked credential.
    CredentialRevoked,
    /// Retired: never returned. Holds code 21 so later codes keep their
    /// numbers.
    Retired21,
    /// Compromise recovery with no baseline enrolled.
    NoBaseline,
    /// Compromise recovery before the baseline's content was published.
    BaselineNotPublished,
    /// The published document does not hash to the enrolled baseline.
    BaselineMismatch,
    /// Retired: never returned. Holds code 25 so later codes keep their
    /// numbers.
    Retired25,
    /// Retired: never returned. Holds code 26 so later codes keep their
    /// numbers.
    Retired26,
    /// The configuration is malformed.
    // For example, the account is one of its own guardians, or the quorum is
    // out of range.
    InvalidConfiguration,
    /// An upgrade request recorded under an older epoch.
    StaleUpgrade,
    /// A ledger-sequence computation overflowed `u32`.
    LedgerOverflow,
    /// A hook was called for a recovery rule of the wrong shape.
    // It requires a signer, or authorizes calls other than the account's own.
    MalformedContextRule,
    /// The target keeps a credential the replacement set replaces.
    // A swap or a no-op replacement, spec §7.3 rule 8.
    ReplacedCredentialRetained,
}

/// What `rcv_sync` did, so the account knows which of its own effects to
/// apply (spec §10).
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    /// Nothing about recovery changed.
    Unchanged,
    /// A configuration was enrolled at this controller.
    Enrolled,
    /// The enrolled configuration was replaced.
    Reconfigured,
    /// The configuration was removed from this controller (recovery
    /// removed, or the account switched to another controller).
    Removed,
    /// The authorized attempt completed in this invocation. The account
    /// revokes [`Completion::replaced`] together with every
    /// credential the completion removed from its current document (spec §8;
    /// `credential::revocations` computes the union), clears
    /// its pending upgrade, and clears its freeze mirror.
    Completed(Completion),
}

impl SyncOutcome {
    /// Whether the account's recovery generation must advance (spec §12):
    /// every outcome except `Unchanged` is a recovery-configuration
    /// transition that invalidates a queued upgrade.
    pub fn bumps_generation(&self) -> bool {
        !matches!(self, SyncOutcome::Unchanged)
    }
}

/// What a completion hands back to the account.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completion {
    /// The attempt that completed.
    pub attempt_id: u64,
    /// The credentials that occupied the replaced signer slots **in the
    /// attempt's source document**, as derived at T1: the applied document
    /// for lost-key, the baseline for compromise. The account fingerprints
    /// them over canonical keys and revokes them together with every
    /// credential the completion removed from its current document. Without
    /// these, a baseline credential replaced by a compromise recovery, and
    /// already absent from the current document, would stay unrevoked and
    /// could be restored by a later recovery from the same baseline.
    pub replaced: Vec<Credential>,
}

/// Which phase of an account upgrade `rcv_upgrade` is checking (spec §12).
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpgradeStep {
    /// `schedule_upgrade`: refuse during an authorized window; under
    /// `Protected`, require recorded approvals of this subject valid through
    /// the given ledger.
    Schedule(UpgradeSubject, u32),
    /// `execute_upgrade` of a request recorded at this epoch: refuse during
    /// an authorized window or if the epoch moved, then bump the epoch.
    Execute(u64),
}

/// The account's recovery rule, as the hooks that serve it are told of it
/// (spec §10): `rcv_install` when the account installs the rule, and
/// `rcv_complete` for each context a completion selects it for. A
/// controller serves only a rule that requires no signer and authorizes
/// calls on the account alone, and refuses any other with
/// `MalformedContextRule`.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRule {
    /// How many signers the rule requires.
    pub signers: u32,
    /// The contract the rule authorizes calls on, when it is scoped to one
    /// contract's calls; `None` for any other scope.
    pub contract: Option<Address>,
}

/// The invoker-only hooks the account calls on its adopted controller. Each
/// starts with `account.require_auth()`, which only the account's own code
/// can satisfy: the account refuses these names in `__check_auth` and
/// `execute` (`crate::account::RESERVED_INVOKER_ONLY_FNS`).
#[allow(unused)]
#[contractclient(name = "RecoveryHooksClient")]
pub trait RecoveryHooksInterface {
    /// Called by every `apply_doc`, before any context rule is touched, with
    /// the compiled document's canonical hash, its recovery member (zero or
    /// one entry), and the freshness bound of any recorded reconfiguration
    /// approvals. Decides and writes; returns what the account must do.
    fn rcv_sync(
        e: &Env,
        account: Address,
        doc_hash: BytesN<32>,
        recovery: Vec<CompiledRecoveryConfig>,
        approval_valid_until: u32,
    ) -> Result<SyncOutcome, RecoveryError>;

    /// A `Loss` owner's cancellation of `attempt_id` (T7). Never counted
    /// toward `max-cancels`.
    fn rcv_cancel(e: &Env, account: Address, attempt_id: u64) -> Result<(), RecoveryError>;

    /// Checks an upgrade step and returns the account's epoch at this
    /// controller after it (the epoch a scheduled request records).
    fn rcv_upgrade(e: &Env, account: Address, step: UpgradeStep) -> Result<u64, RecoveryError>;

    /// Called when the account installs its recovery rule naming this
    /// controller, after `rcv_sync` stored the configuration in the same
    /// `apply_doc`. Checks the rule's shape, and that the configuration
    /// stored for the account is `config_hash`, the one the rule is
    /// installed for. Writes nothing. Removing the rule calls no hook:
    /// `rcv_sync` decides and writes a removal.
    fn rcv_install(
        e: &Env,
        account: Address,
        config_hash: BytesN<32>,
        rule: RecoveryRule,
    ) -> Result<(), RecoveryError>;

    /// T5: decides one context of a completion, which selects the recovery
    /// rule with no signer. Accepts only `apply_doc` on the account of the
    /// authorized attempt's exact target bytes, inside its completion
    /// window, and leaves a marker that only the same invocation's
    /// `rcv_sync` consumes.
    fn rcv_complete(
        e: &Env,
        account: Address,
        context: Context,
        rule: RecoveryRule,
    ) -> Result<(), RecoveryError>;
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn error_codes_keep_their_wire_numbers() {
        assert_eq!(RecoveryError::NotEnrolled as u32, 1);
        assert_eq!(RecoveryError::AlreadyCounted as u32, 9);
        assert_eq!(RecoveryError::Retired10 as u32, 10);
        assert_eq!(RecoveryError::Retired11 as u32, 11);
        // Taken in place of the ZK adapter's refusal, so no later code moves.
        assert_eq!(RecoveryError::KeyEvidenceRejected as u32, 12);
        assert_eq!(RecoveryError::Retired13 as u32, 13);
        assert_eq!(RecoveryError::EvidenceExpired as u32, 14);
        assert_eq!(RecoveryError::CredentialRevoked as u32, 20);
        assert_eq!(RecoveryError::Retired21 as u32, 21);
        assert_eq!(RecoveryError::NoBaseline as u32, 22);
        assert_eq!(RecoveryError::BaselineMismatch as u32, 24);
        assert_eq!(RecoveryError::Retired25 as u32, 25);
        assert_eq!(RecoveryError::Retired26 as u32, 26);
        assert_eq!(RecoveryError::InvalidConfiguration as u32, 27);
        assert_eq!(RecoveryError::ReplacedCredentialRetained as u32, 31);
    }
}
