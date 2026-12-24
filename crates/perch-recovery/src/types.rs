//! Controller state records (`docs/recovery/spec.md` §6).

use perch_recovery_interface::credential::Credential;
use perch_recovery_interface::RecoveryAction;
use soroban_sdk::{contracttype, Address, BytesN, Env, Vec};

/// Which evidence an attempt-bound submission counts toward.
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum EvidenceDomain {
    /// The attempt's own `LostKey`/`Compromise` statement (T2-T4).
    Initiate = 0,
    /// The attempt's `Cancel` statement (T6).
    Cancel = 1,
}

/// What recovery currently restricts for an account (the controller's
/// `activity_gate` view, for clients; the account enforces the freeze from
/// its own mirror).
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityGate {
    /// The authorized, live attempt, if any. While it is set, policy
    /// changes and upgrades are refused in both profiles.
    pub authorized_attempt: Option<u64>,
    /// `Protected` with an authorized attempt: the account authorizes
    /// nothing but that attempt's completion.
    pub frozen: bool,
    /// The authorized attempt's `expires_at`; `0` when none is authorized.
    pub until: u32,
}

/// An attempt's stored state. `Expired` is not a state, and neither is
/// invalidation by an epoch change or a sibling's authorization: those are
/// derived from the ledger, the account's epoch, and its `invalidate_below`
/// (see `contract::is_live`), so no transition can leave them out of date.
/// Only a stale lost-key source is recorded ([`AttemptState::Invalidated`]).
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptState {
    /// Opened; collecting initiation evidence. Blocks nothing.
    Collecting,
    /// The condition was satisfied: timelock, then completion window.
    Authorized,
    /// Completed by the account's `apply_doc`.
    Completed,
    /// Cancelled by evidence (T6) or, under `Loss`, by the owner (T7).
    Cancelled,
    /// A lost-key attempt whose condition was met after the account's
    /// document moved off its source (T4). Recorded by the evidence call
    /// that found it, which succeeds: a refusal would roll the check back
    /// and leave the attempt promotable once the document changed back.
    Invalidated,
}

/// One lost-key or compromise recovery attempt (spec §6.3 T1).
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// Per-account, never reused.
    pub id: u64,
    /// `LostKey` or `Compromise`.
    pub action: RecoveryAction,
    /// The epoch the attempt was opened under; it is dead under any other.
    pub epoch: u64,
    /// The ledger the attempt was opened in (T1).
    pub created_at: u32,
    /// Last ledger (inclusive) initiation evidence is accepted.
    pub evidence_deadline: u32,
    /// The `Cancel` statement's freshness bound: never earlier than the
    /// attempt's last live ledger.
    pub cancel_until: u32,
    /// Set at authorization; `0` while collecting.
    pub authorized_at: u32,
    /// First completable ledger; `0` while collecting.
    pub executable_after: u32,
    /// First ledger the authorized attempt is no longer live; `0` while
    /// collecting.
    pub expires_at: u32,
    /// The source document's identity: lost-key, the account's applied
    /// identity at T1; compromise, the enrolled baseline. Read, never
    /// computed here, so the controller does not depend on how identities
    /// are computed.
    pub source_doc_hash: BytesN<32>,
    /// The derived target's document identity, as the compiler computed it:
    /// what the statement names and what the completing `apply_doc` must
    /// compile to.
    pub target_doc_hash: BytesN<32>,
    /// `sha256` of the canonical bytes `derive_target` returned, computed by
    /// the controller from the same derivation: what `rcv_complete` requires
    /// the completing `apply_doc` argument to hash to. Under CANON v1 it
    /// equals `target_doc_hash`; a structured identity would differ (spec
    /// §6.3 T1, T5).
    pub target_bytes_hash: BytesN<32>,
    /// The derived target's recovery `config_hash`: the current one, which
    /// the target keeps.
    pub target_config_hash: BytesN<32>,
    /// `ReplacementSet::hash` of the declared replacements.
    pub replacements_hash: BytesN<32>,
    /// The credentials occupying the replaced signer slots in the source
    /// (the baseline's, for compromise), keys canonicalized. The completion
    /// returns them for the account to revoke (spec §8).
    pub replaced: Vec<Credential>,
    /// The stored state; see [`AttemptState`] for what is derived instead.
    pub state: AttemptState,
    /// Distinct enrolled guardians that approved the initiation statement.
    pub guardians: Vec<Address>,
    /// Distinct enrolled guardians that approved the cancel statement.
    pub cancel_guardians: Vec<Address>,
    /// Key guardians whose signature over the statement in a domain their
    /// verifier accepted, at most once per key and domain. One list for both
    /// domains, so an attempt only address guardians approve stores one empty
    /// member.
    pub keys: Vec<KeyApproval>,
}

/// One key guardian's accepted signature over an attempt's statement.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyApproval {
    /// The statement's domain.
    pub domain: EvidenceDomain,
    /// The key guardian, by key.
    pub key: BytesN<32>,
}

impl Attempt {
    /// Whether `key` counted in `domain`.
    pub fn key_counted(&self, domain: EvidenceDomain, key: &BytesN<32>) -> bool {
        self.keys
            .iter()
            .any(|a| a.domain == domain && &a.key == key)
    }

    /// The key guardians counted in `domain`.
    pub fn key_count(&self, domain: EvidenceDomain) -> u32 {
        let counted = self.keys.iter().filter(|a| a.domain == domain).count();
        u32::try_from(counted).unwrap_or(u32::MAX)
    }
}

/// Evidence recorded for one `Reconfigure` or `Upgrade` statement digest
/// (spec §5). Consumed by `rcv_sync`/`rcv_upgrade`, which rebuild the digest
/// from the change actually being made.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeApproval {
    /// Distinct enrolled guardians that approved the statement.
    pub guardians: Vec<Address>,
    /// Distinct enrolled key guardians, by key, whose signature over the
    /// statement their verifier accepted.
    pub keys: Vec<BytesN<32>>,
}

impl ChangeApproval {
    /// No evidence recorded.
    pub fn empty(e: &Env) -> Self {
        Self {
            guardians: Vec::new(e),
            keys: Vec::new(e),
        }
    }
}

/// Written by `rcv_complete` when the recovery rule authorizes the
/// completing `apply_doc`, and consumed by that same invocation's `rcv_sync`
/// (spec T5). Its presence is what makes an `apply_doc` a completion.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletionMarker {
    /// The authorized attempt `rcv_complete` checked.
    pub attempt_id: u64,
    /// The target the completing `apply_doc` must apply.
    pub target_doc_hash: BytesN<32>,
    /// The ledger `rcv_complete` ran in. A marker from an earlier ledger is
    /// stale.
    pub ledger: u32,
}
