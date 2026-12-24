//! The compiled recovery configuration (`docs/recovery/spec.md` §3): the
//! wire form of a document's `recovery` member that the doc compiler emits,
//! the account passes to its controller's `rcv_sync`, and the controller
//! stores.
//!
//! It lives here, not in `perch-doc-compiler`, so the controller, the
//! account, and the compiler all agree on one definition without any of them
//! depending on another deployable's crate.

use crate::statement::{ConfigBinding, StatementTiming};
use soroban_sdk::{contracttype, Address, Bytes, BytesN, Env, String, Vec};

/// Domain tag for [`config_hash`].
pub const CONFIG_DOMAIN: &[u8; 21] = b"perch/recovery/config";

/// `sha256(CONFIG_DOMAIN || canonical_recovery_json)`: configuration
/// identity (spec §3.2). `canonical_recovery_json` is the `CANONICAL.md`
/// form of the document's `recovery` member. The doc compiler computes this
/// into [`CompiledRecoveryConfig::config_hash`]; evidence providers compute
/// it from the document they are shown. The domain tag keeps it from ever
/// equalling a document hash or any other perch digest.
pub fn config_hash(e: &Env, canonical_recovery_json: &Bytes) -> BytesN<32> {
    let mut preimage = Bytes::from_slice(e, CONFIG_DOMAIN);
    preimage.append(canonical_recovery_json);
    e.crypto().sha256(&preimage).to_bytes()
}

/// Who may change the recovery configuration, and whether an authorized
/// attempt freezes ordinary activity (spec §2, §9).
#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryProfile {
    /// Owner authorization alone reconfigures; activity continues while an
    /// attempt is authorized; the owner can always cancel.
    Loss,
    /// Reconfiguration and upgrades also need the enrolled condition; an
    /// authorized attempt freezes the account.
    Protected,
}

/// The guardian factor.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledGuardianSet {
    /// Address guardians (`G...` or `C...`), never the account itself.
    pub guardians: Vec<Address>,
    /// Key guardians, distinct by key.
    pub keys: Vec<CompiledKeyGuardian>,
    /// `1 <= quorum <= guardians.len() + keys.len()`.
    pub quorum: u32,
}

/// A guardian that is a key (spec D17): it approves by a signature over the
/// statement digest that `verifier` accepts for `key`. The document's
/// `verifier-name` is resolved by the doc compiler and bound by
/// `config_hash`; it is not carried here.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledKeyGuardian {
    /// The verifier contract, published in `perch/verifiers`.
    pub verifier: Address,
    /// The verifier's canonical key data: for `perch-mldsa-verifier`,
    /// `sha256` of the ML-DSA-65 public key.
    pub key: BytesN<32>,
}

/// What evidence a statement needs. One variant: the enum keeps the
/// tagged wire shape (`["GuardianOnly", {...}]`) of configurations stored
/// before the ZK modes were retired.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompiledRecoveryMode {
    /// A quorum of guardians.
    GuardianOnly(CompiledGuardianSet),
}

/// A compiled `recovery` member.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledRecoveryConfig {
    /// [`config_hash`] of the canonical JSON of the recovery member, computed
    /// by the doc compiler (spec §3.2). Configuration
    /// identity: two compiled configurations with the same `config_hash` are
    /// the same configuration.
    pub config_hash: BytesN<32>,
    /// Who may change the configuration, and whether an authorized attempt
    /// freezes the account.
    pub profile: RecoveryProfile,
    /// The factors evidence must satisfy.
    pub mode: CompiledRecoveryMode,
    /// The adopted controller instance.
    pub controller: Address,
    /// The enrolled baseline's canonical document hash, if compromise
    /// recovery is enrolled.
    pub baseline: Option<BytesN<32>>,
    /// Signer ids (not credential fingerprints) a recovery may replace, so
    /// rotating a key does not change the configuration (#92).
    pub replaceable: Vec<String>,
    /// Ledgers from an attempt's authorization until it can complete.
    pub delay_ledgers: u32,
    /// The evidence window of a collecting attempt and the completion
    /// window of an authorized one, in ledgers.
    pub expiry_ledgers: u32,
    /// Lifetime cap on evidence-based cancellations of authorized attempts.
    pub max_cancels: u32,
}

impl CompiledGuardianSet {
    /// The enrolled key guardian with `key`, if any.
    pub fn key_guardian(&self, key: &BytesN<32>) -> Option<CompiledKeyGuardian> {
        self.keys.iter().find(|k| &k.key == key)
    }

    /// The number of guardians, address and key: the quorum's upper bound.
    pub fn size(&self) -> u32 {
        self.guardians.len().saturating_add(self.keys.len())
    }
}

impl CompiledRecoveryConfig {
    /// The guardian set evidence must satisfy.
    pub fn guardians(&self) -> &CompiledGuardianSet {
        match &self.mode {
            CompiledRecoveryMode::GuardianOnly(g) => g,
        }
    }

    /// The configuration a statement binds at `epoch`.
    pub fn binding(&self, epoch: u64) -> ConfigBinding {
        ConfigBinding {
            epoch,
            config_hash: self.config_hash.clone(),
        }
    }

    /// The statement timing terms for evidence valid through
    /// `valid_until_ledger`.
    pub fn timing(&self, valid_until_ledger: u32) -> StatementTiming {
        StatementTiming {
            delay_ledgers: self.delay_ledgers,
            expiry_ledgers: self.expiry_ledgers,
            valid_until_ledger,
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::{testutils::Address as _, vec, Env};

    #[test]
    fn config_hash_is_domain_separated() {
        let e = Env::default();
        let json = Bytes::from_slice(&e, br#"{"profile":"loss"}"#);
        let mut preimage = Bytes::from_slice(&e, b"perch/recovery/config");
        preimage.append(&json);
        let h = config_hash(&e, &json);
        assert_eq!(h, e.crypto().sha256(&preimage).to_bytes());
        assert_ne!(h, e.crypto().sha256(&json).to_bytes());
    }

    #[test]
    fn accessors_follow_the_mode() {
        let e = Env::default();
        let g = CompiledGuardianSet {
            guardians: vec![&e, Address::generate(&e)],
            keys: vec![&e],
            quorum: 1,
        };
        let cfg = CompiledRecoveryConfig {
            config_hash: BytesN::from_array(&e, &[9; 32]),
            profile: RecoveryProfile::Protected,
            mode: CompiledRecoveryMode::GuardianOnly(g.clone()),
            controller: Address::generate(&e),
            baseline: None,
            replaceable: vec![&e, String::from_str(&e, "admin")],
            delay_ledgers: 10,
            expiry_ledgers: 20,
            max_cancels: 3,
        };
        assert_eq!(cfg.guardians(), &g);

        let b = cfg.binding(4);
        assert_eq!((b.epoch, b.config_hash), (4, cfg.config_hash.clone()));
        let t = cfg.timing(99);
        assert_eq!(
            (t.delay_ledgers, t.expiry_ledgers, t.valid_until_ledger),
            (10, 20, 99)
        );
    }
}
