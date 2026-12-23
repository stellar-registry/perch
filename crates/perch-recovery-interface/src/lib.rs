//! `perch-recovery-interface`: the **one recovery statement** that every
//! piece of perch's recovery stack binds evidence to, its canonical byte
//! encoding, and the cross-contract interfaces between the recovery
//! controller and the account.
//!
//! The authoritative behaviour (states, transitions, who may authorize what,
//! which document changes a recovery may make) is `docs/recovery/spec.md`.
//! This crate is the code half of that spec's §4 (the recovery statement),
//! and of the byte layouts in `docs/recovery/statement.md`. It holds no
//! state and exports no contract entry point, so the controller and the
//! account can both link it without linking each other (no circular
//! build-time pins).
//!
//! - [`statement`]: [`RecoveryStatement`], its action domains, its canonical
//!   encoding and SHA-256 digest. Guardian evidence binds this digest.
//! - [`credential`]: canonical credential fingerprints (what revocation
//!   compares) and the replacement set a recovery attempt declares.
//! - [`fragment`]: hashes over fragments of a canonical document, such as
//!   the per-rule hash interpreter programs carry as provenance.
//! - `zk` (feature `zk`, off by default): the boundary of the retired ZK
//!   adapter and membership pool. Only those crates enable it; the
//!   controller and the account never link it.
//! - [`config`]: the compiled recovery configuration the doc compiler
//!   emits and the controller stores, with its `config_hash`.
//! - [`controller`]: the invoker-only hooks the account calls on its
//!   controller (`rcv_sync`, `rcv_cancel`, `rcv_upgrade`, `rcv_install`,
//!   `rcv_complete`), their arguments and outcomes, and `RecoveryError`.
//! - [`account`]: account-side constants the spec fixes (the upgrade delay,
//!   the invoker-only and guardian-approval function names) and the account
//!   surface the controller calls (views and the `rcv_gate` freeze mirror).
#![no_std]

mod encode;

pub mod account;
pub mod config;
pub mod controller;
pub mod credential;
pub mod fragment;
pub mod statement;
#[cfg(feature = "zk")]
pub mod zk;

pub use encode::{address_payload, AddressKind};
pub use statement::{
    AttemptSubject, CancelSubject, ConfigBinding, ConfigChange, RecoveryAction, RecoveryStatement,
    StatementError, StatementSubject, StatementTiming, UpgradeSubject,
};
