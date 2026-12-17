//! Semantic validation of parsed policy documents.
//!
//! [`validate`] collects **all** violations rather than stopping at the first,
//! so a review tool can show the complete list in one pass. Every error names
//! the offending signer or rule.
//!
//! Address checks verify strkey shape (leading version letter, base32 charset,
//! length 56) and the CRC16 checksum, computed inline so the crate stays
//! dependency-light. A bad checksum fails validation with the same per-field
//! error as a bad shape, so `compile_doc` returns a typed `DocInvalid` rather
//! than trapping when it later decodes the address.
//!
//! Beyond the spec's enumerated checks, the same fail-closed rationale is
//! applied to a few additional ambiguity/sloppiness cases: empty signer ids
//! ([`ValidationError::EmptySignerId`]), empty rule names
//! ([`ValidationError::EmptyRuleName`]), repeated signer references within
//! an `all` or `threshold` principals list
//! ([`ValidationError::DuplicatePrincipalSigner`]), and repeated values in a
//! `string-in` predicate ([`ValidationError::DuplicateStringInValue`]).

use crate::doc::{
    ArgPred, GuardianSet, PolicyDoc, Principals, RecoveryConfig, RecoveryMode, Rule, Scope,
    SignerMethod, ZkFactor,
};
use alloc::collections::{btree_map::Entry, BTreeMap, BTreeSet};
#[cfg(not(feature = "std"))]
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::fmt;

/// The exact acknowledgement sentinel required in
/// [`crate::SelfAuthenticatingPrincipals::ack`].
pub const ACK_SENTINEL: &str = "this-policy-authenticates-or-anyone-can-fire-this-rule";

/// Maximum decoded length, in bytes, of a signer key. Generous because keys
/// are verifier-defined opaque bytes and commitment-style keys can be large.
pub const MAX_SIGNER_KEY_LEN: usize = 256;

/// Maximum length, in bytes, of a `string-prefix` prefix. Matches the
/// interpreter's fixed string buffer: a longer prefix can never be evaluated
/// there, so the whole predicate is unsatisfiable and the installed rule would
/// deny every call instead of enforcing what the document says. (A `string-in`
/// value over this length is a different case: it is one dead candidate in a
/// set that may still be satisfiable through its other values, so it is left to
/// the analyzer/runtime rather than refused here.)
pub const MAX_STRING_PRED_LEN: usize = 256;

/// A single semantic violation found by [`validate`]. Each variant names the
/// signer or rule it concerns; `Display` renders a human-readable message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// `doc.version` is not `1`. ([`crate::from_json`] already rejects this at
    /// parse time; this catches documents built in code.)
    UnsupportedVersion {
        /// The version the document declared.
        version: u32,
    },
    /// A signer's `id` is the empty string. Empty ids make principal
    /// references unreadable and are almost certainly authoring mistakes.
    EmptySignerId {
        /// The zero-based position of the offending signer in `doc.signers`.
        position: usize,
    },
    /// Two signers share the same id.
    DuplicateSignerId {
        /// The duplicated signer id.
        id: String,
    },
    /// Two signers with distinct ids resolve to the same physical key: same
    /// verifier and same decoded key material. This reads to a reviewer as
    /// two independent signers (e.g. a 2-of-2 rule) but is one key, so the
    /// rule's real threshold is lower than it appears. Compared on decoded
    /// bytes, so hex case does not hide the collision.
    DuplicateSignerKey {
        /// The later signer id that duplicates an earlier one's key.
        id: String,
        /// The earlier signer id sharing the same verifier and key.
        first_id: String,
    },
    /// A signer's `key` is not valid hex.
    InvalidSignerKeyHex {
        /// The offending signer id.
        id: String,
    },
    /// A signer's decoded key is empty or longer than
    /// [`MAX_SIGNER_KEY_LEN`] bytes.
    SignerKeyLength {
        /// The offending signer id.
        id: String,
        /// The decoded key length in bytes.
        len: usize,
    },
    /// A signer's `verifier` is not shaped like a C-address strkey
    /// (including the CRC16 checksum).
    InvalidVerifierAddress {
        /// The offending signer id.
        id: String,
        /// The malformed address string.
        address: String,
    },
    /// A signer's `verifier-name` is not spelled `<name>@<version>` with a
    /// registry name and an exact `MAJOR.MINOR.PATCH` version
    /// ([`crate::verifier::parse_verifier_name`]).
    InvalidVerifierName {
        /// The offending signer id.
        id: String,
        /// The malformed name.
        name: String,
    },
    /// A delegated signer's `address` is not shaped like a G- or C-address
    /// strkey (including the CRC16 checksum).
    InvalidDelegatedAddress {
        /// The offending signer id.
        id: String,
        /// The malformed address string.
        address: String,
    },
    /// A rule's `name` is the empty string. Every other error names the
    /// offending rule, so a nameless rule would make reports unreadable.
    EmptyRuleName {
        /// The zero-based position of the offending rule in `doc.rules`.
        position: usize,
    },
    /// Two rules share the same name.
    DuplicateRuleName {
        /// The duplicated rule name.
        name: String,
    },
    /// A `contract` scope address is not shaped like a C-address strkey
    /// (including the CRC16 checksum).
    InvalidContractAddress {
        /// The offending rule name.
        rule: String,
        /// The malformed address string.
        address: String,
    },
    /// An `all` or `threshold` principals list is empty — that would mean "no
    /// signature required", which must be said explicitly via
    /// `self-authenticating`.
    EmptyPrincipalSigners {
        /// The offending rule name.
        rule: String,
    },
    /// An `all` or `threshold` principals list references the same signer id
    /// twice. The duplicate is meaningless (a signer cannot co-sign with
    /// itself), and in a `threshold` rule it silently lowers the real quorum,
    /// so it is rejected.
    DuplicatePrincipalSigner {
        /// The offending rule name.
        rule: String,
        /// The duplicated signer id.
        id: String,
    },
    /// A principals list references a signer id that is not declared.
    UnknownSignerRef {
        /// The offending rule name.
        rule: String,
        /// The undeclared signer id that was referenced.
        id: String,
    },
    /// A `threshold` principals `m` is out of range. `m` must satisfy
    /// `1 <= m <= signers.len()`: `m == 0` would authorize with no signatures
    /// (INV-1), and an `m` above the referenced signer count can never be met.
    InvalidThreshold {
        /// The offending rule name.
        rule: String,
        /// The declared threshold `m`.
        m: u32,
        /// The referenced signer count (the N).
        n: u32,
    },
    /// A `self-authenticating` rule's `ack` is not exactly [`ACK_SENTINEL`].
    WrongAckSentinel {
        /// The offending rule name.
        rule: String,
    },
    /// A `self-authenticating` rule's `policy` is not shaped like a C-address
    /// strkey (including the CRC16 checksum).
    InvalidPolicyAddress {
        /// The offending rule name.
        rule: String,
        /// The malformed address string.
        address: String,
    },
    /// A `self-authenticating` rule's `install-param-hex` is not valid hex
    /// (empty is allowed).
    InvalidInstallParamHex {
        /// The offending rule name.
        rule: String,
    },
    /// A rule's `functions` list is present but empty — ambiguous between
    /// "no functions" and "all functions", so rejected. Omit the field to
    /// mean "all functions".
    EmptyFunctions {
        /// The offending rule name.
        rule: String,
    },
    /// A rule's `functions` list contains an empty string.
    EmptyFunctionName {
        /// The offending rule name.
        rule: String,
    },
    /// A rule's `functions` list contains a duplicate name.
    DuplicateFunction {
        /// The offending rule name.
        rule: String,
        /// The duplicated function name.
        name: String,
    },
    /// A rule's `functions` list contains a name that is not a valid Soroban
    /// `Symbol` (1–32 characters from `[a-zA-Z0-9_]`). It would panic in
    /// `Symbol::new` when lowered, so it is refused here with a typed error.
    InvalidFunctionName {
        /// The offending rule name.
        rule: String,
        /// The invalid function name.
        name: String,
    },
    /// An auth-root contract is not a valid contract-address strkey.
    InvalidAuthRootContract { rule: String, address: String },
    /// An auth-root function is not a nonempty Soroban symbol.
    InvalidAuthRootFunction { rule: String, name: String },
    /// Self-administration cannot depend on an authorization root.
    AuthRootOnSelfAdmin { rule: String },
    /// An `any-contract` rule is not an admin rule: its principals are not
    /// `all`, or it has `functions`, `args`, `not-after-ledger`, a `cap` or an
    /// `auth-root`. An `any-contract` rule reaches the account itself, so it
    /// must be the account's admin rule, which asks its signers for nothing
    /// else.
    AnyContractNotAdmin { rule: String },
    /// A rule's `args` list is present but empty — ambiguous for the same
    /// reason as [`ValidationError::EmptyFunctions`]. Omit the field to mean
    /// "unconstrained".
    EmptyArgs {
        /// The offending rule name.
        rule: String,
    },
    /// A rule constrains the same argument index twice.
    DuplicateArgIndex {
        /// The offending rule name.
        rule: String,
        /// The duplicated argument index.
        index: u32,
    },
    /// A `string-in` predicate has an empty `values` list, which can never
    /// match.
    EmptyStringInValues {
        /// The offending rule name.
        rule: String,
        /// The argument index the predicate applies to.
        index: u32,
    },
    /// A `string-in` predicate lists the same value twice. The duplicate is
    /// meaningless and suggests a copy-paste mistake.
    DuplicateStringInValue {
        /// The offending rule name.
        rule: String,
        /// The argument index the predicate applies to.
        index: u32,
        /// The duplicated value.
        value: String,
    },
    /// A `string-prefix` prefix is longer than [`MAX_STRING_PRED_LEN`] bytes,
    /// so the interpreter could never evaluate it and the whole predicate is
    /// unsatisfiable.
    StringPredicateTooLong {
        /// The offending rule name.
        rule: String,
        /// The argument index the predicate applies to.
        index: u32,
        /// The byte length of the over-long string.
        len: usize,
    },
    /// An `address-eq` predicate's address is not shaped like a C- or
    /// G-address strkey (including the CRC16 checksum).
    InvalidArgAddress {
        /// The offending rule name.
        rule: String,
        /// The argument index the predicate applies to.
        index: u32,
        /// The malformed address string.
        address: String,
    },
    /// A rule's `not-after-ledger` is `0`, which would make the rule dead on
    /// arrival. Omit the field for "no expiry". Only `0` is refused here:
    /// static validation has no ledger, so a bound that is already past
    /// relative to the applying ledger is handled at install instead — the
    /// account drops such a dead rule rather than letting OZ refuse it
    /// (`perch-smart-account`'s `rules::desired`; spec §7.5).
    ZeroNotAfterLedger {
        /// The offending rule name.
        rule: String,
    },
    /// A `cap`'s `limit` does not parse as a positive `i128`.
    InvalidCapLimit {
        /// The offending rule name.
        rule: String,
        /// The malformed limit string.
        limit: String,
    },
    /// A `cap`'s `period-ledgers` is `0`, which the OZ spending-limit policy
    /// rejects on install.
    ZeroCapPeriod {
        /// The offending rule name.
        rule: String,
    },
    /// A `cap`'s `token` is present but not shaped like a C-address strkey
    /// (including the CRC16 checksum).
    InvalidCapToken {
        /// The offending rule name.
        rule: String,
        /// The malformed token address string.
        address: String,
    },
    /// A `cap` is on a `self-admin` or `any-contract` scope,
    /// so there is no `CallContract` token for OZ `spending_limit` to meter.
    /// A capped rule must be scoped to the token contract.
    CapWithoutToken {
        /// The offending rule name.
        rule: String,
    },
    /// A `cap`'s explicit `token` differs from the rule's `contract` scope
    /// address. OZ `spending_limit` meters the token pinned by the rule's
    /// `CallContract` context type — which is the scope contract — so a
    /// differing token would silently cap a different contract than named.
    /// Omit `token` (it defaults to the scope) or set it equal to the scope.
    CapTokenMismatch {
        /// The offending rule name.
        rule: String,
        /// The cap's declared token.
        token: String,
        /// The rule's contract scope address.
        scope: String,
    },
    /// A rule is scoped to the document's own ZK adapter or membership pool.
    /// The account has no reason to authorize calls to either (the adapter
    /// is pure, and the pool's only account-facing entry point is the
    /// invoker-only `rcv_insert`), so such a rule is refused as defence in
    /// depth behind the account's reserved-name guard
    /// (`docs/recovery/spec.md` §15). A rule scoped to the controller is
    /// allowed: a perch account approves, as a guardian, recoveries at the
    /// controller it uses itself. The reserved-name guard is what protects
    /// the controller: every entry point acting on the account's own
    /// recovery state is reserved, and every other one takes a guardian's
    /// approval of another account's statement (spec §15, I1-I3).
    RuleScopedToRecoveryContract {
        /// The offending rule name.
        rule: String,
        /// The adapter or pool address it is scoped to.
        address: String,
    },
    /// `recovery.replaceable` is empty. Recovery enrolled with nothing to
    /// replace can never restore access.
    EmptyRecoveryReplaceable,
    /// `recovery.replaceable` lists the same signer id twice.
    DuplicateRecoveryReplaceable {
        /// The duplicated signer id.
        id: String,
    },
    /// `recovery.replaceable` references a signer id that is not declared.
    UnknownRecoveryReplaceableRef {
        /// The undeclared signer id that was referenced.
        id: String,
    },
    /// `recovery.delay-ledgers` is `0`, which would make the timelock
    /// meaningless (an attempt would be completable the instant its evidence
    /// is satisfied).
    ZeroRecoveryDelayLedgers,
    /// `recovery.expiry-ledgers` is `0`, which would make an authorized
    /// attempt expire immediately.
    ZeroRecoveryExpiryLedgers,
    /// `recovery.max-cancels` is `0`, which would forbid cancellation
    /// entirely — the enrolled condition must always be able to cancel a
    /// live attempt.
    ZeroRecoveryMaxCancels,
    /// `recovery.controller` is not shaped like a C-address strkey
    /// (including the CRC16 checksum).
    InvalidRecoveryController {
        /// The malformed address string.
        address: String,
    },
    /// `recovery.baseline.doc-hash` is not 64 lowercase hex characters (a
    /// SHA-256 digest).
    InvalidBaselineDocHash {
        /// The malformed hash string.
        doc_hash: String,
    },
    /// A recovery mode's guardian set is empty. Guardian-based recovery with
    /// no guardians can never satisfy quorum.
    EmptyGuardianSet,
    /// A recovery mode's guardian set lists the same address twice.
    DuplicateGuardian {
        /// The duplicated guardian address.
        address: String,
    },
    /// A recovery mode's guardian address is not shaped like a C- or
    /// G-address strkey (including the CRC16 checksum).
    InvalidGuardianAddress {
        /// The malformed address string.
        address: String,
    },
    /// A recovery mode's guardian `quorum` is out of range. Must satisfy
    /// `1 <= quorum <= guardians.len()`, mirroring [`ValidationError::InvalidThreshold`]'s
    /// rationale: zero would authorize with no guardian approvals, and a
    /// quorum above the guardian count could never be met.
    InvalidGuardianQuorum {
        /// The declared quorum.
        quorum: u32,
        /// The guardian count (the N).
        n: u32,
    },
    /// A recovery mode's `adapter` is not shaped like a C-address strkey
    /// (including the CRC16 checksum).
    InvalidRecoveryAdapter {
        /// The malformed address string.
        address: String,
    },
    /// A recovery mode's `circuit-id` is not 64 lowercase hex characters
    /// (the `sha256` of a verification key).
    InvalidCircuitId {
        /// The malformed circuit id string.
        circuit_id: String,
    },
    /// A recovery mode's `enrollment-id` is not 64 lowercase hex characters.
    InvalidEnrollmentId {
        /// The malformed enrollment id string.
        enrollment_id: String,
    },
    /// A recovery mode's `commitment` is not 64 lowercase hex characters, or
    /// encodes a value at or above the BN254 scalar modulus (a
    /// non-canonical field element).
    InvalidCommitment {
        /// The malformed commitment string.
        commitment: String,
    },
    /// A recovery mode's `pool` is not shaped like a C-address strkey
    /// (including the CRC16 checksum).
    InvalidRecoveryPool {
        /// The malformed address string.
        address: String,
    },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ValidationError as E;
        match self {
            E::UnsupportedVersion { version } => {
                write!(f, "unsupported document version {version} (expected 1)")
            }
            E::EmptySignerId { position } => {
                write!(f, "signer at position {position}: id is empty")
            }
            E::DuplicateSignerId { id } => write!(f, "duplicate signer id `{id}`"),
            E::DuplicateSignerKey { id, first_id } => write!(
                f,
                "signer `{id}` shares verifier and key material with `{first_id}` (same physical key under two ids)"
            ),
            E::InvalidSignerKeyHex { id } => {
                write!(f, "signer `{id}`: key is not valid hex")
            }
            E::SignerKeyLength { id, len } => write!(
                f,
                "signer `{id}`: decoded key length {len} outside 1..={MAX_SIGNER_KEY_LEN} bytes"
            ),
            E::InvalidVerifierAddress { id, address } => write!(
                f,
                "signer `{id}`: verifier `{address}` is not a C-address strkey"
            ),
            E::InvalidVerifierName { id, name } => write!(
                f,
                "signer `{id}`: verifier-name `{name}` is not `<name>@<MAJOR>.<MINOR>.<PATCH>`"
            ),
            E::InvalidDelegatedAddress { id, address } => write!(
                f,
                "signer `{id}`: delegated address `{address}` is not a G- or C-address strkey"
            ),
            E::EmptyRuleName { position } => {
                write!(f, "rule at position {position}: name is empty")
            }
            E::DuplicateRuleName { name } => write!(f, "duplicate rule name `{name}`"),
            E::InvalidContractAddress { rule, address } => write!(
                f,
                "rule `{rule}`: contract scope address `{address}` is not a C-address strkey"
            ),
            E::EmptyPrincipalSigners { rule } => {
                write!(f, "rule `{rule}`: principals list is empty")
            }
            E::DuplicatePrincipalSigner { rule, id } => {
                write!(f, "rule `{rule}`: principals list repeats signer `{id}`")
            }
            E::UnknownSignerRef { rule, id } => {
                write!(f, "rule `{rule}`: references undeclared signer `{id}`")
            }
            E::InvalidThreshold { rule, m, n } => write!(
                f,
                "rule `{rule}`: threshold m={m} out of range 1..={n} (referenced signer count)"
            ),
            E::WrongAckSentinel { rule } => write!(
                f,
                "rule `{rule}`: self-authenticating ack must be exactly `{ACK_SENTINEL}`"
            ),
            E::InvalidPolicyAddress { rule, address } => write!(
                f,
                "rule `{rule}`: policy `{address}` is not a C-address strkey"
            ),
            E::InvalidInstallParamHex { rule } => {
                write!(f, "rule `{rule}`: install-param-hex is not valid hex")
            }
            E::EmptyFunctions { rule } => write!(
                f,
                "rule `{rule}`: functions list is present but empty (omit it for all functions)"
            ),
            E::EmptyFunctionName { rule } => {
                write!(f, "rule `{rule}`: functions list contains an empty name")
            }
            E::DuplicateFunction { rule, name } => {
                write!(f, "rule `{rule}`: duplicate function `{name}`")
            }
            E::InvalidFunctionName { rule, name } => {
                write!(f, "rule `{rule}`: function `{name}` is not a valid Soroban Symbol")
            }
            E::InvalidAuthRootContract { rule, address } => write!(f, "rule `{rule}`: auth-root contract `{address}` is not a C-address strkey"),
            E::InvalidAuthRootFunction { rule, name } => write!(f, "rule `{rule}`: auth-root function `{name}` is not a valid Soroban Symbol"),
            E::AuthRootOnSelfAdmin { rule } => write!(f, "rule `{rule}`: self-admin cannot carry auth-root"),
            E::AnyContractNotAdmin { rule } => write!(
                f,
                "rule `{rule}`: an any-contract rule must be an admin rule (`all` principals, no functions, args, not-after-ledger, cap or auth-root)"
            ),
            E::EmptyArgs { rule } => write!(
                f,
                "rule `{rule}`: args list is present but empty (omit it for unconstrained)"
            ),
            E::DuplicateArgIndex { rule, index } => {
                write!(f, "rule `{rule}`: duplicate arg constraint for index {index}")
            }
            E::EmptyStringInValues { rule, index } => write!(
                f,
                "rule `{rule}`: string-in at arg {index} has an empty values list"
            ),
            E::DuplicateStringInValue { rule, index, value } => write!(
                f,
                "rule `{rule}`: string-in at arg {index} repeats value `{value}`"
            ),
            E::StringPredicateTooLong { rule, index, len } => write!(
                f,
                "rule `{rule}`: string predicate at arg {index} is {len} bytes, \
                 over the {MAX_STRING_PRED_LEN}-byte limit"
            ),
            E::InvalidArgAddress {
                rule,
                index,
                address,
            } => write!(
                f,
                "rule `{rule}`: address-eq at arg {index}: `{address}` is not a C- or G-address strkey"
            ),
            E::ZeroNotAfterLedger { rule } => {
                write!(
                    f,
                    "rule `{rule}`: not-after-ledger is 0 (omit it for no expiry)"
                )
            }
            E::InvalidCapLimit { rule, limit } => {
                write!(f, "rule `{rule}`: cap limit `{limit}` is not a positive i128")
            }
            E::ZeroCapPeriod { rule } => {
                write!(f, "rule `{rule}`: cap period-ledgers is 0")
            }
            E::InvalidCapToken { rule, address } => {
                write!(f, "rule `{rule}`: cap token `{address}` is not a C-address")
            }
            E::CapWithoutToken { rule } => write!(
                f,
                "rule `{rule}`: cap on a non-contract scope has no token to meter (scope the rule to the token contract)"
            ),
            E::CapTokenMismatch { rule, token, scope } => write!(
                f,
                "rule `{rule}`: cap token `{token}` differs from the contract scope `{scope}` (omit it or set it equal)"
            ),
            E::RuleScopedToRecoveryContract { rule, address } => write!(
                f,
                "rule `{rule}`: scoped to the document's own ZK adapter or pool `{address}`"
            ),
            E::EmptyRecoveryReplaceable => write!(
                f,
                "recovery: replaceable is empty (nothing for recovery to restore)"
            ),
            E::DuplicateRecoveryReplaceable { id } => {
                write!(f, "recovery: replaceable repeats signer `{id}`")
            }
            E::UnknownRecoveryReplaceableRef { id } => write!(
                f,
                "recovery: replaceable references undeclared signer `{id}`"
            ),
            E::ZeroRecoveryDelayLedgers => write!(f, "recovery: delay-ledgers is 0"),
            E::ZeroRecoveryExpiryLedgers => write!(f, "recovery: expiry-ledgers is 0"),
            E::ZeroRecoveryMaxCancels => write!(f, "recovery: max-cancels is 0"),
            E::InvalidRecoveryController { address } => write!(
                f,
                "recovery: controller `{address}` is not a C-address strkey"
            ),
            E::InvalidBaselineDocHash { doc_hash } => write!(
                f,
                "recovery: baseline doc-hash `{doc_hash}` is not 64 lowercase hex characters"
            ),
            E::EmptyGuardianSet => write!(f, "recovery: guardian set is empty"),
            E::DuplicateGuardian { address } => {
                write!(f, "recovery: duplicate guardian `{address}`")
            }
            E::InvalidGuardianAddress { address } => write!(
                f,
                "recovery: guardian `{address}` is not a C- or G-address strkey"
            ),
            E::InvalidGuardianQuorum { quorum, n } => write!(
                f,
                "recovery: guardian quorum={quorum} out of range 1..={n} (guardian count)"
            ),
            E::InvalidRecoveryAdapter { address } => write!(
                f,
                "recovery: adapter `{address}` is not a C-address strkey"
            ),
            E::InvalidCircuitId { circuit_id } => write!(
                f,
                "recovery: circuit-id `{circuit_id}` is not 64 lowercase hex characters"
            ),
            E::InvalidEnrollmentId { enrollment_id } => write!(
                f,
                "recovery: enrollment-id `{enrollment_id}` is not 64 lowercase hex characters"
            ),
            E::InvalidCommitment { commitment } => write!(
                f,
                "recovery: commitment `{commitment}` is not a canonical BN254 field element in 64 lowercase hex characters"
            ),
            E::InvalidRecoveryPool { address } => {
                write!(f, "recovery: pool `{address}` is not a C-address strkey")
            }
        }
    }
}

impl core::error::Error for ValidationError {}

/// Strkey check: length 56, base32 alphabet (`A-Z2-7`), a leading version
/// letter from `leads`, and a valid CRC16 checksum.
fn is_strkey_shape(s: &str, leads: &[u8]) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 56
        && leads.contains(&bytes[0])
        && bytes.iter().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
        && strkey_checksum_ok(bytes)
}

/// A valid Soroban `Symbol`: 1–32 bytes from `[a-zA-Z0-9_]`. A function name
/// outside this set panics in `Symbol::new` during lowering, so it is rejected
/// at validation instead.
fn is_valid_symbol(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_'))
}

/// Verify a 56-char base32 strkey's CRC16-XModem checksum, computed inline (no
/// dependency). The caller has checked the shape; this base32-decodes the 35
/// bytes and checks the trailing little-endian checksum over the first 33.
fn strkey_checksum_ok(bytes: &[u8]) -> bool {
    if bytes.len() != 56 {
        return false;
    }
    let mut data = [0u8; 35];
    let (mut buf, mut bits, mut out) = (0u32, 0u32, 0usize);
    for &c in bytes {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return false,
        };
        buf = (buf << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if out >= 35 {
                return false;
            }
            data[out] = (buf >> bits) as u8;
            out += 1;
        }
    }
    if out != 35 {
        return false;
    }
    let want = u16::from_le_bytes([data[33], data[34]]);
    let mut crc: u16 = 0;
    for &b in &data[..33] {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc == want
}

/// Whether `s` is shaped like a contract address strkey (`C...`, 56 chars,
/// base32 alphabet, valid CRC16 checksum).
#[must_use]
pub fn is_contract_address_shape(s: &str) -> bool {
    is_strkey_shape(s, b"C")
}

/// Whether `s` is shaped like a contract (`C...`) or account (`G...`) address
/// strkey, including its CRC16 checksum.
#[must_use]
pub fn is_address_shape(s: &str) -> bool {
    is_strkey_shape(s, b"CG")
}

/// Validate a document, collecting **every** violation.
///
/// # Errors
///
/// Returns the complete list of [`ValidationError`]s if any check fails; the
/// list is never empty on `Err`.
pub fn validate(doc: &PolicyDoc) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();

    if doc.version != 1 {
        errors.push(ValidationError::UnsupportedVersion {
            version: doc.version,
        });
    }

    let mut seen_signer_ids: BTreeSet<&str> = BTreeSet::new();
    // Keyed on (verifier, decoded key bytes) so the same physical key under
    // two ids is caught regardless of hex case; maps to the first id seen.
    let mut seen_key_material: BTreeMap<(&str, Vec<u8>), &str> = BTreeMap::new();
    // Delegated identity is the address itself; maps to the first id seen.
    let mut seen_delegated: BTreeMap<&str, &str> = BTreeMap::new();
    for (position, signer) in doc.signers.iter().enumerate() {
        if signer.id.is_empty() {
            errors.push(ValidationError::EmptySignerId { position });
        } else if !seen_signer_ids.insert(&signer.id) {
            errors.push(ValidationError::DuplicateSignerId {
                id: signer.id.clone(),
            });
        }
        match &signer.method {
            SignerMethod::External {
                verifier,
                key,
                verifier_name,
            } => {
                if let Some(name) = verifier_name {
                    if crate::verifier::parse_verifier_name(name).is_none() {
                        errors.push(ValidationError::InvalidVerifierName {
                            id: signer.id.clone(),
                            name: name.clone(),
                        });
                    }
                }
                match hex::decode(key) {
                    Err(_) => errors.push(ValidationError::InvalidSignerKeyHex {
                        id: signer.id.clone(),
                    }),
                    Ok(decoded) => {
                        if decoded.is_empty() || decoded.len() > MAX_SIGNER_KEY_LEN {
                            errors.push(ValidationError::SignerKeyLength {
                                id: signer.id.clone(),
                                len: decoded.len(),
                            });
                        }
                        match seen_key_material.entry((verifier, decoded)) {
                            Entry::Occupied(first) => {
                                errors.push(ValidationError::DuplicateSignerKey {
                                    id: signer.id.clone(),
                                    first_id: (*first.get()).to_string(),
                                });
                            }
                            Entry::Vacant(slot) => {
                                slot.insert(&signer.id);
                            }
                        }
                    }
                }
                if !is_contract_address_shape(verifier) {
                    errors.push(ValidationError::InvalidVerifierAddress {
                        id: signer.id.clone(),
                        address: verifier.clone(),
                    });
                }
            }
            SignerMethod::Delegated { address } => {
                if !is_address_shape(address) {
                    errors.push(ValidationError::InvalidDelegatedAddress {
                        id: signer.id.clone(),
                        address: address.clone(),
                    });
                }
                // Same physical identity under two ids — the delegated
                // analogue of DuplicateSignerKey (an address IS the key).
                match seen_delegated.entry(address) {
                    Entry::Occupied(first) => {
                        errors.push(ValidationError::DuplicateSignerKey {
                            id: signer.id.clone(),
                            first_id: (*first.get()).to_string(),
                        });
                    }
                    Entry::Vacant(slot) => {
                        slot.insert(&signer.id);
                    }
                }
            }
        }
    }

    // All declared ids (duplicates included) are valid reference targets;
    // the duplication itself is already reported above.
    let declared: BTreeSet<&str> = doc.signers.iter().map(|s| s.id.as_str()).collect();

    let mut seen_rule_names: BTreeSet<&str> = BTreeSet::new();
    for (position, rule) in doc.rules.iter().enumerate() {
        if rule.name.is_empty() {
            errors.push(ValidationError::EmptyRuleName { position });
        } else if !seen_rule_names.insert(&rule.name) {
            errors.push(ValidationError::DuplicateRuleName {
                name: rule.name.clone(),
            });
        }
        validate_rule(rule, &declared, &mut errors);
    }

    if let Some(recovery) = &doc.recovery {
        validate_recovery(recovery, &declared, &mut errors);
        validate_rules_avoid_zk_contracts(doc, recovery, &mut errors);
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Shared signer-list checks for `all` and `threshold` principals: the list is
/// non-empty, references no id twice, and every id is declared. A `threshold`
/// rule layers its `1 <= m <= N` range check on top of these.
fn validate_principal_signers(
    rule: &str,
    signers: &[String],
    declared: &BTreeSet<&str>,
    errors: &mut Vec<ValidationError>,
) {
    if signers.is_empty() {
        errors.push(ValidationError::EmptyPrincipalSigners {
            rule: rule.to_string(),
        });
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for id in signers {
        if !seen.insert(id) {
            errors.push(ValidationError::DuplicatePrincipalSigner {
                rule: rule.to_string(),
                id: id.clone(),
            });
        }
        if !declared.contains(id.as_str()) {
            errors.push(ValidationError::UnknownSignerRef {
                rule: rule.to_string(),
                id: id.clone(),
            });
        }
    }
}

/// Validate one rule's scope, principals, functions, args, and expiry.
fn validate_rule(rule: &Rule, declared: &BTreeSet<&str>, errors: &mut Vec<ValidationError>) {
    let name = || rule.name.clone();

    match &rule.scope {
        Scope::Contract(scope) => {
            if !is_contract_address_shape(&scope.address) {
                errors.push(ValidationError::InvalidContractAddress {
                    rule: name(),
                    address: scope.address.clone(),
                });
            }
        }
        Scope::SelfAdmin(_) => {}
        Scope::AnyContract(_) => {
            // rule-eval's `is_admin_rule`: `all` principals and no limit.
            let unconditional = matches!(rule.principals, Principals::All(_))
                && rule.functions.is_none()
                && rule.args.is_none()
                && rule.not_after_ledger.is_none()
                && rule.cap.is_none()
                && rule.auth_root.is_none();
            if !unconditional {
                errors.push(ValidationError::AnyContractNotAdmin { rule: name() });
            }
        }
    }

    if let Some(root) = &rule.auth_root {
        if !is_contract_address_shape(&root.contract) {
            errors.push(ValidationError::InvalidAuthRootContract {
                rule: name(),
                address: root.contract.clone(),
            });
        }
        if !is_valid_symbol(&root.function) {
            errors.push(ValidationError::InvalidAuthRootFunction {
                rule: name(),
                name: root.function.clone(),
            });
        }
        if matches!(rule.scope, Scope::SelfAdmin(_)) {
            errors.push(ValidationError::AuthRootOnSelfAdmin { rule: name() });
        }
    }

    match &rule.principals {
        Principals::All(all) => {
            validate_principal_signers(&rule.name, &all.signers, declared, errors);
        }
        Principals::Threshold(t) => {
            validate_principal_signers(&rule.name, &t.signers, declared, errors);
            // INV-1: `m` must be at least 1 (no zero-signature quorum) and at
            // most N (the referenced signer count), mirroring OZ
            // `simple_threshold`'s `1 <= M <= N` install invariant.
            if t.m == 0 || (t.m as usize) > t.signers.len() {
                errors.push(ValidationError::InvalidThreshold {
                    rule: name(),
                    m: t.m,
                    n: t.signers.len() as u32,
                });
            }
        }
        Principals::SelfAuthenticating(sa) => {
            if sa.ack != ACK_SENTINEL {
                errors.push(ValidationError::WrongAckSentinel { rule: name() });
            }
            if !is_contract_address_shape(&sa.policy) {
                errors.push(ValidationError::InvalidPolicyAddress {
                    rule: name(),
                    address: sa.policy.clone(),
                });
            }
            if hex::decode(&sa.install_param_hex).is_err() {
                errors.push(ValidationError::InvalidInstallParamHex { rule: name() });
            }
        }
    }

    if let Some(functions) = &rule.functions {
        if functions.is_empty() {
            errors.push(ValidationError::EmptyFunctions { rule: name() });
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for func in functions {
            if func.is_empty() {
                errors.push(ValidationError::EmptyFunctionName { rule: name() });
            } else if !is_valid_symbol(func) {
                errors.push(ValidationError::InvalidFunctionName {
                    rule: name(),
                    name: func.clone(),
                });
            }
            if !seen.insert(func) {
                errors.push(ValidationError::DuplicateFunction {
                    rule: name(),
                    name: func.clone(),
                });
            }
        }
    }

    if let Some(args) = &rule.args {
        if args.is_empty() {
            errors.push(ValidationError::EmptyArgs { rule: name() });
        }
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        for constraint in args {
            if !seen.insert(constraint.index) {
                errors.push(ValidationError::DuplicateArgIndex {
                    rule: name(),
                    index: constraint.index,
                });
            }
            match &constraint.pred {
                ArgPred::StringIn(pred) => {
                    if pred.values.is_empty() {
                        errors.push(ValidationError::EmptyStringInValues {
                            rule: name(),
                            index: constraint.index,
                        });
                    }
                    let mut seen: BTreeSet<&str> = BTreeSet::new();
                    for value in &pred.values {
                        if !seen.insert(value) {
                            errors.push(ValidationError::DuplicateStringInValue {
                                rule: name(),
                                index: constraint.index,
                                value: value.clone(),
                            });
                        }
                        // An over-long `string-in` value is not refused: see
                        // `MAX_STRING_PRED_LEN`.
                    }
                }
                ArgPred::StringPrefix(pred) => {
                    if pred.prefix.len() > MAX_STRING_PRED_LEN {
                        errors.push(ValidationError::StringPredicateTooLong {
                            rule: name(),
                            index: constraint.index,
                            len: pred.prefix.len(),
                        });
                    }
                }
                ArgPred::AddressEq(pred) => {
                    if !is_address_shape(&pred.address) {
                        errors.push(ValidationError::InvalidArgAddress {
                            rule: name(),
                            index: constraint.index,
                            address: pred.address.clone(),
                        });
                    }
                }
                ArgPred::IsSelf(_) | ArgPred::U32Eq(_) => {}
            }
        }
    }

    if rule.not_after_ledger == Some(0) {
        errors.push(ValidationError::ZeroNotAfterLedger { rule: name() });
    }

    if let Some(cap) = &rule.cap {
        if cap.limit.parse::<i128>().map(|v| v <= 0).unwrap_or(true) {
            errors.push(ValidationError::InvalidCapLimit {
                rule: name(),
                limit: cap.limit.clone(),
            });
        }
        if cap.period_ledgers == 0 {
            errors.push(ValidationError::ZeroCapPeriod { rule: name() });
        }
        // OZ `spending_limit` meters the token pinned by the rule's
        // `CallContract` context type — the rule's scope contract. So a capped
        // rule must be contract-scoped, and an explicit `token` must equal that
        // scope; otherwise the cap would silently meter a different contract.
        match &rule.scope {
            Scope::Contract(scope) => match &cap.token {
                Some(token) if !is_contract_address_shape(token) => {
                    errors.push(ValidationError::InvalidCapToken {
                        rule: name(),
                        address: token.clone(),
                    });
                }
                Some(token) if token != &scope.address => {
                    errors.push(ValidationError::CapTokenMismatch {
                        rule: name(),
                        token: token.clone(),
                        scope: scope.address.clone(),
                    });
                }
                // `None` (denominate in the scope) or `token == scope`: ok.
                _ => {}
            },
            Scope::SelfAdmin(_) | Scope::AnyContract(_) => {
                errors.push(ValidationError::CapWithoutToken { rule: name() });
            }
        }
    }
}

/// Refuse rules scoped to the document's own ZK adapter or pool (see
/// [`ValidationError::RuleScopedToRecoveryContract`]).
fn validate_rules_avoid_zk_contracts(
    doc: &PolicyDoc,
    r: &RecoveryConfig,
    errors: &mut Vec<ValidationError>,
) {
    let zk = match &r.mode {
        RecoveryMode::GuardianOnly(_) => return,
        RecoveryMode::ZkOnly(z) | RecoveryMode::Combined(_, z) => z,
    };
    for rule in &doc.rules {
        if let Scope::Contract(scope) = &rule.scope {
            if scope.address == zk.adapter || scope.address == zk.pool {
                errors.push(ValidationError::RuleScopedToRecoveryContract {
                    rule: rule.name.clone(),
                    address: scope.address.clone(),
                });
            }
        }
    }
}

/// Whether `s` is 64 lowercase hex characters — the shape of a SHA-256 digest
/// as [`RecoveryConfig`]'s baseline commitment stores it.
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate a document's recovery configuration, if any.
fn validate_recovery(
    r: &RecoveryConfig,
    declared: &BTreeSet<&str>,
    errors: &mut Vec<ValidationError>,
) {
    if r.replaceable.is_empty() {
        errors.push(ValidationError::EmptyRecoveryReplaceable);
    }
    let mut seen_replaceable: BTreeSet<&str> = BTreeSet::new();
    for id in &r.replaceable {
        if !seen_replaceable.insert(id) {
            errors.push(ValidationError::DuplicateRecoveryReplaceable { id: id.clone() });
        }
        if !declared.contains(id.as_str()) {
            errors.push(ValidationError::UnknownRecoveryReplaceableRef { id: id.clone() });
        }
    }

    if r.delay_ledgers == 0 {
        errors.push(ValidationError::ZeroRecoveryDelayLedgers);
    }
    if r.expiry_ledgers == 0 {
        errors.push(ValidationError::ZeroRecoveryExpiryLedgers);
    }
    if r.max_cancels == 0 {
        errors.push(ValidationError::ZeroRecoveryMaxCancels);
    }

    if !is_contract_address_shape(&r.controller) {
        errors.push(ValidationError::InvalidRecoveryController {
            address: r.controller.clone(),
        });
    }

    if let Some(baseline) = &r.baseline {
        if !is_sha256_hex(&baseline.doc_hash) {
            errors.push(ValidationError::InvalidBaselineDocHash {
                doc_hash: baseline.doc_hash.clone(),
            });
        }
    }

    match &r.mode {
        RecoveryMode::GuardianOnly(g) => validate_guardian_set(g, errors),
        RecoveryMode::ZkOnly(z) => validate_zk_factor(z, errors),
        RecoveryMode::Combined(g, z) => {
            validate_guardian_set(g, errors);
            validate_zk_factor(z, errors);
        }
    }
}

/// Shared checks for a [`GuardianSet`]: non-empty, no repeated address, every
/// address address-shaped, and `1 <= quorum <= guardians.len()` (mirroring
/// [`Principals::Threshold`]'s INV-1 rationale — a zero quorum authorizes
/// with no approvals; a quorum above the guardian count could never be met).
fn validate_guardian_set(g: &GuardianSet, errors: &mut Vec<ValidationError>) {
    if g.guardians.is_empty() {
        errors.push(ValidationError::EmptyGuardianSet);
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for addr in &g.guardians {
        if !seen.insert(addr) {
            errors.push(ValidationError::DuplicateGuardian {
                address: addr.clone(),
            });
        }
        if !is_address_shape(addr) {
            errors.push(ValidationError::InvalidGuardianAddress {
                address: addr.clone(),
            });
        }
    }
    if g.quorum == 0 || (g.quorum as usize) > g.guardians.len() {
        errors.push(ValidationError::InvalidGuardianQuorum {
            quorum: g.quorum,
            n: g.guardians.len() as u32,
        });
    }
}

/// The BN254 scalar field modulus `r`, as 64 lowercase hex characters.
/// Fixed-width lowercase hex compares in the same order as the number.
const BN254_SCALAR_MODULUS_HEX: &str =
    "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";

/// Shared checks for a [`ZkFactor`]: adapter and pool are C-address shaped,
/// the circuit and enrollment ids are 32-byte lowercase hex, and the
/// commitment is a canonical field element in 32-byte lowercase hex.
fn validate_zk_factor(z: &ZkFactor, errors: &mut Vec<ValidationError>) {
    if !is_contract_address_shape(&z.adapter) {
        errors.push(ValidationError::InvalidRecoveryAdapter {
            address: z.adapter.clone(),
        });
    }
    if !is_sha256_hex(&z.circuit_id) {
        errors.push(ValidationError::InvalidCircuitId {
            circuit_id: z.circuit_id.clone(),
        });
    }
    if !is_contract_address_shape(&z.pool) {
        errors.push(ValidationError::InvalidRecoveryPool {
            address: z.pool.clone(),
        });
    }
    if !is_sha256_hex(&z.enrollment_id) {
        errors.push(ValidationError::InvalidEnrollmentId {
            enrollment_id: z.enrollment_id.clone(),
        });
    }
    if !is_sha256_hex(&z.commitment) || z.commitment.as_str() >= BN254_SCALAR_MODULUS_HEX {
        errors.push(ValidationError::InvalidCommitment {
            commitment: z.commitment.clone(),
        });
    }
}
