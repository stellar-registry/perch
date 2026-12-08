//! Deployable ML-DSA-65 verifier: the on-chain contract a post-quantum signer
//! names as the `verifier` half of `Signer::External(verifier, key)`.
//!
//! ML-DSA-65 is FIPS 204's lattice signature at NIST security category 3. It
//! is verified by the host's `verify_sig_ml_dsa_65` (CAP-0087, protocol 30),
//! so this contract only decodes and checks its input. It is the one Perch
//! contract built on soroban-sdk 30, and a host before protocol 30 refuses to
//! load it.
//!
//! # Encoding
//!
//! - **Key.** A signer's `key` (`key_data`) is `sha256(public_key)`, 32 bytes.
//!   An encoded ML-DSA-65 public key is 1,952 bytes and OZ caps an external
//!   signer's key at 256 (`MAX_EXTERNAL_KEY_SIZE`), so the signer holds a
//!   commitment and every signature carries the key it commits to. The
//!   encoding is a bijection (every 10-bit `t1` coefficient is in range), so
//!   one key has one commitment, which is also its canonical form.
//! - **Signature.** `sig_data` is the XDR of [`MlDsaSigData`]: the encoded
//!   public key and the 3,309-byte signature.
//! - **Message.** The signature is pure `ML-DSA.Sign` (not HashML-DSA) with
//!   the context string [`SIG_CONTEXT`] over the 32-byte digest the account
//!   hands its verifiers as `signature_payload`: OZ's rule-bound digest,
//!   `sha256(payload || xdr(context_rule_ids))`, whose `payload` a perch
//!   account first binds to its own address
//!   (`perch_smart_account::bind_signature_payload_for_account`). Hedged and
//!   deterministic signatures both verify.
//!
//! This is the format of Nido's ML-DSA verifier and its SDK encoder
//! (`@noble/post-quantum` signing), and of perch-mldsa-verifier 0.1, which
//! verified in guest wasm: one key and one signature work under any of them;
//! the context string names Nido for that reason.
//!
//! # Refusals
//!
//! Malformed input traps with an [`MlDsaVerifierError`], as OZ's `Verifier`
//! asks. A key the commitment does not name returns `false`, before any
//! signature check. A well-formed signature that does not verify traps in the
//! host with `Error(Crypto, InvalidInput)`, as the host's ed25519 check does
//! for Perch's ed25519 verifier, so `verify` returns `true` only for one that
//! does. A caller's `try_call` sees that trap as `Error(Context,
//! InvalidAction)`, as it sees every host error; the account calls `verify`
//! directly, so either way its `__check_auth` fails. Undecodable
//! `sig_data` XDR traps in the host before the contract sees it, and a
//! `key_data` that is not 32 bytes traps converting the argument.
//! `MlDsaSigData` is not in the contract spec (no entry point takes it as a
//! typed argument), so [`PerchMlDsaVerifier::verify`]'s spec doc spells out
//! its encoding.
//!
//! The entry points are OZ's `stellar_accounts::verifiers::Verifier`
//! interface, implemented directly rather than through the trait because
//! stellar-accounts is built on soroban-sdk 29.
//!
//! Constructorless and stateless, with no admin and no upgrade path: every
//! instance of one wasm verifies identically, so it is deployed
//! content-addressed (`deploy_stateless`) and shared by every account. No
//! other contract pins it.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, xdr::FromXdr, Bytes,
    BytesN, Env, Vec,
};

/// Length of an encoded ML-DSA-65 public key.
pub const PUBLIC_KEY_LEN: usize = 1952;
/// Length of an ML-DSA-65 signature.
pub const SIGNATURE_LEN: usize = 3309;
/// Length of the message every signature is over: the account's auth digest.
pub const PAYLOAD_LEN: usize = 32;
/// The FIPS 204 context string every signature binds. It separates these
/// signatures from any other use of the same key; the signer passes it too.
pub const SIG_CONTEXT: &[u8] = b"nido-mldsa-v1";

/// What an ML-DSA signer submits as `sig_data`, XDR-encoded.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MlDsaSigData {
    /// The encoded ML-DSA-65 public key (1952 bytes), whose sha256 is the
    /// signer's key.
    pub public_key: Bytes,
    /// The ML-DSA-65 signature (3309 bytes) over the 32-byte auth digest, with
    /// context "nido-mldsa-v1".
    pub signature: Bytes,
}

/// Why `verify` refused its input as malformed.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum MlDsaVerifierError {
    /// `signature_payload` is not 32 bytes.
    PayloadLength = 1,
    /// `sig_data` is the XDR of something other than `MlDsaSigData`.
    SigDataEncoding = 2,
    /// The public key in `sig_data` is not 1952 bytes.
    PublicKeyLength = 3,
    /// The signature in `sig_data` is not 3309 bytes.
    SignatureLength = 4,
}

#[contract]
pub struct PerchMlDsaVerifier;

#[contractimpl]
impl PerchMlDsaVerifier {
    /// Whether `sig_data` proves the key `key_data` names signed `signature_payload`.
    ///
    /// `key_data` is the sha256 of an encoded ML-DSA-65 public key. `sig_data` is
    /// the XDR of `MlDsaSigData`, the map { public_key: Bytes (1952),
    /// signature: Bytes (3309) }. True when `public_key` hashes to `key_data`
    /// and `signature` is its FIPS 204 ML-DSA-65 signature (pure, context
    /// "nido-mldsa-v1") over the 32-byte `signature_payload`; false when
    /// `public_key` does not hash to `key_data`. A signature that does not
    /// verify traps in the host (Crypto, InvalidInput), and malformed input
    /// traps (`MlDsaVerifierError`).
    pub fn verify(
        e: &Env,
        signature_payload: Bytes,
        key_data: BytesN<32>,
        sig_data: Bytes,
    ) -> bool {
        if signature_payload.len() as usize != PAYLOAD_LEN {
            panic_with_error!(e, MlDsaVerifierError::PayloadLength);
        }
        let sig = MlDsaSigData::from_xdr(e, &sig_data)
            .unwrap_or_else(|_| panic_with_error!(e, MlDsaVerifierError::SigDataEncoding));
        let public_key = BytesN::<PUBLIC_KEY_LEN>::try_from(&sig.public_key)
            .unwrap_or_else(|_| panic_with_error!(e, MlDsaVerifierError::PublicKeyLength));
        let signature = BytesN::<SIGNATURE_LEN>::try_from(&sig.signature)
            .unwrap_or_else(|_| panic_with_error!(e, MlDsaVerifierError::SignatureLength));
        if key_commitment(e, &sig.public_key) != key_data {
            return false;
        }
        e.crypto().ml_dsa_65_verify(
            &public_key,
            &signature_payload,
            &signature,
            &Bytes::from_slice(e, SIG_CONTEXT),
        );
        true
    }

    /// The key's canonical form: the 32-byte commitment itself. One public key
    /// has one encoding and so one commitment; OZ compares these to detect
    /// duplicate signers. A key of any other length traps.
    pub fn canonicalize_key(_e: &Env, key_data: BytesN<32>) -> Bytes {
        key_data.into()
    }

    /// `canonicalize_key` for each key, in input order.
    pub fn batch_canonicalize_key(e: &Env, keys_data: Vec<BytesN<32>>) -> Vec<Bytes> {
        Vec::from_iter(e, keys_data.iter().map(Bytes::from))
    }
}

/// The signer key (`key_data`) for an encoded ML-DSA-65 public key.
pub fn key_commitment(e: &Env, public_key: &Bytes) -> BytesN<32> {
    e.crypto().sha256(public_key).to_bytes()
}

#[cfg(test)]
mod test;
