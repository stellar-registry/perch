//! An ML-DSA-65 key guardian (spec D17) and the released verifier it names.
//!
//! The verifier is perch-mldsa-verifier 0.1.1 as released, which verifies in
//! guest wasm. The crate's own source verifies with the protocol-30 host
//! function, which this workspace's protocol-29 test host cannot run
//! (`mldsa_signer.rs`); its key commitment, signature encoding and context
//! are 0.1.1's.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as _};
use perch_recovery::{EvidenceDomain, RecoveryError};
use perch_recovery_interface::StatementSubject;
use soroban_sdk::xdr::ToXdr;
use soroban_sdk::{contracttype, Address, Bytes, BytesN, Env, InvokeError};

use super::{KeyGuardianDecl, World};

/// A controller call's refusal, as the try-client returns it.
pub type Refusal = Result<(), Result<RecoveryError, InvokeError>>;

/// The released verifier, deployed and named in the world's
/// `perch/verifiers` like any verified verifier.
pub fn deploy_verifier(w: &World) -> Address {
    perch_testkit::verifiers::deploy_wasm_named(
        &w.env,
        VERIFIER,
        &std::format!("{VERIFIER_PACKAGE}@{VERIFIER_VERSION}"),
    )
}

/// Three key guardians, the keys every key-guardian suite uses.
pub fn guardians() -> [MlDsaGuardian; 3] {
    [
        MlDsaGuardian::new(1),
        MlDsaGuardian::new(2),
        MlDsaGuardian::new(3),
    ]
}

/// perch-mldsa-verifier 0.1.1's release wasm (GitHub release
/// `perch-mldsa-verifier-v0.1.1`).
pub const VERIFIER: &[u8] = include_bytes!("../fixtures/perch-mldsa-verifier-0.1.1.wasm");
pub const VERIFIER_PACKAGE: &str = "perch-mldsa-verifier";
pub const VERIFIER_VERSION: &str = "0.1.1";

/// The verifier's FIPS 204 context (`perch_mldsa_verifier::SIG_CONTEXT`).
pub const SIG_CONTEXT: &[u8] = b"nido-mldsa-v1";

/// What a key guardian submits as `sig_data`, XDR-encoded
/// (`perch_mldsa_verifier::MlDsaSigData`).
#[contracttype]
struct MlDsaSigData {
    public_key: Bytes,
    signature: Bytes,
}

/// An ML-DSA-65 key, as a key guardian's tooling keeps it.
pub struct MlDsaGuardian {
    pub public_key: [u8; ml_dsa_65::PK_LEN],
    pub sk: ml_dsa_65::PrivateKey,
}

impl MlDsaGuardian {
    pub fn new(seed: u8) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
        MlDsaGuardian {
            public_key: pk.into_bytes(),
            sk,
        }
    }

    /// The key guardian's key: `sha256` of the encoded public key.
    pub fn key(&self, env: &Env) -> BytesN<32> {
        env.crypto()
            .sha256(&Bytes::from_slice(env, &self.public_key))
            .to_bytes()
    }

    /// The raw signature over `digest`, randomized by `rnd`: one key makes
    /// many valid signatures of one message.
    pub fn signature(&self, digest: &BytesN<32>, rnd: u8) -> [u8; ml_dsa_65::SIG_LEN] {
        self.sk
            .try_sign_with_seed(&[rnd; 32], &digest.to_array(), SIG_CONTEXT)
            .unwrap()
    }

    /// `sig_data` for `digest`, randomized by `rnd`.
    pub fn sign(&self, env: &Env, digest: &BytesN<32>, rnd: u8) -> Bytes {
        sig_data(env, &self.public_key, &self.signature(digest, rnd))
    }

    /// This key signs the attempt's statement in `domain`, and anyone
    /// submits it.
    pub fn submit(&self, w: &World, attempt: u64, domain: EvidenceDomain) -> Refusal {
        let digest = w.digest(&w.statement(attempt, domain));
        w.ctl()
            .try_submit_key_guardian(
                &w.account,
                &attempt,
                &domain,
                &self.key(&w.env),
                &self.sign(&w.env, &digest, 0),
            )
            .map(|r| r.unwrap())
    }

    /// This key signs a change statement, and anyone submits it.
    pub fn approve(&self, w: &World, subject: &StatementSubject, valid_until: u32) -> Refusal {
        let statement = w.ctl().change_statement(&w.account, subject, &valid_until);
        let sig = self.sign(&w.env, &w.digest(&statement), 0);
        w.ctl()
            .try_approve_change_key(&w.account, subject, &valid_until, &self.key(&w.env), &sig)
            .map(|r| r.unwrap())
    }

    /// This key as a document's key guardian under `verifier`.
    pub fn decl(&self, env: &Env, verifier: &Address) -> KeyGuardianDecl {
        KeyGuardianDecl {
            name: std::format!("{VERIFIER_PACKAGE}@{VERIFIER_VERSION}"),
            verifier: verifier.clone(),
            key: self.key(env).to_array(),
        }
    }
}

/// `sig_data` from a public key and a signature.
pub fn sig_data(env: &Env, public_key: &[u8], signature: &[u8]) -> Bytes {
    MlDsaSigData {
        public_key: Bytes::from_slice(env, public_key),
        signature: Bytes::from_slice(env, signature),
    }
    .to_xdr(env)
}
