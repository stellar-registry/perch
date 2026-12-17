//! `apply`: submit a policy document's JSON bytes to the account's
//! `apply_doc` in one signed transaction. The account does all the real
//! verification on-chain — parse, validate, network binding, compile,
//! anti-brick check, atomic whole-rule-set swap — this command only
//! pre-flights locally for a better error message, prints the canonical
//! `doc_hash` the reviewer approved, and signs the admin's approval
//! (PERCH_ADMIN_KEY selecting the `admin` rule, found by name in the
//! account's `configuration()` — the one thing the stock stellar CLI cannot
//! sign yet). The apply names the revision it read as `expected_revision`,
//! so it never overwrites a change made after that read.

use anyhow::{bail, Context, Result};
use stellar_xdr::{ScBytes, ScMap, ScVal};

use crate::keys::SeedKey;
use crate::rpc::Rpc;
use crate::tx::{AuthSpec, InvokeSpec};
use crate::verify::read_configuration;
use crate::{auth, scv, tx};

/// The account's `admin` rule (by name, in its `configuration()` snapshot)
/// and the snapshot's revision: see [`admin_of`].
fn onchain_admin(rpc: &Rpc, account: &str, pubkey: &[u8; 32]) -> Result<(u32, String, u64)> {
    let (revision, rules) = read_configuration(rpc, account)
        .context("read the account's configuration — is the account deployed?")?;
    let (id, verifier) = admin_of(&rules, account, pubkey)?;
    Ok((id, verifier, revision))
}

/// The `admin` rule among `rules`, the installed rules of `account`'s
/// `configuration()`: an admin rule of either shape, self-admin
/// (`CallContract(account)`) or any-contract (`Default`), found by name. Its
/// id, and the verifier of its `Signer::External` whose key is `pubkey`.
/// Rule ids move when a rule is replaced, so the id is read, never assumed.
pub fn admin_of(rules: &[(u32, ScMap)], account: &str, pubkey: &[u8; 32]) -> Result<(u32, String)> {
    let contexts = [
        auth::call_contract_context(account)?,
        auth::default_context()?,
    ];
    let name = scv::string("admin")?;
    let admin = rules.iter().find(|(_, r)| {
        scv::map_get(r, "name") == Some(&name)
            && scv::map_get(r, "recovery") == Some(&ScVal::Bool(false))
            && scv::map_get(r, "context_type").is_some_and(|ctx| contexts.contains(ctx))
    });
    let Some((id, rule)) = admin else {
        bail!("the account has no admin rule (self-admin or any-contract) named admin");
    };
    let ScVal::Vec(Some(signers)) =
        scv::map_get(rule, "signers").context("the admin rule has no signers field")?
    else {
        bail!("the admin rule's signers field is not a vec");
    };
    for signer in signers.iter() {
        // Signer::External = Vec[Sym("External"), Address(verifier), Bytes(key)]
        let ScVal::Vec(Some(parts)) = signer else {
            continue;
        };
        let mut it = parts.iter();
        let (Some(ScVal::Symbol(tag)), Some(verifier), Some(ScVal::Bytes(key))) =
            (it.next(), it.next(), it.next())
        else {
            continue;
        };
        if tag.to_utf8_string_lossy() == "External" && key.as_slice() == pubkey {
            return Ok((*id, scv::address_to_string(verifier)?));
        }
    }
    bail!("PERCH_ADMIN_KEY's public key matches no External signer on the on-chain admin rule")
}

pub fn run(
    rpc: &Rpc,
    passphrase: &str,
    account: &str,
    doc_path: &std::path::Path,
    dry_run: bool,
) -> Result<()> {
    let doc_json = std::fs::read_to_string(doc_path)
        .with_context(|| format!("read {}", doc_path.display()))?;

    // Local pre-flight for operator-grade error messages; the account
    // re-verifies everything fail-closed on-chain.
    let doc = perch_ir::from_json(&doc_json)
        .map_err(|e| anyhow::anyhow!("document does not parse: {e:?}"))?;
    if let Err(errors) = perch_ir::validate(&doc) {
        bail!("document is invalid: {errors:?}");
    }
    match &doc.network {
        Some(net) if net == passphrase => {}
        Some(net) => bail!(
            "document names network {net:?} but this connection targets {passphrase:?} — \
             the account would reject it (WrongNetwork)"
        ),
        None => bail!("document names no network; apply_doc requires one (WrongNetwork)"),
    }
    let doc_hash = perch_ir::doc_hash_hex(&doc);
    println!("canonical doc_hash: {doc_hash}");

    let key = SeedKey::from_env("PERCH_ADMIN_KEY")?;
    let (rule_id, verifier, revision) = onchain_admin(rpc, account, &key.public)?;

    // The document bytes, an `approval_valid_until` of 0, and the revision
    // the admin rule was read at: the account resolves the compiler +
    // interpreter itself through its pinned constructorless registry, the
    // freshness bound is read only for a `Protected` recovery
    // reconfiguration, which needs recorded approvals this tool does not
    // collect, and `expected_revision` refuses the apply (`StaleRevision`)
    // if the account changed since this read.
    let args = vec![
        ScVal::Bytes(ScBytes(
            doc_json
                .clone()
                .into_bytes()
                .try_into()
                .context("document too large for an ScVal bytes value")?,
        )),
        ScVal::U32(0),
        ScVal::U64(revision),
    ];

    let spec = InvokeSpec {
        contract: account.to_string(),
        func: "apply_doc".to_string(),
        args,
    };
    let auth_spec = AuthSpec {
        mode: tx::AuthMode::External { verifier },
        rule_id,
        account: account.to_string(),
    };
    if let Some(submitted) = tx::run_signed(rpc, passphrase, &key, &auth_spec, &spec, dry_run)? {
        println!(
            "applied document {doc_hash} over revision {revision} in tx {} at ledger {}",
            submitted.tx_hash, submitted.ledger
        );
        println!(
            "confirm with the stock CLI: stellar contract invoke --id {account} -- \
             applied_doc_hash"
        );
    }
    Ok(())
}
