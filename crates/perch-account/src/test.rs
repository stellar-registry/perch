//! The rule the any-contract admin rule's proofs trust: on the account
//! itself it allows exactly what a self-admin rule does, because the account
//! exposes none of the functions it excludes (`perch_rule_eval::admin`).

extern crate std;

use crate::PerchAccount;
use perch_smart_account::Signer;
use soroban_sdk::testutils::{Address as _, ContractFunctionSet};
use soroban_sdk::{vec, Address, Env};

/// Whether the account has an entry point `name`: the function set the
/// contract macros generate from the same `#[contractimpl]` blocks as the
/// wasm's exports answers `None` for a name it does not have, without
/// calling anything.
fn exposes(e: &Env, account: &Address, name: &str) -> bool {
    e.as_contract(account, || {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            PerchAccount.call(name, e.clone(), &[])
        }))
        // A function that exists but panics on these arguments is exposed.
        .map_or(true, |v| v.is_some())
    })
}

#[test]
fn exposes_no_any_contract_excluded_function() {
    let e = Env::default();
    let admin = vec![&e, Signer::Delegated(Address::generate(&e))];
    let account = e.register(PerchAccount, (admin,));
    // The check sees the account's own entry points.
    for name in ["capabilities", "revision", "apply_doc", "execute"] {
        assert!(exposes(&e, &account, name), "{name}");
    }
    let excluded = rule_eval::any_contract_excluded_functions();
    assert!(!excluded.is_empty());
    for name in &excluded {
        let name = core::str::from_utf8(name).unwrap();
        assert!(!exposes(&e, &account, name), "the account exposes {name}");
    }
}

#[test]
fn the_excluded_functions_are_the_guardian_approvals_and_token_admin_functions() {
    // rule-core's list is the account's grant-escalation list.
    let perch: std::vec::Vec<&[u8]> = perch_recovery_interface::account::GUARDIAN_APPROVAL_FNS
        .iter()
        .chain(perch_smart_account::TOKEN_ADMIN_FNS.iter())
        .map(|f| f.as_bytes())
        .collect();
    let core = rule_eval::any_contract_excluded_functions();
    let core: std::vec::Vec<&[u8]> = core.iter().map(std::vec::Vec::as_slice).collect();
    assert_eq!(core, perch);
}
