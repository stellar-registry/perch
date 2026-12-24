//! Each type is OpenZeppelin's on the wire and in the contract spec: the
//! same spec entry apart from doc comments, and values with the same XDR
//! that read back as the other type's. OZ documents its types at length;
//! these keep short docs, because an account's contract spec counts against
//! the network's contract-size limit. soroban-sdk 30 names a type in the
//! spec by its Rust path, so the two crates' entries are compared by the
//! type's own name. `SmartAccountError`'s cases are a
//! subset of OZ's, each with OZ's name and code.

use perch_account_types::{AuthPayload, ContextRule, ContextRuleType, Signer, SmartAccountError};
use soroban_sdk::testutils::Address as _;
use soroban_sdk::xdr::{
    Limits, ReadXdr, ScSpecEntry, ScSpecTypeDef, ScSpecUdtUnionCaseV0, StringM, ToXdr,
};
use soroban_sdk::{Address, Bytes, BytesN, Env, IntoVal, Map, String, TryFromVal, Val, Vec};
use stellar_accounts::smart_account as oz;

/// The last segment of a spec name: `Signer` for
/// `::perch_account_types::Signer`.
fn own_name<const N: u32>(name: &StringM<N>) -> StringM<N> {
    let text = name.to_utf8_string_lossy();
    let last = text.rsplit("::").next().unwrap_or_default();
    StringM::try_from(last).unwrap()
}

/// `t` with every user-defined type it refers to named by its own name.
fn own_names(t: &mut ScSpecTypeDef) {
    match t {
        ScSpecTypeDef::Udt(u) => u.name = own_name(&u.name),
        ScSpecTypeDef::Option(o) => own_names(&mut o.value_type),
        ScSpecTypeDef::Vec(v) => own_names(&mut v.element_type),
        ScSpecTypeDef::Map(m) => {
            own_names(&mut m.key_type);
            own_names(&mut m.value_type);
        }
        ScSpecTypeDef::Result(r) => {
            own_names(&mut r.ok_type);
            own_names(&mut r.error_type);
        }
        ScSpecTypeDef::Tuple(t) => {
            let mut types = t.value_types.to_vec();
            types.iter_mut().for_each(own_names);
            t.value_types = types.try_into().unwrap();
        }
        _ => {}
    }
}

/// A spec entry with every doc comment cleared and every type named by its
/// own name: its library, fields, cases, codes, and types.
fn comparable(xdr: &[u8]) -> ScSpecEntry {
    let mut entry = ScSpecEntry::from_xdr(xdr, Limits::none()).unwrap();
    match &mut entry {
        ScSpecEntry::UdtStructV0(s) => {
            s.name = own_name(&s.name);
            s.doc = StringM::default();
            let mut fields = s.fields.to_vec();
            for f in &mut fields {
                f.doc = StringM::default();
                own_names(&mut f.type_);
            }
            s.fields = fields.try_into().unwrap();
        }
        ScSpecEntry::UdtUnionV0(u) => {
            u.name = own_name(&u.name);
            u.doc = StringM::default();
            let mut cases = u.cases.to_vec();
            for c in &mut cases {
                match c {
                    ScSpecUdtUnionCaseV0::VoidV0(v) => v.doc = StringM::default(),
                    ScSpecUdtUnionCaseV0::TupleV0(t) => {
                        t.doc = StringM::default();
                        let mut types = t.type_.to_vec();
                        types.iter_mut().for_each(own_names);
                        t.type_ = types.try_into().unwrap();
                    }
                }
            }
            u.cases = cases.try_into().unwrap();
        }
        ScSpecEntry::UdtErrorEnumV0(e) => {
            e.name = own_name(&e.name);
            e.doc = StringM::default();
            let mut cases = e.cases.to_vec();
            for c in &mut cases {
                c.doc = StringM::default();
            }
            e.cases = cases.try_into().unwrap();
        }
        other => panic!("not a user-defined type: {other:?}"),
    }
    entry
}

#[test]
fn the_spec_entries_are_openzeppelins() {
    let pairs = [
        (Signer::spec_xdr().to_vec(), oz::Signer::spec_xdr().to_vec()),
        (
            AuthPayload::spec_xdr().to_vec(),
            oz::AuthPayload::spec_xdr().to_vec(),
        ),
        (
            ContextRuleType::spec_xdr().to_vec(),
            oz::ContextRuleType::spec_xdr().to_vec(),
        ),
        (
            ContextRule::spec_xdr().to_vec(),
            oz::ContextRule::spec_xdr().to_vec(),
        ),
    ];
    for (ours, theirs) in pairs {
        assert_eq!(comparable(&ours), comparable(&theirs));
    }
}

#[test]
fn every_error_case_is_openzeppelins() {
    let entry = |xdr: &[u8]| match comparable(xdr) {
        ScSpecEntry::UdtErrorEnumV0(e) => e,
        other => panic!("not an error enum: {other:?}"),
    };
    let ours = entry(&SmartAccountError::spec_xdr());
    let theirs = entry(&oz::SmartAccountError::spec_xdr());
    assert_eq!((&ours.lib, &ours.name), (&theirs.lib, &theirs.name));
    let codes: std::vec::Vec<u32> = ours.cases.iter().map(|c| c.value).collect();
    assert_eq!(codes, [3000, 3002, 3003, 3014, 3016]);
    for case in ours.cases.iter() {
        assert!(theirs.cases.contains(case), "{case:?} is not OZ's");
    }
    let pairs = [
        (
            SmartAccountError::ContextRuleNotFound,
            oz::SmartAccountError::ContextRuleNotFound,
        ),
        (
            SmartAccountError::UnvalidatedContext,
            oz::SmartAccountError::UnvalidatedContext,
        ),
        (
            SmartAccountError::ExternalVerificationFailed,
            oz::SmartAccountError::ExternalVerificationFailed,
        ),
        (
            SmartAccountError::ContextRuleIdsLengthMismatch,
            oz::SmartAccountError::ContextRuleIdsLengthMismatch,
        ),
        (
            SmartAccountError::UnauthorizedSigner,
            oz::SmartAccountError::UnauthorizedSigner,
        ),
    ];
    for (ours, theirs) in pairs {
        assert_eq!(
            soroban_sdk::Error::from(ours),
            soroban_sdk::Error::from(theirs)
        );
    }
}

/// `ours` and `theirs` have the same XDR, and each reads back as the other.
fn same_value<A, B>(e: &Env, ours: A, theirs: B)
where
    A: Clone + core::fmt::Debug + PartialEq + IntoVal<Env, Val> + TryFromVal<Env, Val>,
    B: Clone + core::fmt::Debug + PartialEq + IntoVal<Env, Val> + TryFromVal<Env, Val>,
{
    let a: Val = ours.clone().into_val(e);
    let b: Val = theirs.clone().into_val(e);
    assert_eq!(a.to_xdr(e), b.to_xdr(e));
    assert_eq!(B::try_from_val(e, &a).ok(), Some(theirs));
    assert_eq!(A::try_from_val(e, &b).ok(), Some(ours));
}

#[test]
fn values_encode_as_openzeppelins() {
    let e = Env::default();
    let verifier = Address::generate(&e);
    let delegate = Address::generate(&e);
    let key = Bytes::from_slice(&e, &[7; 65]);
    let signers = [
        (
            Signer::Delegated(delegate.clone()),
            oz::Signer::Delegated(delegate),
        ),
        (
            Signer::External(verifier.clone(), key.clone()),
            oz::Signer::External(verifier, key),
        ),
    ];
    for (ours, theirs) in signers.clone() {
        same_value(&e, ours, theirs);
    }

    let sig = Bytes::from_slice(&e, &[9; 64]);
    let ids = Vec::from_array(&e, [0u32, 3]);
    let mut our_map = Map::new(&e);
    let mut their_map = Map::new(&e);
    for (ours, theirs) in signers.clone() {
        our_map.set(ours, sig.clone());
        their_map.set(theirs, sig.clone());
    }
    same_value(
        &e,
        AuthPayload {
            signers: our_map,
            context_rule_ids: ids.clone(),
        },
        oz::AuthPayload {
            signers: their_map,
            context_rule_ids: ids,
        },
    );

    let owner = Address::generate(&e);
    let tag = String::from_str(&e, "tag");
    let hash = BytesN::from_array(&e, &[1; 32]);
    let types = [
        (ContextRuleType::Default, oz::ContextRuleType::Default),
        (
            ContextRuleType::CallContract(owner.clone()),
            oz::ContextRuleType::CallContract(owner.clone()),
        ),
        (
            ContextRuleType::CreateContract(hash.clone()),
            oz::ContextRuleType::CreateContract(hash),
        ),
        (
            ContextRuleType::CreateContractExternalRef(owner.clone(), tag.clone()),
            oz::ContextRuleType::CreateContractExternalRef(owner.clone(), tag),
        ),
    ];
    for (ours, theirs) in types.iter().cloned() {
        same_value(&e, ours, theirs);
    }

    let policy = Address::generate(&e);
    let (our_type, their_type) = types[1].clone();
    let name = String::from_str(&e, "admin");
    same_value(
        &e,
        ContextRule {
            id: 4,
            context_type: our_type,
            name: name.clone(),
            signers: Vec::from_array(&e, [signers[0].0.clone(), signers[1].0.clone()]),
            signer_ids: Vec::from_array(&e, [1, 2]),
            policies: Vec::from_array(&e, [policy.clone()]),
            policy_ids: Vec::from_array(&e, [5]),
            valid_until: Some(100),
        },
        oz::ContextRule {
            id: 4,
            context_type: their_type,
            name,
            signers: Vec::from_array(&e, [signers[0].1.clone(), signers[1].1.clone()]),
            signer_ids: Vec::from_array(&e, [1, 2]),
            policies: Vec::from_array(&e, [policy]),
            policy_ids: Vec::from_array(&e, [5]),
            valid_until: Some(100),
        },
    );
}
