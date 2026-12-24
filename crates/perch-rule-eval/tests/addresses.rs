//! Protocol 30 adds muxed contract addresses (CAP-0084), which a Stellar
//! Asset Contract `transfer` takes as its destination. The account reads a
//! call's arguments through soroban-facade, which has no form for one, so a
//! call naming one does not convert and `__check_auth` refuses it (fail
//! closed). A muxed account (CAP-0067) still converts.

use perch_rule_eval::convert;
use soroban_sdk::auth::{Context, ContractContext};
use soroban_sdk::testutils::Address as _;
use soroban_sdk::xdr::{
    ContractId, Hash, MuxedContract, MuxedEd25519Account, ScAddress, ScVal, Uint256,
};
use soroban_sdk::{Address, Env, IntoVal, Symbol, TryFromVal, Val, Vec};

fn transfer_to(e: &Env, to: ScAddress) -> Vec<Context> {
    let to = Val::try_from_val(e, &ScVal::Address(to)).expect("the host holds the address");
    let args = Vec::from_array(
        e,
        [Address::generate(e).into_val(e), to, 5_i128.into_val(e)],
    );
    Vec::from_array(
        e,
        [Context::Contract(ContractContext {
            contract: Address::generate(e),
            fn_name: Symbol::new(e, "transfer"),
            args,
        })],
    )
}

#[test]
fn a_transfer_to_a_muxed_contract_does_not_convert() {
    let e = Env::default();
    let to = ScAddress::MuxedContract(MuxedContract {
        id: 7,
        contract_id: ContractId(Hash([3; 32])),
    });
    assert!(convert::calls(&e, &transfer_to(&e, to)).is_none());
}

#[test]
fn a_transfer_to_a_muxed_account_converts() {
    let e = Env::default();
    let to = ScAddress::MuxedAccount(MuxedEd25519Account {
        id: 7,
        ed25519: Uint256([3; 32]),
    });
    assert!(convert::calls(&e, &transfer_to(&e, to)).is_some());
}
