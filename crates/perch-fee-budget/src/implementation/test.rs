use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger, MockAuth, MockAuthInvoke},
    token::{StellarAssetClient, TokenClient},
    IntoVal,
};

struct Lab {
    e: Env,
    id: Address,
    token: Address,
    cfg: Config,
}

impl Lab {
    fn client(&self) -> FeeBudgetClient<'_> {
        FeeBudgetClient::new(&self.e, &self.id)
    }
    fn token(&self) -> TokenClient<'_> {
        TokenClient::new(&self.e, &self.token)
    }
    fn refill(&self) -> i128 {
        self.client().refill(&self.cfg.treasury, &0)
    }
    fn try_refill(&self) -> Result<i128, Error> {
        match self.client().try_refill(&self.cfg.treasury, &0) {
            Ok(Ok(v)) => Ok(v),
            Err(Ok(e)) => Err(e),
            other => panic!("unexpected refill outcome {other:?}"),
        }
    }
    fn status(&self) -> Status {
        self.client().status(&self.cfg.treasury, &0)
    }
    /// Drain the fee account, as network fees would.
    fn spend_fees(&self, amount: i128) {
        self.token()
            .transfer(&self.cfg.fee, Address::generate(&self.e), &amount);
    }
}

fn config(e: &Env, token: &Address) -> Config {
    Config {
        treasury: Address::generate(e),
        token: token.clone(),
        fee: Address::generate(e),
        executor: Address::generate(e),
        cap: 200,
        low: 80,
        target: 100,
        expires: 100,
    }
}

/// A real Stellar asset contract; the treasury holds 1000, has approved the
/// budget for its cap, and has opened entry 0.
fn lab() -> Lab {
    let e = Env::default();
    e.mock_all_auths();
    e.ledger().with_mut(|l| l.sequence_number = 10);
    let token = e
        .register_stellar_asset_contract_v2(Address::generate(&e))
        .address();
    let id = e.register(PerchFeeBudget, ());
    let cfg = config(&e, &token);
    StellarAssetClient::new(&e, &token).mint(&cfg.treasury, &1000);
    let l = Lab { e, id, token, cfg };
    assert_eq!(l.client().open(&l.cfg), 0);
    l.token().approve(&l.cfg.treasury, &l.id, &200, &100);
    l
}

#[test]
fn refill_pays_the_registered_fee_account_up_to_target() {
    let l = lab();
    let other = Address::generate(&l.e);
    l.token().transfer(&l.cfg.treasury, &l.cfg.fee, &30);
    assert_eq!(l.refill(), 70);
    // The executor authorized it; the recipient and amount came from the
    // entry and the fee account's balance.
    assert_eq!(l.e.auths()[0].0, l.cfg.executor);
    assert_eq!(l.token().balance(&l.cfg.fee), 100);
    assert_eq!(l.token().balance(&other), 0);
    assert_eq!(l.token().balance(&l.cfg.treasury), 900);
    assert_eq!(l.token().allowance(&l.cfg.treasury, &l.id), 130);
    let s = l.status();
    assert_eq!((s.spent, s.closed, s.config), (70, false, l.cfg.clone()));
}

#[test]
fn spent_accumulates_and_the_cap_is_lifetime() {
    let l = lab();
    assert_eq!(l.refill(), 100);
    l.spend_fees(100);
    assert_eq!(l.refill(), 100);
    assert_eq!(l.status().spent, 200);
    l.spend_fees(100);
    assert_eq!(l.try_refill(), Err(Error::NoRefill));
    // A larger allowance cannot reset the entry's cap.
    l.token().approve(&l.cfg.treasury, &l.id, &999, &100);
    assert_eq!(l.try_refill(), Err(Error::NoRefill));
    assert_eq!(l.status().spent, 200);
    assert_eq!(l.token().balance(&l.cfg.fee), 0);
}

#[test]
fn a_refill_the_remaining_cap_cannot_cover_is_refused_whole() {
    let l = lab();
    assert_eq!(l.refill(), 100);
    l.spend_fees(100);
    assert_eq!(l.refill(), 100);
    l.spend_fees(50);
    // 50 short of target, nothing left of the cap: no partial top-up.
    assert_eq!(l.try_refill(), Err(Error::NoRefill));
    assert_eq!(l.token().balance(&l.cfg.fee), 50);
}

#[test]
fn a_balance_at_or_above_low_is_refused() {
    let l = lab();
    l.token().transfer(&l.cfg.treasury, &l.cfg.fee, &80);
    assert_eq!(l.try_refill(), Err(Error::NoRefill));
    assert_eq!(l.status().spent, 0);
}

#[test]
fn a_failed_transfer_rolls_spent_back() {
    let l = lab();
    // Allowance too small for the top-up.
    l.token().approve(&l.cfg.treasury, &l.id, &1, &100);
    assert!(l.client().try_refill(&l.cfg.treasury, &0).is_err());
    assert_eq!(l.status().spent, 0);
    assert_eq!(l.token().balance(&l.cfg.fee), 0);
    // Allowance fine, treasury short.
    let l = lab();
    let sink = Address::generate(&l.e);
    l.token().transfer(&l.cfg.treasury, &sink, &950);
    assert!(l.client().try_refill(&l.cfg.treasury, &0).is_err());
    assert_eq!(l.status().spent, 0);
}

#[test]
fn expiry_is_refused_after_its_ledger() {
    let l = lab();
    l.e.ledger().with_mut(|v| v.sequence_number = 100);
    assert_eq!(l.refill(), 100);
    l.spend_fees(100);
    l.e.ledger().with_mut(|v| v.sequence_number = 101);
    assert_eq!(l.try_refill(), Err(Error::NoRefill));
    assert_eq!(l.status().spent, 100);
}

#[test]
fn close_is_permanent_and_keeps_spent() {
    let l = lab();
    assert_eq!(l.refill(), 100);
    l.spend_fees(100);
    l.client().close(&l.cfg.treasury, &0);
    assert_eq!(l.e.auths()[0].0, l.cfg.treasury);
    assert_eq!(l.try_refill(), Err(Error::Closed));
    l.token().approve(&l.cfg.treasury, &l.id, &999, &100);
    assert_eq!(l.try_refill(), Err(Error::Closed));
    let s = l.status();
    assert_eq!((s.spent, s.closed), (100, true));
}

#[test]
fn only_the_executor_can_refill() {
    let l = lab();
    let stranger = Address::generate(&l.e);
    for who in [&stranger, &l.cfg.treasury, &l.cfg.fee] {
        l.e.mock_auths(&[MockAuth {
            address: who,
            invoke: &MockAuthInvoke {
                contract: &l.id,
                fn_name: "refill",
                args: (&l.cfg.treasury, 0u32).into_val(&l.e),
                sub_invokes: &[],
            },
        }]);
        assert!(l.client().try_refill(&l.cfg.treasury, &0).is_err());
    }
    l.e.mock_auths(&[]);
    assert!(l.client().try_refill(&l.cfg.treasury, &0).is_err());
    assert_eq!(l.status().spent, 0);
    l.e.mock_auths(&[MockAuth {
        address: &l.cfg.executor,
        invoke: &MockAuthInvoke {
            contract: &l.id,
            fn_name: "refill",
            args: (&l.cfg.treasury, 0u32).into_val(&l.e),
            sub_invokes: &[],
        },
    }]);
    assert_eq!(l.refill(), 100);
}

#[test]
fn only_the_treasury_can_close() {
    let l = lab();
    l.e.mock_auths(&[MockAuth {
        address: &l.cfg.executor,
        invoke: &MockAuthInvoke {
            contract: &l.id,
            fn_name: "close",
            args: (&l.cfg.treasury, 0u32).into_val(&l.e),
            sub_invokes: &[],
        },
    }]);
    assert!(l.client().try_close(&l.cfg.treasury, &0).is_err());
    assert!(!l.status().closed);
}

#[test]
fn only_the_treasury_can_open_its_entry() {
    let l = lab();
    let mut cfg = config(&l.e, &l.token);
    cfg.treasury = l.cfg.treasury.clone();
    // The executor (or anyone else) cannot open an entry drawing on the
    // treasury's allowance to this shared spender.
    l.e.mock_auths(&[MockAuth {
        address: &cfg.executor,
        invoke: &MockAuthInvoke {
            contract: &l.id,
            fn_name: "open",
            args: (cfg.clone(),).into_val(&l.e),
            sub_invokes: &[],
        },
    }]);
    assert!(l.client().try_open(&cfg).is_err());
    assert_eq!(l.client().count(&l.cfg.treasury), 1);
}

#[test]
fn open_rejects_bad_configs() {
    let l = lab();
    let base = config(&l.e, &l.token);
    let max = l.e.ledger().max_live_until_ledger();
    let bad: [fn(&mut Config, u32); 12] = [
        |c, _| c.low = 0,
        |c, _| c.low = -1,
        |c, _| c.cap = -1,
        |c, _| c.cap = i128::MIN,
        |c, _| {
            c.low = -10;
            c.target = -5;
        },
        |c, _| c.target = -1,
        |c, _| c.low = c.target + 1,
        |c, _| c.cap = 0,
        |c, _| c.expires = 10, // the current ledger
        |c, _| c.expires = 9,
        |c, max| c.expires = max + 1, // longer than any allowance can live
        |c, _| c.fee = c.treasury.clone(),
    ];
    for f in bad {
        let mut c = base.clone();
        f(&mut c, max);
        assert_eq!(
            l.client().try_open(&c),
            Err(Ok(Error::InvalidConfig)),
            "{c:?}"
        );
    }
    let mut c = base.clone();
    c.expires = max;
    c.low = c.target;
    assert_eq!(l.client().open(&c), 0);
}

#[test]
fn entries_are_indexed_per_treasury_and_independent() {
    let l = lab();
    let mut second = l.cfg.clone();
    second.fee = Address::generate(&l.e);
    second.cap = 150;
    assert_eq!(l.client().open(&second), 1);
    let other = config(&l.e, &l.token);
    assert_eq!(l.client().open(&other), 0);
    assert_eq!(l.client().count(&l.cfg.treasury), 2);
    assert_eq!(l.client().count(&other.treasury), 1);
    assert_eq!(l.client().count(&Address::generate(&l.e)), 0);

    // One allowance, the sum of both remaining caps, serves both entries;
    // each entry's own cap still limits its fee account.
    l.token().approve(&l.cfg.treasury, &l.id, &350, &100);
    assert_eq!(l.client().refill(&l.cfg.treasury, &1), 100);
    assert_eq!(l.token().balance(&second.fee), 100);
    assert_eq!(l.token().balance(&l.cfg.fee), 0);
    assert_eq!(l.client().status(&l.cfg.treasury, &1).spent, 100);
    assert_eq!(l.client().status(&l.cfg.treasury, &0).spent, 0);
    l.client().close(&l.cfg.treasury, &1);
    assert_eq!(l.refill(), 100);
    assert!(!l.client().status(&l.cfg.treasury, &0).closed);
}

#[test]
fn a_missing_entry_fails_rather_than_starting_from_zero() {
    let l = lab();
    let c = l.client();
    assert_eq!(c.try_status(&l.cfg.treasury, &1), Err(Ok(Error::NotFound)));
    assert_eq!(c.try_refill(&l.cfg.treasury, &1), Err(Ok(Error::NotFound)));
    assert_eq!(c.try_close(&l.cfg.treasury, &1), Err(Ok(Error::NotFound)));
    let stranger = Address::generate(&l.e);
    assert_eq!(c.try_status(&stranger, &0), Err(Ok(Error::NotFound)));
}

#[test]
fn refill_keeps_the_entry_live() {
    let l = lab();
    let key = Key::Budget(l.cfg.treasury.clone(), 0);
    let max = l.e.storage().max_ttl();
    let ttl = || {
        l.e.as_contract(&l.id, || {
            soroban_sdk::testutils::storage::Persistent::get_ttl(&l.e.storage().persistent(), &key)
        })
    };
    assert_eq!(ttl(), max);
    l.e.ledger().with_mut(|v| v.sequence_number = 60);
    assert_eq!(ttl(), max - 50);
    l.refill();
    assert_eq!(ttl(), max);
}

#[test]
fn amounts_above_u64_max_refill_exactly() {
    let l = lab();
    let big = i128::from(u64::MAX);
    let mut cfg = l.cfg.clone();
    cfg.fee = Address::generate(&l.e);
    cfg.low = big + 1;
    cfg.target = 3 * big;
    cfg.cap = 5 * big;
    StellarAssetClient::new(&l.e, &l.token).mint(&cfg.treasury, &(10 * big));
    assert_eq!(l.client().open(&cfg), 1);
    l.token().approve(&cfg.treasury, &l.id, &cfg.cap, &100);

    // Balance 0: top up to target, more than u64 can hold.
    assert_eq!(l.client().refill(&cfg.treasury, &1), 3 * big);
    assert_eq!(l.token().balance(&cfg.fee), 3 * big);
    // Down to exactly `big`, below low: top up by 2 * big.
    l.token()
        .transfer(&cfg.fee, Address::generate(&l.e), &(2 * big));
    assert_eq!(l.client().refill(&cfg.treasury, &1), 2 * big);
    let s = l.client().status(&cfg.treasury, &1);
    assert_eq!(s.spent, 5 * big);
    assert_eq!(l.token().balance(&cfg.fee), 3 * big);
    // The cap is spent: nothing more, however large the allowance.
    l.token()
        .transfer(&cfg.fee, Address::generate(&l.e), &(3 * big));
    l.token().approve(&cfg.treasury, &l.id, &(10 * big), &100);
    assert_eq!(
        l.client().try_refill(&cfg.treasury, &1),
        Err(Ok(Error::NoRefill))
    );
}

/// A token whose `balance` is negative, which SEP-41 does not rule out at
/// the type level.
#[soroban_sdk::contract]
struct NegativeBalanceToken;

#[soroban_sdk::contractimpl]
impl NegativeBalanceToken {
    pub fn balance(_e: Env, _id: Address) -> i128 {
        -1
    }
}

#[test]
fn a_negative_fee_balance_is_refused() {
    let e = Env::default();
    e.mock_all_auths();
    e.ledger().with_mut(|l| l.sequence_number = 10);
    let token = e.register(NegativeBalanceToken, ());
    let id = e.register(PerchFeeBudget, ());
    let cfg = config(&e, &token);
    let c = FeeBudgetClient::new(&e, &id);
    assert_eq!(c.open(&cfg), 0);
    assert_eq!(
        c.try_refill(&cfg.treasury, &0),
        Err(Ok(Error::InvalidBalance))
    );
    assert_eq!(c.status(&cfg.treasury, &0).spent, 0);
}

/// Stroops per XLM.
const XLM: i128 = 10_000_000;
/// 0.5 XLM, so a classic account with no subentries must keep 1 XLM.
const BASE_RESERVE: u32 = 5_000_000;
const RESERVE: i128 = 2 * BASE_RESERVE as i128;

/// A classic account holding `balance` stroops of XLM and no subentries.
fn classic_account(e: &Env, seed: u8, balance: i128) -> Address {
    extern crate std;
    use soroban_sdk::xdr::{
        AccountEntry, AccountEntryExt, AccountId, LedgerEntry, LedgerEntryData, LedgerEntryExt,
        LedgerKey, LedgerKeyAccount, PublicKey, ScAddress, ScVal, SequenceNumber, Thresholds,
        Uint256, VecM,
    };
    use soroban_sdk::TryFromVal;
    use std::rc::Rc;
    let id = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([seed; 32])));
    e.host()
        .add_ledger_entry(
            &Rc::new(LedgerKey::Account(LedgerKeyAccount {
                account_id: id.clone(),
            })),
            &Rc::new(LedgerEntry {
                last_modified_ledger_seq: 0,
                data: LedgerEntryData::Account(AccountEntry {
                    account_id: id.clone(),
                    balance: balance.try_into().unwrap(),
                    seq_num: SequenceNumber(0),
                    num_sub_entries: 0,
                    inflation_dest: None,
                    flags: 0,
                    home_domain: Default::default(),
                    thresholds: Thresholds([1, 0, 0, 0]),
                    signers: VecM::default(),
                    ext: AccountEntryExt::V0,
                }),
                ext: LedgerEntryExt::V0,
            }),
            None,
        )
        .unwrap();
    Address::try_from_val(e, &ScVal::Address(ScAddress::Account(id))).unwrap()
}

/// The README's guidance for native XLM, against the native asset's
/// contract: `balance` counts the fee account's minimum reserve, so a `low`
/// at the reserve never refills an account that can no longer pay a fee,
/// and a `low` with room above the reserve does.
#[test]
fn native_xlm_low_must_leave_room_above_the_reserve() {
    use soroban_sdk::xdr::{Asset, Limits, WriteXdr};
    let e = Env::default();
    e.mock_all_auths();
    e.ledger().with_mut(|l| {
        l.sequence_number = 10;
        l.base_reserve = BASE_RESERVE;
    });
    let native = Asset::Native.to_xdr(Limits::none()).unwrap();
    let xlm = e
        .deployer()
        .with_stellar_asset(soroban_sdk::Bytes::from_slice(&e, &native))
        .deploy();
    let token = TokenClient::new(&e, &xlm);
    let id = e.register(PerchFeeBudget, ());
    let budgets = FeeBudgetClient::new(&e, &id);
    let treasury = classic_account(&e, 1, 1_000 * XLM);
    let executor = Address::generate(&e);
    let entry = |fee: &Address, low: i128| Config {
        treasury: treasury.clone(),
        token: xlm.clone(),
        fee: fee.clone(),
        executor: executor.clone(),
        cap: 10 * XLM,
        low,
        target: RESERVE + 2 * XLM,
        expires: 100,
    };

    // Both fee accounts hold only their reserve: neither can pay a fee.
    let at_reserve = classic_account(&e, 2, RESERVE);
    let with_room = classic_account(&e, 3, RESERVE);
    let sink = classic_account(&e, 4, RESERVE);
    assert_eq!(budgets.open(&entry(&at_reserve, RESERVE)), 0);
    assert_eq!(budgets.open(&entry(&with_room, RESERVE + XLM / 2)), 1);
    token.approve(&treasury, &id, &(20 * XLM), &100);

    // The token reports the whole balance, reserve included, though none of
    // it can move.
    assert_eq!(token.balance(&at_reserve), RESERVE);
    assert!(token.try_transfer(&at_reserve, &sink, &1).is_err());

    // `low` at the reserve: the balance is never below it, so the account
    // stays stuck.
    assert_eq!(budgets.try_refill(&treasury, &0), Err(Ok(Error::NoRefill)));
    assert_eq!(token.balance(&at_reserve), RESERVE);

    // `low` above the reserve: the refill brings the account to `target`,
    // and everything above the reserve is spendable again.
    assert_eq!(budgets.refill(&treasury, &1), 2 * XLM);
    assert_eq!(token.balance(&with_room), RESERVE + 2 * XLM);
    assert_eq!(token.balance(&treasury), 998 * XLM);
    token.transfer(&with_room, &sink, &(2 * XLM));
    assert!(token.try_transfer(&with_room, &sink, &1).is_err());
}
