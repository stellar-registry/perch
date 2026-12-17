//! A Perch account as the treasury of a `perch-fee-budget` entry, under
//! enforced authorization (no mock auth after setup).
//!
//! The account's only rule is its constructor's admin rule, scoped to the
//! account, with a WebAuthn passkey as its signer. It opens an entry and
//! approves the budget contract by calling them through `execute`, each with
//! a real passkey assertion. A classic G account that is both the fee account
//! and the executor refills as the transaction source. Nobody else can open
//! an entry naming the account as treasury.

use ed25519_dalek::SigningKey;
use perch_account::{PerchAccount, PerchAccountClient};
use perch_account_types::Signer;
use perch_fee_budget::{Config, FeeBudgetClient, PerchFeeBudget};
use perch_testkit::passkey::{auth_entry, SoftPasskey};
use perch_webauthn_verifier::PerchWebAuthnVerifier;
use soroban_sdk::testutils::{Address as _, EnvTestConfig, Ledger as _};
use soroban_sdk::xdr::{
    AccountEntry, AccountEntryExt, AccountId, Asset, InvokeContractArgs, LedgerEntry,
    LedgerEntryData, LedgerEntryExt, LedgerKey, LedgerKeyAccount, LedgerKeyTrustLine, PublicKey,
    ScAddress, ScVal, SequenceNumber, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials, StringM, Thresholds, TrustLineAsset,
    TrustLineEntry, TrustLineEntryExt, Uint256, VecM,
};
use soroban_sdk::{
    token::{StellarAssetClient, TokenClient},
    vec, Address, Bytes, Env, IntoVal, Symbol, TryFromVal, Val,
};
use std::cell::Cell;
use std::rc::Rc;

const START: u32 = 1_000;
/// The admin rule the account's constructor installs.
const ADMIN_RULE: u32 = 0;
const UNIT: i128 = 10_000_000;

struct Lab {
    env: Env,
    account: Address,
    verifier: Address,
    passkey: SoftPasskey,
    budgets: Address,
    token: Address,
    /// The fee account's key: a classic account, the entry's fee account
    /// and its executor.
    fee_key: [u8; 32],
    fee: Address,
    nonce: Cell<i64>,
}

fn account_id(pk: [u8; 32]) -> AccountId {
    AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk)))
}

fn g_address(env: &Env, pk: [u8; 32]) -> Address {
    Address::try_from_val(env, &ScVal::Address(ScAddress::Account(account_id(pk)))).unwrap()
}

/// A classic account holding a trustline to `asset`, so the asset's
/// contract can credit it.
fn classic_account(env: &Env, pk: [u8; 32], asset: &Asset) {
    let id = account_id(pk);
    let entry = |data| {
        Rc::new(LedgerEntry {
            data,
            last_modified_ledger_seq: 0,
            ext: LedgerEntryExt::V0,
        })
    };
    env.host()
        .add_ledger_entry(
            &Rc::new(LedgerKey::Account(LedgerKeyAccount {
                account_id: id.clone(),
            })),
            &entry(LedgerEntryData::Account(AccountEntry {
                account_id: id.clone(),
                balance: 100 * UNIT as i64,
                flags: 0,
                home_domain: Default::default(),
                inflation_dest: None,
                num_sub_entries: 1,
                seq_num: SequenceNumber(0),
                thresholds: Thresholds([1; 4]),
                signers: VecM::default(),
                ext: AccountEntryExt::V0,
            })),
            None,
        )
        .unwrap();
    let Asset::CreditAlphanum4(a4) = asset else {
        panic!("the test asset is alphanum4")
    };
    let line = TrustLineAsset::CreditAlphanum4(a4.clone());
    env.host()
        .add_ledger_entry(
            &Rc::new(LedgerKey::Trustline(LedgerKeyTrustLine {
                account_id: id.clone(),
                asset: line.clone(),
            })),
            &entry(LedgerEntryData::Trustline(TrustLineEntry {
                account_id: id,
                asset: line,
                balance: 0,
                limit: i64::MAX,
                // AUTHORIZED_FLAG
                flags: 1,
                ext: TrustLineEntryExt::V0,
            })),
            None,
        )
        .unwrap();
}

impl Lab {
    fn new() -> Self {
        let env = Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        });
        env.ledger().with_mut(|l| {
            l.sequence_number = START;
            l.min_persistent_entry_ttl = 100_000;
            l.min_temp_entry_ttl = 100_000;
            l.max_entry_ttl = 1_000_000;
        });
        // A verifier the account admits: at its content address in
        // `perch/verifiers`.
        let verifier = perch_testkit::verifiers::deploy(&env, PerchWebAuthnVerifier);
        let passkey = SoftPasskey::from_seed([7u8; 32]);
        let admin = vec![
            &env,
            // As a wallet stores it: the public key, then the credential id.
            Signer::External(
                verifier.clone(),
                Bytes::from_slice(&env, &passkey.key_data()),
            ),
        ];
        let account = env.register(PerchAccount, (admin,));
        let budgets = env.register(PerchFeeBudget, ());
        let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
        let token = sac.address();
        let fee_key = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        classic_account(&env, fee_key, &sac.asset());
        let fee = g_address(&env, fee_key);

        // Setup only: fund the account. Enforcing from here on.
        env.mock_all_auths();
        StellarAssetClient::new(&env, &token).mint(&account, &(1_000 * UNIT));
        env.set_auths(&[]);

        Lab {
            env,
            account,
            verifier,
            passkey,
            budgets,
            token,
            fee_key,
            fee,
            nonce: Cell::new(0),
        }
    }

    fn sc<T: IntoVal<Env, Val>>(&self, v: T) -> ScVal {
        let val: Val = v.into_val(&self.env);
        ScVal::try_from_val(&self.env, &val).unwrap()
    }

    fn invocation(
        &self,
        contract: &Address,
        function: &str,
        args: std::vec::Vec<ScVal>,
    ) -> SorobanAuthorizedInvocation {
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: contract.clone().into(),
                function_name: StringM::try_from(function).unwrap().into(),
                args: args.try_into().unwrap(),
            }),
            sub_invocations: VecM::default(),
        }
    }

    /// The account's passkey authorization of `root`, signed by `key`.
    fn signed(
        &self,
        key: &SoftPasskey,
        root: SorobanAuthorizedInvocation,
    ) -> SorobanAuthorizationEntry {
        let n = self.nonce.get() + 1;
        self.nonce.set(n);
        auth_entry(
            &self.env,
            &self.account,
            &self.verifier,
            key,
            ADMIN_RULE,
            n,
            self.env.ledger().sequence() + 100,
            root,
        )
    }

    /// `account.execute(target, function, args)`, authorized by a passkey
    /// assertion from `key` over exactly that call.
    fn try_execute(
        &self,
        key: &SoftPasskey,
        target: &Address,
        function: &str,
        args: soroban_sdk::Vec<Val>,
    ) -> bool {
        let root = self.invocation(
            &self.account,
            "execute",
            std::vec![
                self.sc(target.clone()),
                self.sc(Symbol::new(&self.env, function)),
                self.sc(args.clone()),
            ],
        );
        self.env.set_auths(&[self.signed(key, root)]);
        let out = PerchAccountClient::new(&self.env, &self.account).try_execute(
            target,
            &Symbol::new(&self.env, function),
            &args,
        );
        self.env.set_auths(&[]);
        matches!(out, Ok(Ok(_)))
    }

    fn config(&self) -> Config {
        Config {
            treasury: self.account.clone(),
            token: self.token.clone(),
            fee: self.fee.clone(),
            executor: self.fee.clone(),
            cap: 40 * UNIT,
            low: 5 * UNIT,
            target: 20 * UNIT,
            expires: START + 10_000,
        }
    }

    fn open(&self, key: &SoftPasskey, config: &Config) -> bool {
        let args = vec![&self.env, config.into_val(&self.env)];
        self.try_execute(key, &self.budgets, "open", args)
    }

    fn approve(&self, amount: i128, expiration_ledger: u32) -> bool {
        let args = vec![
            &self.env,
            self.account.into_val(&self.env),
            self.budgets.into_val(&self.env),
            amount.into_val(&self.env),
            expiration_ledger.into_val(&self.env),
        ];
        self.try_execute(&self.passkey, &self.token, "approve", args)
    }

    fn budgets(&self) -> FeeBudgetClient<'_> {
        FeeBudgetClient::new(&self.env, &self.budgets)
    }

    fn balance(&self, of: &Address) -> i128 {
        TokenClient::new(&self.env, &self.token).balance(of)
    }

    /// `refill(account, index)` in a transaction whose source is the
    /// classic account with key `source`, authorized as the source.
    fn refill_as_source(&self, source: [u8; 32], index: u32) -> Option<i128> {
        self.env
            .host()
            .set_source_account(account_id(source))
            .unwrap();
        let root = self.invocation(
            &self.budgets,
            "refill",
            std::vec![self.sc(self.account.clone()), self.sc(index)],
        );
        self.env.set_auths(&[SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: root,
        }]);
        let out = self.budgets().try_refill(&self.account, &index);
        self.env.set_auths(&[]);
        match out {
            Ok(Ok(amount)) => Some(amount),
            _ => None,
        }
    }
}

#[test]
fn an_account_opens_and_approves_through_execute_and_its_fee_account_refills() {
    let l = Lab::new();
    let config = l.config();
    assert!(l.open(&l.passkey, &config), "open through execute");
    assert_eq!(l.budgets().count(&l.account), 1);
    assert_eq!(l.budgets().status(&l.account, &0).config, config);
    assert!(
        l.approve(config.cap, config.expires),
        "approve through execute"
    );

    // The fee account, as the transaction source, is the executor.
    assert_eq!(l.refill_as_source(l.fee_key, 0), Some(20 * UNIT));
    assert_eq!(l.balance(&l.fee), 20 * UNIT);
    assert_eq!(l.balance(&l.account), 980 * UNIT);
    assert_eq!(l.budgets().status(&l.account, &0).spent, 20 * UNIT);

    // Fees spent down to below `low`: the next refill tops up to target, and
    // the one after that is beyond the remaining cap.
    l.env.mock_all_auths();
    TokenClient::new(&l.env, &l.token).transfer(&l.fee, Address::generate(&l.env), &(16 * UNIT));
    l.env.set_auths(&[]);
    assert_eq!(l.refill_as_source(l.fee_key, 0), Some(16 * UNIT));
    assert_eq!(l.balance(&l.fee), 20 * UNIT);
    l.env.mock_all_auths();
    TokenClient::new(&l.env, &l.token).transfer(&l.fee, Address::generate(&l.env), &(19 * UNIT));
    l.env.set_auths(&[]);
    assert_eq!(l.refill_as_source(l.fee_key, 0), None);
    assert_eq!(l.budgets().status(&l.account, &0).spent, 36 * UNIT);
    assert_eq!(l.balance(&l.fee), UNIT);
}

#[test]
fn only_the_executor_as_source_refills() {
    let l = Lab::new();
    assert!(l.open(&l.passkey, &l.config()));
    assert!(l.approve(40 * UNIT, START + 10_000));
    let stranger = SigningKey::from_bytes(&[11u8; 32])
        .verifying_key()
        .to_bytes();
    assert_eq!(l.refill_as_source(stranger, 0), None);
    assert_eq!(l.balance(&l.fee), 0);
    assert_eq!(l.budgets().status(&l.account, &0).spent, 0);
}

#[test]
fn nobody_else_can_open_an_entry_for_the_account() {
    let l = Lab::new();
    let mut config = l.config();
    // The attacker names their own fee account and executor.
    let attacker = SigningKey::from_bytes(&[13u8; 32])
        .verifying_key()
        .to_bytes();
    config.fee = g_address(&l.env, attacker);
    config.executor = config.fee.clone();
    let open = l.invocation(&l.budgets, "open", std::vec![l.sc(config.clone())]);

    // As the transaction source, with no authorization from the account.
    l.env
        .host()
        .set_source_account(account_id(attacker))
        .unwrap();
    l.env.set_auths(&[SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: open.clone(),
    }]);
    assert!(l.budgets().try_open(&config).is_err());

    // Through the account's execute, signed by a passkey that is not its
    // signer.
    let other = SoftPasskey::from_seed([8u8; 32]);
    assert!(!l.open(&other, &config));

    l.env.set_auths(&[]);
    assert_eq!(l.budgets().count(&l.account), 0);

    // The same config, opened by the account itself, is accepted.
    assert!(l.open(&l.passkey, &config));
    assert_eq!(l.budgets().count(&l.account), 1);
}

#[test]
fn the_owner_opens_directly_under_the_any_contract_admin_rule() {
    // The account's own passkey signing `open` on the budget contract
    // directly, not through `execute`: the constructor's admin rule is
    // any-contract, so it authorizes the call.
    let l = Lab::new();
    let config = l.config();
    let open = l.invocation(&l.budgets, "open", std::vec![l.sc(config.clone())]);
    l.env.set_auths(&[l.signed(&l.passkey, open)]);
    assert!(l.budgets().try_open(&config).is_ok());
    l.env.set_auths(&[]);
    assert_eq!(l.budgets().count(&l.account), 1);
}
