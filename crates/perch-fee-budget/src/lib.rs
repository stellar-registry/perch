#![no_std]
//! Fee-refill budgets: one deployed contract holds every treasury's budgets.
//!
//! A budget tops up a fee account (a classic account a wallet uses as the
//! source and fee payer of its transactions) from a treasury's token
//! allowance, inside limits the treasury fixed once at `open`. Its entry is
//! keyed by `(treasury, index)`, so a wallet lists an account's budgets from
//! the account's address alone (`count`, then `status` per index).
//!
//! The treasury consents by calling `open` itself (a Perch account through its
//! `execute`), then approves this contract as spender. Every enrolled treasury
//! approves the same spender, so `open` requires the treasury: nobody else can
//! open an entry that draws on its allowance. `refill` requires the entry's
//! executor and pays only the entry's fee account, the amount the planner in
//! `perch-fee-budget-core` computes from the fee account's balance. Nothing in
//! an entry changes after `open` except `spent` and `paused`. There is no
//! admin and no upgrade entry point: the contract is the spender of every
//! enrolled allowance, so its code must not change.
use soroban_sdk::{contractclient, contracttype, Address, Env};

/// What a treasury agrees to at `open`. Amounts are `i128` in the token's
/// smallest units, as SEP-41 tokens count them; `open` refuses negative ones.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The account whose allowance pays for refills.
    pub treasury: Address,
    /// The token both the allowance and the fee account's balance are in.
    pub token: Address,
    /// The only recipient a refill can pay.
    pub fee: Address,
    /// The only address that can call `refill`.
    pub executor: Address,
    /// Lifetime ceiling on `spent`. It never resets.
    pub cap: i128,
    /// A refill happens only while the fee account's balance is below this.
    pub low: i128,
    /// A refill brings the fee account's balance up to exactly this.
    pub target: i128,
    /// The last ledger a refill can happen in.
    pub expires: u32,
}

/// One budget entry.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub config: Config,
    /// Total paid out over the entry's lifetime.
    pub spent: i128,
    /// Set once by `pause`; never cleared.
    pub paused: bool,
}

/// The entry points other contracts and tools call, without linking the
/// contract itself (build with `default-features = false`).
#[contractclient(name = "FeeBudgetClient")]
pub trait FeeBudgetInterface {
    /// Store a new entry at the treasury's next index and return the index.
    /// Requires `config.treasury`.
    fn open(e: Env, config: Config) -> u32;
    /// Top up the entry's fee account to `target`; returns the amount paid.
    /// Requires the entry's executor.
    fn refill(e: Env, treasury: Address, index: u32) -> i128;
    /// Stop the entry for good. Requires the treasury.
    fn pause(e: Env, treasury: Address, index: u32);
    /// The entry at `(treasury, index)`; fails if there is none.
    fn status(e: Env, treasury: Address, index: u32) -> Status;
    /// How many entries `treasury` has opened: indexes `0..count`.
    fn count(e: Env, treasury: Address) -> u32;
}

#[cfg(feature = "contract")]
mod implementation {
    use super::*;
    use perch_fee_budget_core::{plan, Budget};
    use soroban_sdk::{
        contract, contracterror, contractevent, contractimpl, panic_with_error, token,
    };

    #[contracttype]
    #[derive(Clone)]
    enum Key {
        /// `Status` of the entry at `(treasury, index)`.
        Budget(Address, u32),
        /// The treasury's next index.
        Count(Address),
    }

    #[contracterror]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(u32)]
    pub enum Error {
        /// `open` refused the configuration.
        InvalidConfig = 1,
        /// The entry was paused.
        Paused = 2,
        /// The planner declined: balance not below `low`, expired, or the
        /// remaining cap does not cover the top-up.
        NoRefill = 3,
        /// The token reported a negative balance for the fee account.
        InvalidBalance = 4,
        /// No entry at `(treasury, index)`.
        NotFound = 5,
        /// An amount did not convert between the token's `i128` and the
        /// planner's `u128`. A validated entry never reaches this.
        InvalidAmount = 6,
    }

    #[contractevent]
    pub struct Opened {
        #[topic]
        pub treasury: Address,
        #[topic]
        pub index: u32,
        pub fee: Address,
        pub executor: Address,
    }

    #[contractevent]
    pub struct Refilled {
        #[topic]
        pub treasury: Address,
        #[topic]
        pub index: u32,
        pub fee: Address,
        pub amount: i128,
        pub spent: i128,
    }

    #[contractevent]
    pub struct Paused {
        #[topic]
        pub treasury: Address,
        #[topic]
        pub index: u32,
    }

    #[contract]
    pub struct PerchFeeBudget;

    /// Keep an entry, and the instance holding the code, live for as long
    /// as the network allows. Archived entries are restored on access, never
    /// read as absent, so a lapsed TTL can cost a restore but never a reset.
    fn keep(e: &Env, key: &Key) {
        let max = e.storage().max_ttl();
        e.storage().persistent().extend_ttl(key, max, max);
        e.storage().instance().extend_ttl(max, max);
    }

    /// The stored entry. A missing entry fails: it is never treated as a
    /// fresh one with nothing spent.
    fn load(e: &Env, key: &Key) -> Status {
        e.storage()
            .persistent()
            .get(key)
            .unwrap_or_else(|| panic_with_error!(e, Error::NotFound))
    }

    /// A stored amount for the planner. `open` refused negative ones, so
    /// the conversion is lossless.
    fn unsigned(e: &Env, v: i128) -> u128 {
        u128::try_from(v).unwrap_or_else(|_| panic_with_error!(e, Error::InvalidAmount))
    }

    /// A planned amount back in the token's terms. It is at most `cap`, an
    /// `i128`, so it always fits.
    fn signed(e: &Env, v: u128) -> i128 {
        i128::try_from(v).unwrap_or_else(|_| panic_with_error!(e, Error::InvalidAmount))
    }

    #[contractimpl]
    impl FeeBudgetInterface for PerchFeeBudget {
        fn open(e: Env, config: Config) -> u32 {
            config.treasury.require_auth();
            // `expires` is bounded by what the treasury's allowance can
            // promise: an allowance cannot live past the network's maximum
            // entry lifetime from now.
            if config.cap <= 0
                || config.low <= 0
                || config.target <= 0
                || config.low > config.target
                || config.expires <= e.ledger().sequence()
                || config.expires > e.ledger().max_live_until_ledger()
                || config.fee == config.treasury
            {
                panic_with_error!(&e, Error::InvalidConfig);
            }
            let count = Key::Count(config.treasury.clone());
            let index: u32 = e.storage().persistent().get(&count).unwrap_or(0);
            let key = Key::Budget(config.treasury.clone(), index);
            // Indexes are never reused, so an entry's history is never
            // overwritten, whatever happened to the count.
            if e.storage().persistent().has(&key) {
                panic_with_error!(&e, Error::InvalidConfig);
            }
            let next = index
                .checked_add(1)
                .unwrap_or_else(|| panic_with_error!(&e, Error::InvalidConfig));
            e.storage().persistent().set(&count, &next);
            keep(&e, &count);
            Opened {
                treasury: config.treasury.clone(),
                index,
                fee: config.fee.clone(),
                executor: config.executor.clone(),
            }
            .publish(&e);
            e.storage().persistent().set(
                &key,
                &Status {
                    config,
                    spent: 0,
                    paused: false,
                },
            );
            keep(&e, &key);
            index
        }

        fn refill(e: Env, treasury: Address, index: u32) -> i128 {
            let key = Key::Budget(treasury.clone(), index);
            let mut s = load(&e, &key);
            s.config.executor.require_auth();
            if s.paused {
                panic_with_error!(&e, Error::Paused);
            }
            let token = token::Client::new(&e, &s.config.token);
            let balance = u128::try_from(token.balance(&s.config.fee))
                .unwrap_or_else(|_| panic_with_error!(&e, Error::InvalidBalance));
            let p = plan(
                s.config.fee.clone(),
                Budget {
                    cap: unsigned(&e, s.config.cap),
                    spent: unsigned(&e, s.spent),
                    low: unsigned(&e, s.config.low),
                    target: unsigned(&e, s.config.target),
                    expires: s.config.expires,
                },
                balance,
                e.ledger().sequence(),
            )
            .unwrap_or_else(|| panic_with_error!(&e, Error::NoRefill));
            let amount = signed(&e, p.amount);
            s.spent = signed(&e, p.total);
            e.storage().persistent().set(&key, &s);
            keep(&e, &key);
            // A failed transfer (allowance short or expired, treasury short)
            // fails the call, which rolls `spent` back with it.
            token.transfer_from(
                &e.current_contract_address(),
                &treasury,
                &p.recipient,
                &amount,
            );
            Refilled {
                treasury,
                index,
                fee: p.recipient,
                amount,
                spent: s.spent,
            }
            .publish(&e);
            amount
        }

        fn pause(e: Env, treasury: Address, index: u32) {
            treasury.require_auth();
            let key = Key::Budget(treasury.clone(), index);
            let mut s = load(&e, &key);
            s.paused = true;
            e.storage().persistent().set(&key, &s);
            keep(&e, &key);
            Paused { treasury, index }.publish(&e);
        }

        fn status(e: Env, treasury: Address, index: u32) -> Status {
            load(&e, &Key::Budget(treasury, index))
        }

        fn count(e: Env, treasury: Address) -> u32 {
            e.storage()
                .persistent()
                .get(&Key::Count(treasury))
                .unwrap_or(0)
        }
    }

    #[cfg(test)]
    mod test;
}

#[cfg(feature = "contract")]
pub use implementation::{Error, PerchFeeBudget};
