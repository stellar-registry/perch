#![no_std]

/// Lifetime accounting, in the token's smallest units. No renewal/reset
/// entry point exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub cap: u128,
    pub spent: u128,
    pub low: u128,
    pub target: u128,
    pub expires: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refill<R> {
    pub recipient: R,
    pub amount: u128,
    pub total: u128,
}

/// This exact function is called by the contract and extracted to Lean.
/// There is no requested destination or requested amount.
pub fn plan<R>(registered: R, b: Budget, balance: u128, ledger: u32) -> Option<Refill<R>> {
    if b.spent > b.cap || b.low > b.target || balance >= b.low || ledger > b.expires {
        return None;
    }
    let amount = b.target - balance;
    if amount == 0 || amount > b.cap - b.spent {
        return None;
    }
    Some(Refill {
        recipient: registered,
        amount,
        total: b.spent + amount,
    })
}
