# perch-fee-budget

Tops up a fee account from a treasury, inside limits the treasury agreed to
once. A fee account is a classic `G` account a wallet uses as the source and
fee payer of a user's transactions; the treasury is the user's Perch account.

One deployed contract holds every budget. A budget is a persistent entry keyed
by `(treasury, index)`, so a wallet lists an account's budgets from its address
alone: `count(treasury)`, then `status(treasury, i)` for `i` in `0..count`.

| Entry point | Requires | Does | Fails with |
| --- | --- | --- | --- |
| `open(config) -> Result<u32, Error>` | `config.treasury` | Stores a new entry at the treasury's next index and returns it. | `InvalidConfig` for a negative or zero `cap`, `low` or `target`, `low > target`, `expires` not after the current ledger or past what an allowance can live to, or `fee == treasury` |
| `refill(treasury, index) -> Result<i128, Error>` | the entry's `executor` | If the fee account's token balance is below `low`, the entry is neither expired nor closed, and the remaining cap covers `target - balance`, moves exactly that from the treasury to the fee account with `transfer_from` and adds it to `spent`. | `NotFound`, `Closed`, `NoRefill` (balance not below `low`, expired, or cap short), `InvalidBalance`; a failed `transfer_from` fails the call with the token's error |
| `close(treasury, index) -> Result<(), Error>` | the treasury | Closes the entry for good: `refill` fails with `Closed` from then on. There is no reopen. | `NotFound` |
| `status(treasury, index) -> Result<Status, Error>` | | The entry: its `Config`, `spent`, `closed`. | `NotFound` |
| `count(treasury) -> u32` | | How many entries the treasury has opened. | |

The fallible entry points return `Result<_, Error>`, so a refusal reaches the
caller as a typed contract error with a fixed code (`InvalidConfig` = 1,
`Closed` = 2, `NoRefill` = 3, `InvalidBalance` = 4, `NotFound` = 5,
`InvalidAmount` = 6) and rolls back the call. The generated client's
`try_open`, `try_refill`, `try_close` and `try_status` return it as
`Err(Ok(Error))`. `Error` is defined outside the `contract` feature, so a
consumer built with `default-features = false` matches on it too.

Amounts (`cap`, `low`, `target`, `spent`, and what `refill` returns and
reports in its `Refilled` event) are `i128` in the token's smallest units, as
SEP-41 tokens count them. The contract converts them to the planner's `u128`
after `open` has refused negative values, so the conversion is lossless; a
token reporting a negative balance for the fee account fails `refill` with
`InvalidBalance`.

Nothing in an entry changes after `open` except `spent` and `closed`. `cap` is
a lifetime total with no reset. The caller of `refill` chooses neither the
recipient nor the amount. The contract has no admin and no upgrade entry point:
it is the spender of every enrolled treasury's allowance, so its code must not
change.

The refill decision is `perch_fee_budget_core::plan`, whose Lean proof shows
every accepted plan pays the registered fee account a positive amount and keeps
cumulative spending within the cap
([`perch-fee-budget-core`](../perch-fee-budget-core/README.md)).

## Enrolling a Perch account

A new Perch account's admin rule is the any-contract admin rule, so the
account also authorizes direct calls to other contracts, such as `open` on the
fee-budget contract. An account created before that rule keeps the self-admin
rule, scoped to the account, and authorizes only calls it makes itself through
`execute`. Either account opens and funds an entry with two such calls:

```
execute(budgets, open, [config])
execute(token, approve, [account, budgets, amount, expiration_ledger])
```

`open` requires the treasury because every account approves the same spender:
without that check anyone could open an entry naming another account as
treasury, with their own fee account, and draw on its allowance.

## Choosing `low` and `target`

`refill` reads the fee account's balance through the token contract. For
native XLM that is the account's whole balance, its minimum reserve included.
When the fee account submits the refill itself, as source and executor, the
transaction's fee is charged before `refill` runs, so `low` has to leave room
above the reserve for that fee. A `low` at the reserve never refills: a fee
account down to its reserve can pay no fee, yet its balance is not below
`low`. `native_xlm_low_must_leave_room_above_the_reserve` shows both cases
against the native asset's contract.

## Allowances

`approve` replaces an allowance; it does not add to it. An account with more
than one live entry approves the sum of their remaining caps
(`cap - spent` of each entry neither closed nor expired). Each entry's own cap
still limits what its fee account can receive.

A token allowance carries its own expiration ledger, which the network bounds
by its maximum entry lifetime from the ledger of the `approve`. `open` refuses an
`expires` past that same bound (`max_live_until_ledger`), so an entry never
promises refills beyond any allowance the treasury could grant alongside it.
An allowance shorter than the entry is possible; once it lapses, refills fail
until the treasury approves again.

## Storage

Entries and each treasury's count live in persistent storage. `open`,
`refill` and `close` extend the touched entry, and the contract instance, to
the network's maximum TTL. A read of an entry that does not exist fails with
`NotFound`; it never reads as a fresh entry with nothing spent. An archived
entry is restored on access, not read as absent, and `open` refuses to write
over an index that already holds an entry.

## Tests

```
cargo test -p perch-fee-budget
cargo test -p perch-integration-tests --test fee_budget
bash crates/perch-fee-budget-core/proof/run.sh
```

The unit tests run against a real Stellar asset contract for an issued asset,
and against the native XLM asset contract for the reserve guidance. The
integration test uses a Perch account as treasury under enforced
authorization: it opens and approves through `execute` with a WebAuthn passkey
assertion, a classic fee account that is also the executor refills as the
transaction source, and nobody else can open an entry for the account.
