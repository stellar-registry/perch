# Recovery resource budgets

The resource budgets every recovery transaction must meet, the results
against them, and how the document caps (spec §7.5) were sized. ZK recovery
is retired: no recovery mode proves anything on the client or uses the
membership pool, so the proving budgets (§1) and the pool's depth rule (§5)
no longer apply to recovery.

Where each number lives:

- **The network limits**: [Network limits](#network-limits), below.
- **Full transactions on testnet**, against the deployed wasm:
  [`docs/deploy/testnet-exercise.md`](../deploy/testnet-exercise.md), from
  the raw record `deployments/testnet-exercise.json`.
- **Full transactions in process** (the release-stack suite), the document
  cap sizing, and signer transitions: this file.

## What to record with every measurement

- Commit and toolchain versions (rustc, soroban-sdk, stellar-cli).
- The network's resource limits at measurement time, read from the
  network's config settings. Budgets below are fractions of those limits,
  not absolute numbers, so a limit change moves the threshold with it.

## Network limits

`stellar network settings` on testnet, 2026-12-23, at protocol 30. Every
value equals what testnet and mainnet both reported at protocol 29 on
2026-10-03, and soroban-sdk 30's test environment enforces the same
per-transaction limits. Every per-transaction budget in this file is a
fraction of these.

| Limit | Value |
| --- | --- |
| `tx_max_instructions` | 400,000,000 |
| `tx_memory_limit` | 41,943,040 B (40 MiB) |
| `tx_max_size_bytes` | 132,096 B |
| `contract_max_size_bytes` | 131,072 B |
| `tx_max_write_ledger_entries` / `tx_max_write_bytes` | 200 / 132,096 B |
| `tx_max_footprint_entries` (distinct ledger keys, read-only plus read-write) | 400 |
| `tx_max_contract_events_size_bytes` | 16,384 B |
| `max_entry_ttl` | 3,110,400 ledgers (about 180 days) |

## 1. Proving (retired)

No recovery flow proves anything: a guardian approval is a signature the
guardian's own authorization checks. The proving budgets and results of the
retired ZK mode are in `docs/zk/measurements.md` at the tag that built the
deployed ZK adapter
([`perch-zk-adapter-v0.2.1`, Proving](https://github.com/stellar-registry/perch/blob/perch-zk-adapter-v0.2.1/docs/zk/measurements.md#proving)).

## 2. Full transactions (on-chain)

Each row is the complete transaction against the release Wasm under
enforcing authorization, with no mock verifier. Each
records CPU instructions, memory, footprint entries, written entries, disk
read bytes, write bytes, transaction size, event bytes, resource fee, and
inclusion latency.

| Transaction | Worst case to measure |
| --- | --- |
| Enroll through `apply_doc` (compile, `rcv_sync`) | largest supported document |
| `begin_lost_key` (includes `derive_target`) | largest supported document |
| `begin_compromise` (includes `derive_target` over the baseline) | largest supported document |
| `publish_baseline` | largest supported document |
| `submit_guardian` | promoting approval under `Protected` (includes `rcv_gate`) |
| `submit_key_guardian` | promoting signature under `Protected`, through the costliest released verifier |
| Completion `apply_doc` (recovery rule) | a pre-recovery document and a target both at the document caps with every slot differing (spec §7.5), every removed credential revoked |
| Completion after rule churn | the row above, after many prior ordinary applies of a maximum-size document; must not grow with the number of past applies |
| Cancellation | the quorum's last approval, clearing the freeze |
| `approve_change` | one guardian, `Reconfigure` or `Upgrade` |
| `approve_change_key` | one key guardian, through the costliest released verifier |
| `Protected` reconfiguration `apply_doc` | reading the recorded quorum, documents at the caps |
| `Protected` `schedule_upgrade` | reading recorded approvals |
| `execute_upgrade` (includes the `rcv_upgrade` epoch bump) | — |
| Promotion after an attacker opened many collecting attempts | promotion with `invalidate_below` (must not grow with the number of siblings) |
| Ordinary authorization overhead | `__check_auth` reading the freeze mirror and checking reserved names, versus rule evaluation alone |

**Budget for every row:** at most 75% of the network's per-transaction
limit for instructions, memory, footprint entries (the transaction's
distinct ledger keys, read-only plus read-write, of 400), written entries
(the read-write keys, of 200), disk read bytes, write bytes, transaction
size, and contract-event bytes. Each is a hard per-transaction limit. The
headroom covers authorization growth (more guardians) and network limit
changes. The document caps (spec §7.5) are set from the frontier where
every completion and reconfiguration row stays within budget
([Document caps](#document-caps)).

## 3. End-to-end latency

| Flow | Measured from → to | Proposed budget |
| --- | --- | --- |
| Guardian approval | a guardian opens the request → their approval is included | ≤ 1 min p95, excluding human time |
| Completion | timelock elapsed → target installed | ≤ 1 min p95 |

## 4. Storage and rent

| Item | Per | Metric |
| --- | --- | --- |
| Controller state | account | entries, bytes, rent per year at maximum TTL |
| Revoked set | account | bytes per revoked credential |
| Recorded change approval | guardian | bytes, rent |
| `renew` | call | fee |

## 5. Depth decision rule (retired)

This rule chose the ZK membership pool's depth from the §1 and §2 budgets.
No recovery mode uses the pool, so it no longer applies.

The budgets above are the proposed values; no reviewed confirmation or
replacement of them is recorded.

## Results

### Status of every budget row

States: **Measured** (within budget unless stated; the cell says where);
**Required before launch** (unmeasured, and an input to the depth rule);
**Unmeasured** (no result, and not an input to the depth rule).

| Row | State | Result and evidence |
| --- | --- | --- |
| §2 enrollment through `apply_doc` | Measured: in process (at the caps) and on testnet | Within budget. |
| §2 `begin_lost_key`, `begin_compromise`, `publish_baseline` | Measured: in process (at the caps) and on testnet | Within budget. |
| §2 `submit_guardian` (promoting) | Measured: in process and on testnet | Within budget. |
| §2 completion `apply_doc` | Measured: in process (at the caps, every worst-case flow) and on testnet | Within budget. Binding row at the caps: [Document caps](#document-caps). |
| §2 completion after rule churn | Measured without churn; bounded by construction | The reconcile reads only its installed-rule records, never historical rule ids ([implementation.md](implementation.md#delta-apply-spec-75)). `completion_cost_does_not_grow_with_policy_churn` (native contracts, in process) finds the same completion entry count after 1 and after 40 applies of one document near the rule cap; identical re-applies create no new rule ids, so the test does not itself produce churn. |
| §2 cancellation, `approve_change` | Measured: in process and on testnet | Within budget. |
| §2 `submit_key_guardian`, `approve_change_key`, key-guardian cancellation | Measured in process only (perch-mldsa-verifier 0.2.0, the protocol-30 host function) | Within budget ([key guardians](#in-process-measurements-release-stack-suite)). Not run on testnet. |
| §2 `Protected` reconfiguration, `schedule_upgrade` | Measured: in process (reconfiguration at the caps) and on testnet | Within budget. |
| §2 `execute_upgrade` | Measured in process only | Within budget. Not run on testnet: the upgrade delay is 120 960 ledgers. |
| §2 promotion after many collecting attempts | Measured without siblings; bounded by construction | Promotion writes one `invalidate_below` value whatever the number of siblings (spec §6.3 T4); the promoting rows above are within budget. No run with many siblings. |
| §2 ordinary authorization overhead | Measured on testnet (absolute cost) | Direct authorization and `execute` are within budget ([testnet-exercise.md](../deploy/testnet-exercise.md), "Against the budget"). The overhead versus plain `do_check_auth` is unmeasured. |
| §2 disk read bytes, every row | Required before launch | Neither the release-stack suite nor the testnet exercise reports disk read bytes. |
| §2 transaction size, every row | Measured on testnet | Within budget. The in-process suite does not meter transaction size. |
| §2 memory, every row | Measured in process | Within budget. The RPC does not report memory, so testnet rows have none. |
| §3 every flow | Unmeasured | No end-to-end p95. The testnet exercise reports single-transaction inclusion latency per row. |
| §4 controller state, revoked set, recorded change approvals, `renew` fees | Unmeasured | The testnet exercise reports the total fees of enrollment and promotion, which are dominated by rent. |

### Testnet

[`docs/deploy/testnet-exercise.md`](../deploy/testnet-exercise.md) holds
the per-row figures ("Against the budget") and every transaction. Source:
the stack deployed from commit `7ae915dc1ac6ae36cacf6db87794b056923d3b1f`
([`deployments/testnet.json` at `bb746f9`](https://github.com/stellar-registry/perch/blob/bb746f9d03c593f0d5a2518c6900e00c938f95ec/deployments/testnet.json):
builder `scaffold`, rustc 1.97.1, stellar
27.0.0, scaffold 0.0.27), protocol-29 limits, enforcing authorization with
real passkeys, G-account guardians, and real proofs over witnesses rebuilt
from the deployed pool. Every row is within budget. The deployed adapter's
`circuit_id()` is
`9e39c41f4f35aad43e64b255dfe3ba13f10e8c9d36d6f56fce23c2d97c0a0b4a`, the
`vk_sha256` of `perch_zk_recovery` in that commit's `circuits/manifest.json`. The
release-stack suite passed 18 of 18 (every test but `cap_sweep`) against
the bytes fetched back from that deployment, and CI reruns it on those
bytes whenever the deployment's commit is in the branch's history. That
deployment predates the retirement of ZK recovery; the exercise against the
next deployment replaces these figures.

### In-process measurements (release-stack suite)

`crates/integration-tests/tests/release_stack.rs` meters every flow in
process on release wasm, with real passkey assertions and enforcing
authorization, and asserts each row within 75% of every limit it meters
(instructions, memory, footprint, written entries, write bytes, events; not
disk read bytes or transaction size). Footprint is the transaction's
distinct ledger keys, read-only plus read-write, which is what the network
limits (400); written entries are the read-write keys (200).
`the_metered_footprint_is_the_simulated_transactions` checks both counts
against an RPC-style simulation of every binding `apply_doc`.

**Source of the figures below:** 2026-12-23, the stack
`scripts/build-stack.sh --builder contract` built from the source on
soroban-sdk 30 (rustc 1.99.1, soroban-sdk 30.1.0, soroban-env-host 30.0.1,
stellar 30.0.1), with the 8 × 10 caps and the
grant documents. Each completion at the caps runs after the thief applied
three grant documents of the densest grant the grant caps admit; the
figure is the costlier of a forked and a long-lived host. CI's
`release-stack-source` job runs the same assertions on every change to the
current source.

"At the caps" rows use the costliest document the caps admit
([Document caps](#document-caps)). Percentages are of the per-transaction
limits the SDK's tests enforce, the same in soroban-sdk 29 and 30
([Network limits](#network-limits)).

| Row | Instructions | Memory | Footprint | Written | Write bytes | Events |
| --- | --- | --- | --- | --- | --- | --- |
| Enroll `GuardianOnly` through `apply_doc`, at the caps | 112.9M (28.2%) | 3.1 MB | 28 | 7 | 20 860 | 584 |
| `begin_lost_key` / `begin_compromise`, at the caps | 118.1M (29.5%) | 4.1 MB | 27 | 2 | 2 216 | 248 |
| `publish_baseline`, at the caps | 82.4M (20.6%) | 2.2 MB | 13 | 1 | 7 824 | 0 |
| `submit_guardian` (promoting, sets the freeze) | 2.4M | 0.9 MB | 13 | 6 | 1 940 | 368 |
| Thief's `apply_doc`, at the caps (every key swapped, names kept, every program and cap changed) | 121.1M (30.3%) | 3.2 MB | 35 | 5 | 19 764 | 368 |
| Compromise completion, at the caps, names kept, every cap changed | 123.3M (30.8%) | 4.3 MB (10.3%) | 54 (13.5%) | 30 (15.0%) | 25 524 (19.3%) | 3 032 (18.5%) |
| Compromise completion, at the caps, names kept, every program changed | 122.9M (30.7%) | 4.3 MB | 46 | 30 | 25 524 | 3 032 |
| Compromise completion, at the caps, every rule renamed | 118.8M (29.7%) | 4.4 MB | 54 | 30 | 25 524 | 3 032 |
| Lost-key completion, at the caps (every signer revoked) | 120.2M (30.0%) | 3.5 MB | 38 | 22 | 24 588 | 1 976 |
| Cancellation (the quorum's last approval, clears the freeze) | 1.9M | 0.7 MB | 12 | 6 | 1 788 | 332 |
| `approve_change` | 0.8M | 0.3 MB | 8 | 2 | 396 | 192 |
| `Protected` reconfiguration, at the caps, every rule edited | 122.3M (30.6%) | 3.4 MB | 29 | 7 | 20 864 | 584 |
| `Protected` reconfiguration, at the caps, every rule replaced | 117.3M (29.3%) | 3.3 MB | 37 | 7 | 20 848 | 584 |
| `Protected` `schedule_upgrade` | 6.6M | 1.0 MB | 13 | 2 | 696 | 196 |
| `execute_upgrade` | 6.6M | 1.0 MB | 12 | 4 | 708 | 696 |

Every row is within 75% of every metered limit.

Against the same source built on soroban-sdk 29.0.1 (stellar 27.0.0),
every row moves by at most 0.1M instructions and 0.1 MB of memory; no
footprint, written entry, write byte, or event byte changes.

**Key guardians** (`protected_key_guardian_freeze_and_cancellation`: three
ML-DSA-65 key guardians, quorum 2;
`mixed_guardian_lost_key_recovery_and_the_loss_owner_can_veto`: three
address and three key guardians, quorum 2, under `Loss`), checked by
perch-mldsa-verifier 0.2.0 built from this source, which verifies with the
protocol-30 host function.

| Row | Instructions | Memory | Footprint | Written | Write bytes | Events |
| --- | --- | --- | --- | --- | --- | --- |
| Enroll three key guardians (`Protected`) through `apply_doc` | 27.8M (6.9%) | 2.5 MB | 24 | 7 | 4 188 | 584 |
| `submit_key_guardian` (not promoting) | 4.0M | 0.6 MB | 9 | 1 | 1 156 | 0 |
| `submit_key_guardian` (promoting, sets the freeze) | 5.4M | 1.1 MB | 13 | 5 | 1 964 | 368 |
| Cancellation (the key quorum's last signature, clears the freeze) | 5.0M | 0.9 MB | 12 | 5 | 1 908 | 332 |
| `approve_change_key` | 3.8M | 0.6 MB | 8 | 1 | 324 | 192 |
| Enroll three address and three key guardians (`Loss`) through `apply_doc` | 29.9M (7.5%) | 2.5 MB | 24 | 7 | 4 484 | 584 |
| `submit_key_guardian` (promoting under `Loss`, after an address guardian) | 4.8M | 0.8 MB | 13 | 4 | 1 476 | 224 |
| Lost-key completion after address and key guardians | 27.1M (6.8%) | 2.5 MB | 27 | 15 | 6 328 | 1 052 |

Released 0.1.1, which verifies in guest wasm, took 95.5M to 97.2M
instructions per submission on soroban-sdk 29. A completion calls no
verifier: its cost does not depend on which kind of guardian authorized
the attempt. A key guardian's submission writes one entry fewer than an
address guardian's: it consumes no authorization nonce.

### Configuration revision

The configuration revision adds one instance field, written by every
`apply_doc` and executed upgrade, and 28 bytes to `DocApplied` (its
`revision` field). The release-stack suite on stacks built from `704aa23`
and from the source with the revision (`build-stack.sh --builder contract`,
real proofs, the same toolchain), all eighteen measured rows:

| Change per row | Instructions | Memory | Footprint | Written entries | Write bytes | Events |
| --- | --- | --- | --- | --- | --- | --- |
| Every `apply_doc` (thieves, completions, enrollment, reconfigurations) | -0.29M to +0.21M | +5 to +8 KB | 0 | 0 | +28 | +28 bytes |
| `begin_*`, `publish_baseline`, factory `create_passkey` | +0.02M to +0.15M | +4 to +89 KB | 0 | 0 | 0 | 0 |

Every apply already writes the instance, so no row gains a footprint or
written entry. Instructions move by at most 0.07% of the limit, in both
directions. The binding rows stay binding: the reprogram thief's completion
at 294.4M (73.6%), and written entries at 141 (70.5%, the renamed thief).

### Document caps

**The caps are 8 declared signers, 10 document rules, 8 192 canonical
bytes, and rule names of at most OZ's 20 bytes**
(`perch_doc_compiler::{MAX_DOC_SIGNERS, MAX_DOC_RULES,
MAX_DOC_CANONICAL_BYTES, MAX_RULE_NAME_BYTES}`). The generated recovery rule
is additional to the 10. `MAX_DOC_RULES` was 11 when this document's
figures were measured; storing each document's rule-eval rule set took the
binding compromise completion at 8 × 11 to 77.3% of instructions, and the
cap became 10 (74.2% at 8 × 10, all eight flows,
bitswell-hq/stellar-registry__perch#56). The tables below predate that
change. The `worst_case_*` tests in `release_stack.rs` run
all eight worst-case flows at the compiled-in caps and assert each stays
within budget, so lowering a limit or growing a flow's cost fails CI's
`release-stack-source` job. Rerun `scripts/cap-sweep.py` after a change to
the reconcile, the controller's or the account's storage, or a network
limit.

**Worst cases.** A completion's cost depends on how its source and target
differ, so the flows are the ones with the largest difference, every way
the diff can go:

- **Compromise recovery after a thief replaced every key.** A thief holding
  the owner key under `Protected` changes every signer's key without a
  condition (no recovery text changes), and the completion revokes both key
  sets. The thief also chooses the diff:
  - keep every rule's name, so the reconcile picks each rule's path;
  - rename every rule, so every rule is removed and added;
  - keep every name but change every interpreter program and cap
    (reparam), every program (reprogram), or every cap (recap), so every
    policy is reinstalled whichever path is taken.
- **Lost-key recovery replacing every signer.**
- **A `Protected` reconfiguration replacing every key**, with the recorded
  quorum, both with every rule kept by name and with every rule renamed.

**Method.** `cap_sweep` (in `release_stack.rs`) runs those eight flows
(`WORST_FLOWS`) over a document shape, and `scripts/cap-sweep.py` runs it
over signer and rule counts and tabulates the worst share of every limit.
The shape is the costliest the caps admit:

- every signer is a passkey (the longest key the stack's verifiers take),
  named by some rule, as many per rule as OZ allows;
- every rule but `admin` and the owner's activity rule carries both
  policies (the interpreter and a spending cap);
- the document is padded to the larger of 8 192 bytes and its own size,
  with a `string-in` argument constraint and rule names at OZ's 20-byte
  limit.

`cap-sweep.py --simulate` checks the metered footprint and written entries
against an RPC-style simulation inside a sweep: 63 of 63 `apply_doc` calls
matched at 6 signers and 14 rules, 8 and 11, and 10 and 9.

**Frontier.** Source: 2026-10-07, a stack built from the archive branch's
source with the current reconciler and the compiler's caps raised (15
signers, OZ's per-rule maximum; 32 rules; 32 768 bytes); exact commit not
recorded. For each signer count, the most rules within budget and the first
row past it, as the worst share of each limit over the eight flows (bold:
over 75%, or the caps):

| Signers | Rules | Instructions | Memory | Footprint | Written entries | Write bytes | Events |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2 | 17 | 62.8% | 73.2% | 37.8% | 70.5% | 40.1% | 10.0% |
| 2 | 18 | 64.3% | **77.3%** | 39.2% | 73.5% | 41.1% | 10.0% |
| 4 | 16 | 69.6% | 74.3% | 39.8% | 73.5% | 43.2% | 13.3% |
| 4 | 17 | 71.6% | **78.8%** | 41.2% | **76.5%** | 44.4% | 13.3% |
| 6 | 14 | 74.5% | 70.4% | 40.2% | 73.5% | 44.3% | 16.5% |
| 6 | 15 | **77.3%** | **75.2%** | 41.8% | **76.5%** | 45.8% | 16.5% |
| **8** | **11** | **73.6%** | **60.5%** | **39.2%** | **70.5%** | **42.8%** | **19.7%** |
| 8 | 12 | **77.1%** | 65.5% | 40.8% | 73.5% | 44.5% | 19.7% |
| 10 | 9 | 72.6% | 54.4% | 39.8% | 70.5% | 41.8% | 22.9% |
| 10 | 10 | **76.8%** | 59.6% | 41.2% | 73.5% | 43.8% | 22.9% |
| 12 | 8 | 73.6% | 52.6% | 41.8% | 73.5% | 42.1% | 26.1% |
| 12 | 9 | **79.0%** | 58.3% | 43.2% | **76.5%** | 44.3% | 26.1% |
| 15 | 5 | 62.2% | 40.0% | 42.5% | 73.5% | 37.8% | 31.0% |
| 15 | 6 | 69.0% | 45.9% | 44.0% | **76.5%** | 40.3% | 31.0% |

**What binds.**

- **Instructions bind from 6 to 12 signers**, in the thief who keeps every
  name and changes every program.
- **Memory binds at 2 and 4 signers.**
- **Written entries bind at 15 signers.** Everywhere else they are close
  behind, in the renamed thief's completion: it replaces every rule whole,
  and each capped rule it replaces writes 6 entries (old and new rule,
  program, and spending window).
- **The footprint is never above 44.0%; events never above 31.0%.**

At the caps the worst share is instructions at 73.6%, in the reprogram
thief's completion; written entries are at 70.5% (the renamed thief).
Every shape up to the caps fits the 8 192-byte canonical cap. Other
frontier points are 2 and 17, 4 and 16, 6 and 14, 10 and 9, 12 and 8, and
15 and 5.

**Why the reprogram thief bound on instructions in that measurement.** The
reconcile then ran on OZ's context-rule registry and priced ledger writes
only. For a rule whose name was kept and whose program changed, the
in-place edit wrote fewer entries than a replacement (one
`reconcile_signers` and a reinstall of the interpreter policy, against a
removal and an addition), so the reconcile edited the rule in place. Each
of those OZ calls re-read the rule and its signers, so the in-place path
cost more instructions than the replacement would have. The account now
keeps its own rule records ([`implementation.md`](implementation.md#delta-apply-spec-75)).

**Rule names.** The compiler refuses a rule name longer than OZ's 20-byte
context-rule limit (`MAX_RULE_NAME_BYTES`), so a document that would fail
at install never compiles; otherwise a published compromise baseline with
such a name could never be restored. A rule cannot name more signers than
OZ's per-rule 15 because the document cannot declare more than 8.

**Assumption.** Signer keys are at most a passkey's (81 bytes of key data).
A custom verifier with keys up to the 256 bytes the IR admits would grow
every signer's registry entry and the write bytes, and needs its own
measurement.

### Wasm stack

Every stack contract links a 64 KiB wasm stack (`build.rs`,
`-zstack-size=65536`; 2 pages); the retired ZK adapter linked 128 KiB
(3 pages). The
host charges every cross-contract call's VM its whole initial linear
memory, and rustc's default 1 MiB stack makes that 17 pages (1 088 KiB) per
VM. A completion makes dozens of cross-contract calls (OZ canonicalizes
each rule's signers through their verifier, and installs and uninstalls
each policy). Measured in process on 2026-10-06: with the default stack a
completion at the then-provisional caps of 16 signers and 16 rules took
107 MB against the 41.9 MB limit, and on the same flows the 64 KiB stack
takes about a quarter of the default's memory (the largest row then
measured: 17 MB with the default, 4.5 MB with 64 KiB).

The stack is laid out first, so an overflow wraps below address 0 and
traps instead of corrupting data. The compiler's only input-driven
recursion (JSON nesting) refuses cleanly at its depth limit on the 64 KiB
stack. The retired ZK adapter's UltraHonk verifier, the deepest code the
stack ever ran, trapped at a 32 KiB stack and passed at 48 KiB, which is
why that adapter linked 128 KiB.

### Signer transitions

`signer_transitions` (`release_stack.rs`) applies one document change per
row to `pay`, a 1-of-n rule (the interpreter policy), and to the spending
cap in the capped row. In "full six-key rotation" every declared key
changes, the owner's (and so `admin`'s) too. Each cost is the whole
`apply_doc`, compiling the document included. The test asserts that the
rule ends with exactly the target signers (a joining key acts, a leaving
key cannot); it reports the path and the costs. Source: the stack of the
in-process measurements above (soroban-sdk 30, the released 8-signer cap,
so the two rows at OZ's 15 signers are skipped).

| Transition | Instructions | Memory | Footprint | Written entries | Events (bytes) | Path (rule id, spending window) |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| single addition | 22.6M | 2.3 MB | 18 | 5 | 368 | in place, id kept |
| several additions | 25.1M | 2.3 MB | 19 | 5 | 368 | in place, id kept |
| full six-key rotation | 28.4M | 2.3 MB | 20 | 5 | 368 | in place, id kept |
| one swap in a six-key rule | 28.2M | 2.3 MB | 20 | 5 | 368 | in place, id kept |
| five swaps in a six-key rule | 28.3M | 2.3 MB | 20 | 5 | 368 | in place, id kept |
| shared signers | 27.3M | 2.3 MB | 19 | 5 | 368 | in place, id kept |
| full rotation with an active spending cap | 28.7M | 2.3 MB | 20 | 5 | 368 | in place, id kept, window kept |

Every transition rewrites the rule's record in place and keeps its id; the
capped row keeps its spending window.
`a_rejected_signer_transition_changes_nothing` passes: a duplicate key (one
passkey under a second credential id), and the budget running out at 25,
50, 75, and 95% of a full rotation, leave every ledger entry unchanged.
