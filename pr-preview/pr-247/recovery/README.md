# Account recovery

Opt-in account recovery for perch smart accounts: restoring access after key
loss, or restoring an approved authorization baseline after suspected admin
compromise, without the account's own admin key. Recovery is guardian-based,
with guardians that are accounts or keys (`spec.md` D17), and is configured
per account in the same policy document that declares its
signers and rules. Earlier revisions also offered zero-knowledge recovery;
it is retired (`spec.md` §13).

| Document | Contents |
| --- | --- |
| [`spec.md`](spec.md) | The normative specification: states and transitions, authorization per profile, permitted document changes, revocation, account upgrades, invoker-only hooks, and storage. Where another document disagrees with it, it wins. |
| [`statement.md`](statement.md) | Byte layouts of the recovery statement, credential fingerprints, and replacement sets, with cross-implementation vectors in `testdata/recovery/statement-v2.json`. |
| [`cap-0071.md`](cap-0071.md) | The delegated-auth and invoker-auth behaviour of the pinned OpenZeppelin fork and host that the spec relies on, each property pinned by an enforcing-auth test. |
| [`budgets.md`](budgets.md) | Measured resource budgets and the document caps. |
| [`implementation.md`](implementation.md) | Where each part of the spec is implemented and which tests pin it. |
| [`formal-verification-impact.md`](formal-verification-impact.md) | What the Lean model proves about recovery documents and `config_hash`, and what has no formal model. |

The retired ZK circuit, pool, and adapter are gone from this source. Their
code and documentation (`docs/zk/`) are at the tags that built the deployed
ones, `perch-zk-adapter-v0.2.1` and `perch-zk-pool-v0.2.1`.

Contracts built before and after the retirement are not supported
together: an account must run the new account Wasm before it adopts the new
controller. `spec.md` §16 gives the migration order and why neither mixed
pairing is supported.
