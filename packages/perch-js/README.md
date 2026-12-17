# @stellar-registry/perch

TypeScript library for [perch](https://github.com/stellar-registry/perch) policy
documents and accounts: the fail-closed PolicyDoc schema, canonical JSON +
`doc_hash` (byte-identical to the Rust model, parity-tested against shared
golden fixtures), a fluent builder producing validated documents, and the
consumer interface: revision-consistent account reads, rule selection,
authorization construction, limits, and the apply lifecycle.

Perch is a composable policy layer for Soroban smart accounts,
wire-compatible with OpenZeppelin stellar-accounts: policies are declarative
canonical-JSON documents, compiled onto the account's context rules.

## Install

```sh
npm install @stellar-registry/perch
```

ESM-only. Ships compiled JS + `.d.ts`; regular dependencies are `zod` and
`@noble/hashes`.

The consumer interface ("Using a Perch account" below) first shipped in
0.3.2. The repository source can be ahead of the latest npm release, so a
consumer that switches between the repository source and a published
version must check they are the same code
([`docs/DEFERRED.md`](../../docs/DEFERRED.md), "Packaging rule").

## Usage

```ts
import { policy, named, canonicalJson, docHash, ruleHash, configHash } from '@stellar-registry/perch';

const doc = policy()
  .network('Test SDF Network ; September 2015')
  .signer('admin', named('perch-webauthn-verifier@0.1.2', VERIFIER_ADDRESS, ADMIN_PUBKEY_HEX))
  .rule('admin', (r) => r.selfAdmin().signedBy('admin'))
  .build();

canonicalJson(doc); // the canonical wire form (what gets applied on-chain)
docHash(doc);       // hex sha256 of the canonical form: the document identity
ruleHash(doc.rules[0]); // sha256("perch/rule" || rule bytes): a program's provenance
configHash(docWithRecovery); // sha256("perch/recovery/config" || recovery bytes)
```

`ruleHash` and `configHash` hash one fragment of the canonical form under its
own domain tag (`CANONICAL.md`, "Fragment hashes"), so callers never need to
spell the tags themselves; the tags are exported as `RULE_HASH_DOMAIN` and
`CONFIG_HASH_DOMAIN`.

### Verifiers

An external signer names its verifier one of two ways. `named(name@version,
address, key)` names one from Perch's managed `perch/verifiers` registry:
the document carries `"verifier-name"` beside `"verifier"`, `doc_hash` binds
both, and the doc compiler resolves the name and exact version on-chain and
refuses the document unless it is that address. `external(address, key)`
names it by contract id alone: an *unverified* verifier, whose `verify`
decides whatever the rules holding its signers allow.

- An account document (one with an admin rule, `self-admin` or
  `any-contract`, or a `recovery` member) may
  name no unverified verifier, and neither may a recovery target.
- A grant document may, at most one signer per unverified verifier in a
  rule, and the compile result lists them. Show `unverifiedWarnings(doc)`
  before the owner approves it: one `"Unverified verifier C…: it can
  approve anything this rule allows"` per rule and verifier.

The compiler refuses either case, and a name that does not resolve to its
address, with `DocInvalid`. `checkVerifiers(doc)` applies both refusals
before submission and says which (`UnverifiedVerifier`,
`UnverifiedVerifierReused`).
`resolveVerifierName(name, passphrase, fetchHash)` finds the address a name
resolves to, as the compiler does: `perch/verifiers` (`verifierRegistryId`)
publishes a wasm hash under the name and version, deployed at its content
address there (`verifierAddress`). perch-js depends on no Stellar SDK, so
`fetchHash` is the caller's simulated call of the registry's `fetch_hash`.
Verifier resolution and the names retained for grant-document reconstruction
are described in [the account interface](../../docs/account-interface.md#verifiers).

Parsing/validating an existing document:

```ts
import { parsePolicyDocJson } from '@stellar-registry/perch';

const doc = parsePolicyDocJson(jsonText); // throws on any deviation (fails closed)
```

### Pinning a grant to the account

A grant's rule matches every call its target, functions and argument
predicates allow. For the token functions `transfer`, `transfer_from`,
`approve`, `burn` and `burn_from` (`OWNER_FNS`) the account requires
argument 0 to be itself. For any other function, a grant author pins the
argument that names the account with `is-self` (`isSelf()` in the builder).
Show `selfPinWarnings(doc)` before the owner approves a grant: one `"Rule
… pins no argument to the account (is-self): …"` per rule that pins none,
other than a rule listing only those token functions. It is a warning, not
a refusal. A grant never calls a token's admin functions (`mint`,
`clawback`, `set_admin`, `set_authorized`): the account refuses them.

## Guarantees

- `canonicalJson`, `docHash`, `ruleHash`, and `configHash` are byte-identical
  to the Rust implementation; all are pinned against committed golden vectors
  in CI.
- The schema rejects unknown fields and out-of-range values rather than
  normalizing them. It does not yet enforce one spelling per value: a cap
  `limit` with a leading `+` or leading zeros, and signer-key hex in either
  case, are accepted as written
  ([`docs/DEFERRED.md`](../../docs/DEFERRED.md#canonical-value-spellings)).

## Using a Perch account

Everything a wallet needs to read, select, sign for, and change a Perch
account, so it never computes a Perch hash, an authorization digest, or a
rule id itself.

### Reads at one revision

Every account carries a configuration revision: 0 after deployment, one
more after every successful `apply_doc` (a re-apply of the same document
included) and every executed upgrade, and never anything else. Unlike
`doc_hash`, it tells A -> B -> A apart from A.

```ts
import { accountReader, readSnapshot } from '@stellar-registry/perch';
import { account, docCompiler, legacyAccount, legacyDocCompiler } from '@stellar-registry/perch-contracts';

// capabilities() has the same ABI in every build; choose before decoding rules.
const probe = new account.Client(opts(accountId));
const { result: capabilities } = await probe.capabilities();
// Snapshots 2 and 3 share configuration(); 3 changes only the stored-rule views.
const bindings = capabilities.snapshot_version === 1
  ? { account: legacyAccount, compiler: legacyDocCompiler }
  : capabilities.snapshot_version === 2 || capabilities.snapshot_version === 3
    ? { account, compiler: docCompiler }
    : undefined;
if (!bindings) throw new Error('Unsupported snapshot version');
const reader = accountReader(accountId, new bindings.account.Client(opts(accountId)),
  new bindings.compiler.Client(opts(compilerId)));
const snapshot = await readSnapshot(reader); // configuration, limits, capabilities
snapshot.configuration.revision;             // what every value in it belongs to
```

See [ABI compatibility](../../docs/auth-root.md#client-and-deployment-compatibility)
for the supported bindings and upgrade boundary. `compilerId` must identify
the compiler this account pins.

`readSnapshot` reads `configuration()` (rules with their ids, the applied
`doc_hash`, recovery wiring, the freeze, the pinned infra), the compiler's
limits, the account's capabilities, and optionally `document()`, then the
revision again. `configuration()` and `document()` carry the revision they
belong to; the closing `revision()` read covers the limits and capabilities.
If any of these disagree, or an RPC answers from an older ledger than one
already seen (share a `LedgerClock` per endpoint), everything is read again.
Every answer's ledger counts, including those of an attempt that was thrown
away, so a retry never accepts an older one;
after three tries it throws `InconsistentRead`. The compiler client must be
the account's pinned `infra.docCompiler`, or `readSnapshot` throws
`CompilerMismatch`: the limits checked are then the ones the account's own
compiler enforces.

### Selecting rules by name and scope

```ts
import { selectRules, assertRevision, signingDigest, buildAuthPayload } from '@stellar-registry/perch';

const selection = selectRules(snapshot, { name: 'pay', scope: { type: 'contract', address: token } });
await assertRevision(reader, selection.revision);       // StaleRevision if it moved
const digest = signingDigest(accountId, signaturePayload, selection.ruleIds);
const signature = buildAuthPayload(selection, [{ signer, signature: await sign(digest) }]);
```

Select by name and scope at a revision and never keep ids across revisions;
the account's [rule views](../../docs/account-interface.md#views) define id
lifetime. `signingDigest` binds the account address, the host payload and the
selected rule ids using the account's
[`auth_digest` scheme](../../docs/account-interface.md#types).
`buildAuthPayload` is the `ScVal` XDR of the wire-compatible `AuthPayload`
for that entry's `signature`.

**Only `apply_doc` is bound to a revision.** The pre-sign check guarantees
the selection was current when it was signed, not when it executes. An
ordinary signature binds the invocation and the selected rule ids (OZ's
digest), not a configuration revision, so between signing and inclusion:

- a selected rule that was removed or replaced fails closed on chain: the
  account's authentication fails with `ContextRuleNotFound`, which
  `mapSubmissionError` turns into `StaleSelection`;
- a selected rule that was **edited in place keeps its id, and the
  transaction executes under the edited rule**.

Binding a revision into ordinary authorization would change the digest
every signer signs; it is deferred
([`docs/DEFERRED.md`](../../docs/DEFERRED.md#revision-bound-ordinary-signatures)).
Signatures for ordinary transactions should therefore have a short expiration
(`signatureExpirationLedger`). Document changes are covered: `apply_doc`'s
`expected_revision` refuses one signed at a revision the account has left.

`mapSubmissionError(err, { account, ... })` maps a code only when the
account raised it (its `apply_doc`, or its `__check_auth` through the host's
"failed account authentication" event), since the same number means
something else in another contract. It reads the host's diagnostic events as
`DiagnosticEvent` XDR: from `context.diagnosticEvents`, or from a
`diagnosticEvents` array on the thrown error (a simulation's `events`, a
transaction's `diagnosticEventsXdr`). Only without either does it fall back
to searching the error's rendered text, which depends on how the SDK and the
host render errors, so transports should attach the events.

### Limits and capabilities

`snapshot.limits` holds the caps the account's compiler enforces on an
account document; `checkLimits(doc, snapshot.limits)` throws `OverLimits`
for a document the compiler would refuse. A grant document has its own caps,
the compiler's `grant_limits()`: decode them with `decodeDocLimits` and check
a grant document against them with the same `checkLimits`. `readSnapshot` refuses with `UnsupportedCapability`
an account whose document identity, authorization digest, or snapshot
format this version does not implement, and a limits format it does not
know. `grantMode(snapshot.capabilities)` returns `'grant_v1'` for an account
that `readGrantDoc` and `apply_grant` serve, `'scoped_v1'` for one built
before the rename (only its `apply_scope` family applies grants), and
`null` for one that applies no grant documents.

### Applying a document

```ts
import { applyDocument, oneTransactionBackend, StaleRevision } from '@stellar-registry/perch';

const op = applyDocument(doc, oneTransactionBackend(reader, transport), {
  sign: async (request) => [{ signer, signature: await sign(request.digest) }],
  onProgress: (event) => render(event),                     // prepare, authorize, submit, confirm
  onFeeEstimate: (step, fee) => confirmFee(fee),            // false aborts
  onError: (err) => (err instanceof StaleRevision ? 'retry' : 'abort'),
});
const { revision } = await op.result;
```

`applyDocument` reads a snapshot, refuses a frozen account (`AccountFrozen`)
or an over-limit document before anything is signed, selects the `admin`
rule, and runs the backend's steps. Just before each signature is asked
for, one `configuration()` read must show the snapshot's revision and no
freeze (`assertSignable`): a freeze does not move the revision, so the
revision alone would not show one set since the snapshot. The one
transaction `apply_doc` sends names that revision as `expected_revision`,
so it executes only at that revision: if another device's change lands
first, the account refuses it with `StaleRevision` and `onError` decides
whether to start again from a fresh read. Once the last step is
confirmed, the result's `revision` comes from a read at least as recent as
the confirmation ledger (`result.ledger`) and past the revision the apply
started from. A lagging RPC is read again, and one that keeps lagging is
`InconsistentRead`, without starting the apply again.

`transport` builds the transaction with the Stellar SDK. `prepareApplyDoc`
builds `apply_doc(doc_json, approval_valid_until, expected_revision)`, adds
the account's auth entry (address credentials, a fresh nonce, an
expiration), and returns that entry's signature payload with a fee
estimate. Its `submit(authPayload)` puts `authPayload` in the entry's
`signature`, simulates in enforcing mode (recording-mode simulation never
runs the account's `__check_auth`), and sends. When it fails, it should
throw an error carrying the host's `diagnosticEvents` (base64
`DiagnosticEvent` XDR), so the failure is typed from structured data. The
same caller code runs
against a backend that takes several transactions: a step that already
landed is skipped when an operation is retried or started again.

### Reading a grant document

An account keeps no grant document's text. It keeps each rule's name and
stored rule (`grant(id)`, `grant_rule_set(id)`), the signer table the rules
name their signers by position in (`grant_signers(id)`), the document's
signer ids (`grant_signer_ids(id)`) and each signer's `verifier-name`
(`grant_verifier_names(id)`), and applies a grant document only in normal
form, so those give the text back:

```ts
import { readGrantDoc } from '@stellar-registry/perch';

const grant = await readGrantDoc(new account.Client(opts(accountId)), accountId, networkPassphrase, grantId);
// null when the account has no grant there; else { doc, canonical, docHash }
```

`rebuildGrantDoc` rebuilds the document from those five views
(`decodeStoredGrant` decodes them as the generated bindings return them),
and throws `GrantNotRebuilt` unless its canonical text hashes to the
grant's stored `doc_hash`, so a rebuild is never trusted on its own. Write
grant documents in normal form: external keys in lowercase hex, cap
limits as plain decimals, no cap `token`, `all` where a `threshold` asks
every signer it names, a capped rule's `functions` exactly `["transfer"]`,
`is-self` rather than `address-eq` naming the account, no `string-in`
value over 256 bytes, no rule already expired, and every declared signer
named by a rule, declared in the order the rules first name them. The
account refuses any other with `NotNormalForm`.

### Errors

| Error | When |
| --- | --- |
| `StaleRevision` | The account moved past the revision a selection or document was prepared at: before signing, or `apply_doc`'s `expected_revision` on chain |
| `StaleSelection` | A submitted transaction selected a rule id that no longer exists |
| `OverLimits` | A document over the compiler's caps |
| `AccountFrozen` | A `Protected` recovery attempt is authorized: before signing (with the attempt and its expiry), or the account refusing a submission |
| `InconsistentRead` | Reads kept disagreeing on the revision, or an RPC went backwards |
| `CompilerMismatch` | The reader's compiler is not the account's pinned one |
| `GrantNotRebuilt` | A grant's stored rules, signer ids and verifier names do not rebuild to its `doc_hash` |
| `UnverifiedVerifier`, `UnverifiedVerifierReused` | `checkVerifiers`: an account document naming a verifier by contract id alone, or a rule holding two signers under one such verifier |
| `RuleNotFound`, `UnsupportedCapability`, `Aborted` | As named |

### Hashes and encodings

`docHash`, `ruleHash`, `configHash`, `statementDigest`, `replacementsHash`,
`credentialFingerprint`, `zkStatementFields`, `signingDigest`,
`buildAuthPayload`, and `rebuildGrantDoc` are pinned against vectors the
Rust suite writes from the contracts' own code (`testdata/`).

perch-js does not compile documents. The account's pinned on-chain doc
compiler is authoritative; `checkLimits` checks only its caps.

### Exact authorization-entry roots

`.authRoot(gameAddress, 'guess')` on a rule adds an exact entry-root
constraint. For a capped token transfer, put it on the transfer rule; the
companion game rule authorizes the guess itself. `request` also accepts
`authRoot: { contract: gameAddress, function: 'guess' }` per permission.

Pass the actual authorization-entry preorder to rule selection:

```ts
const selection = selectRules(snapshot, [gameRef, transferRef], [
  { contract: gameAddress, function: 'guess' },
  { contract: tokenAddress, function: 'transfer' },
]);
```

This screens the root, but the caller must derive it from the XDR being
signed. The account's host-authenticated entry is authoritative. A root-only
winning guess selects just the game rule; a direct transfer fails the transfer
rule's root condition. An outer router with no account authorization is not
that entry root. General ancestry and root arguments are outside this feature.

`readSnapshot` accepts legacy snapshot 1, root-aware snapshot 2,
snapshot 3 (the compact stored layout, whose `configuration()` is as in 2),
and snapshot 4 (the any-contract admin rule, whose installed rule names no
contract: `contract` is null); every rule of snapshot 2 or later must
include root metadata, and any other snapshot version is refused. Applying root-bearing documents
requires interface >=3 and snapshot >=2. Canonical bytes/hashes of documents
without `auth-root` are unchanged. An existing deployment accepts
root-bearing documents only after a new build and upgrade. See [root semantics and compatibility](../../docs/auth-root.md).

## License

Apache-2.0
