// Revision-consistent reads of a Perch account (#108, G1). Every value
// selection and signing use comes from one `configuration()` read, which
// carries the configuration revision it belongs to. Any further read must
// report the same revision, or the reads are discarded and retried, and an
// RPC that answers from an older ledger than one it already served is not
// trusted. Immediately before a signature is asked for, `assertRevision`
// re-reads the revision and refuses with `StaleRevision` if it moved.
//
// This guarantees the library read one consistent configuration. It does not
// guarantee the transaction executes at that revision: only `apply_doc`'s
// `expected_revision` does, for document changes (see `apply.ts`).

import { AccountFrozen, CompilerMismatch, InconsistentRead, StaleRevision, UnsupportedCapability } from './errors.js';
import type { FlatDocLimits } from './limits.js';
import type { AuthRoot, PolicyDoc } from './schema.js';
import type { SignerKey } from './xdr.js';

/** One context rule as the account installed it (`InstalledRule`). A
 *  `CallContract` rule's scope is a contract address, a self-admin rule's
 *  the account's own; an any-contract admin rule (OZ's `Default`) names no
 *  contract: null. */
export interface InstalledRule {
  id: number;
  /** The zero-signer recovery rule. */
  recovery: boolean;
  name: string;
  contract: string | null;
  validUntil: number | null;
  /** Undefined only for a legacy snapshot; null means unrestricted. */
  authRoot?: AuthRoot | null;
  signers: SignerKey[];
  policies: { policy: string; params: Uint8Array }[];
}

/** The `Protected` freeze: in force while the ledger is below `until`. */
export interface FreezeGate {
  attemptId: bigint;
  until: number;
}

/** `configuration()`: everything selection and signing need, at one ledger. */
export interface AccountConfiguration {
  revision: bigint;
  docHash: Uint8Array | null;
  rules: InstalledRule[];
  recoveryController: string | null;
  recoveryRule: number | null;
  gate: FreezeGate | null;
  recoveryGeneration: bigint;
  infra: { docCompiler: string; interpreter: string; spendingLimit: string };
}

/** `capabilities()`: constants of the deployed account wasm. */
export interface AccountCapabilities {
  interfaceVersion: number;
  docIdentity: string;
  authDigest: string;
  applyModes: string[];
  snapshotVersion: number;
}

/** A value read from the chain, with the ledger the RPC answered at. */
export interface Read<T> {
  value: T;
  latestLedger: number;
}

/** The account views perch-js reads. Implement it over the generated
 *  bindings with `accountReader` (`bindings.ts`), or over anything else. */
export interface AccountReader {
  /** The account's address (`C...`). */
  readonly account: string;
  /** The compiler `limits()` reads from, if known. `readSnapshot` refuses
   *  it unless it is the account's pinned `infra.docCompiler`. */
  readonly compiler?: string;
  configuration(): Promise<Read<AccountConfiguration>>;
  revision(): Promise<Read<bigint>>;
  document(): Promise<Read<{ revision: bigint; canonical: Uint8Array | null }>>;
  capabilities(): Promise<Read<AccountCapabilities>>;
  /** The caps of the compiler this account pins. */
  limits(): Promise<Read<FlatDocLimits>>;
}

/** The newest ledger any read has been answered at. Share one per RPC
 *  endpoint: a later answer from an older ledger is refused. */
export class LedgerClock {
  private seen = 0;

  get latest(): number {
    return this.seen;
  }

  /** Record an answer's ledger; false if it went backwards. */
  observe(ledger: number): boolean {
    if (ledger < this.seen) return false;
    this.seen = ledger;
    return true;
  }
}

/** One consistent read of an account. */
export interface Snapshot {
  account: string;
  /** The newest ledger the reads were answered at. */
  ledger: number;
  configuration: AccountConfiguration;
  capabilities: AccountCapabilities;
  limits: FlatDocLimits;
  /** The applied canonical bytes, when requested. */
  document?: Uint8Array | null;
}

export interface SnapshotOptions {
  /** Also read the applied document's bytes. */
  document?: boolean;
  /** Attempts before giving up with `InconsistentRead` (default 3). */
  attempts?: number;
  clock?: LedgerClock;
}

/** The capabilities this perch-js implements. */
export function checkCapabilities(c: AccountCapabilities): void {
  if (c.interfaceVersion < 1) throw new UnsupportedCapability(`account interface ${c.interfaceVersion}`);
  if (c.docIdentity !== 'canon_v1') throw new UnsupportedCapability(`document identity ${c.docIdentity}`);
  // `addr_oz_v1`: the account-address-bound digest (see `signingDigest`). The
  // earlier `oz_rule_ids` scheme omitted the account address and is no longer
  // produced; this perch-js signs only the bound digest, so it refuses it.
  if (c.authDigest !== 'addr_oz_v1') throw new UnsupportedCapability(`authorization digest ${c.authDigest}`);
  // Snapshot 3 changes only the stored-rule views (`rule_set`,
  // `grant_rule_set`: tuples naming signers by position in `rule_signers`,
  // `grant_signers`), which `readGrantDoc` reads; `configuration()` is as in 2.
  // Snapshot 4 adds the any-contract admin rule: an installed rule may be
  // OZ's `Default` (contract null), and `rule_set` may hold
  // `StoredFunctions::AnyContract`; a grant's stored rules never do.
  if (![1, 2, 3, 4].includes(c.snapshotVersion)) throw new UnsupportedCapability(`snapshot format ${c.snapshotVersion}`);
}

/** Which grant entry points the account exposes, from its `applyModes`:
 *  `grant_v1` for the `apply_grant` family that `readGrantDoc` and the
 *  generated client call; `scoped_v1` for accounts built before the rename
 *  (such as the pre-rename testnet preview), which expose the same documents
 *  only through the `apply_scope` family (`apply_scope`, `remove_scope`,
 *  `gc_scope`, `scope`, `scopes`, `scope_rule_set`, ...) that neither calls;
 *  `null` when the account applies no grant documents. */
export function grantMode(c: AccountCapabilities): 'grant_v1' | 'scoped_v1' | null {
  if (c.applyModes.includes('grant_v1')) return 'grant_v1';
  if (c.applyModes.includes('scoped_v1')) return 'scoped_v1';
  return null;
}

/**
 * Read a consistent snapshot: `configuration()`, the capabilities and
 * limits, optionally the document, then the revision again. All of it must
 * belong to the configuration's revision, and no answer may come from a
 * ledger older than one already seen; otherwise everything is read again.
 */
export async function readSnapshot(reader: AccountReader, options: SnapshotOptions = {}): Promise<Snapshot> {
  const clock = options.clock ?? new LedgerClock();
  const attempts = options.attempts ?? 3;
  let why = '';
  for (let i = 0; i < attempts; i++) {
    // Every answer's ledger is recorded as it arrives, before any early
    // retry, so a retry never accepts answers older than one already seen,
    // whether or not the attempt that saw it was used.
    let stale: number | undefined;
    const take = <T>(read: Read<T>): Read<T> => {
      if (!clock.observe(read.latestLedger)) stale = Math.min(stale ?? read.latestLedger, read.latestLedger);
      return read;
    };
    const config = take(await reader.configuration());
    const r = config.value.revision;
    const capabilities = take(await reader.capabilities());
    const version = capabilities.value.snapshotVersion;
    if (version >= 2 && config.value.rules.some((rule) => rule.authRoot === undefined)) {
      throw new UnsupportedCapability(`snapshot ${version} rule omits auth-root metadata`);
    }
    const limits = take(await reader.limits());
    let document: Uint8Array | null | undefined;
    if (options.document) {
      const d = take(await reader.document());
      if (d.value.revision !== r) {
        why = `document() at revision ${d.value.revision}, configuration() at ${r}`;
        continue;
      }
      document = d.value.canonical;
    }
    const after = take(await reader.revision());
    if (stale !== undefined) {
      why = `an answer came from ledger ${stale}, older than ${clock.latest}`;
      continue;
    }
    if (after.value !== r) {
      why = `revision moved from ${r} to ${after.value} during the read`;
      continue;
    }
    checkCapabilities(capabilities.value);
    if (reader.compiler !== undefined && reader.compiler !== config.value.infra.docCompiler) {
      throw new CompilerMismatch(config.value.infra.docCompiler, reader.compiler);
    }
    return {
      account: reader.account,
      ledger: clock.latest,
      configuration: config.value,
      capabilities: capabilities.value,
      limits: limits.value,
      ...(options.document ? { document } : {}),
    };
  }
  throw new InconsistentRead(`no consistent read after ${attempts} attempts: ${why}`);
}

/** The pre-sign check: refuse with {@link StaleRevision} unless the account
 *  is still at `revision`. */
export async function assertRevision(reader: AccountReader, revision: bigint, clock?: LedgerClock): Promise<void> {
  const now = await reader.revision();
  if (clock && !clock.observe(now.latestLedger)) {
    throw new InconsistentRead(`revision() answered from ledger ${now.latestLedger}, older than ${clock.latest}`);
  }
  if (now.value !== revision) throw new StaleRevision(revision, now.value);
}

/** Whether the `Protected` freeze is in force at `ledger`. */
export function frozenAt(config: AccountConfiguration, ledger: number): boolean {
  return config.gate !== null && ledger < config.gate.until;
}

/**
 * The check immediately before a signature is asked for: one
 * `configuration()` read must show the account still at `revision`
 * ({@link StaleRevision} otherwise) and not frozen ({@link AccountFrozen}).
 * A freeze does not move the revision, so the revision alone cannot show
 * one set since the snapshot.
 */
export async function assertSignable(reader: AccountReader, revision: bigint, clock?: LedgerClock): Promise<void> {
  const now = await reader.configuration();
  if (clock && !clock.observe(now.latestLedger)) {
    throw new InconsistentRead(`configuration() answered from ledger ${now.latestLedger}, older than ${clock.latest}`);
  }
  if (now.value.revision !== revision) throw new StaleRevision(revision, now.value.revision);
  const gate = now.value.gate;
  if (gate && frozenAt(now.value, now.latestLedger)) throw new AccountFrozen(gate.attemptId, gate.until);
}

/** Refuse authoring a root-aware or any-contract document for an older
 *  account build. */
export function checkDocumentCapabilities(doc: PolicyDoc, c: AccountCapabilities): void {
  checkCapabilities(c);
  if (doc.rules.some((r) => r['auth-root'] !== undefined) &&
      (c.interfaceVersion < 3 || c.snapshotVersion < 2)) {
    throw new UnsupportedCapability('auth-root requires account interface 3 and snapshot 2');
  }
  if (doc.rules.some((r) => r.scope.type === 'any-contract') &&
      (c.interfaceVersion < 5 || c.snapshotVersion < 4)) {
    throw new UnsupportedCapability('any-contract requires account interface 5 and snapshot 4');
  }
}
