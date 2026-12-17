// The any-contract admin rule: every contract but the document's recovery
// contracts, the account included (perch-ir's `Scope::AnyContract`).

import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { canonicalJson, docHash } from '../src/canonical.js';
import { parsePolicyDoc } from '../src/schema.js';
import { delegated, policy } from '../src/builder.js';
import { isAccountDocument } from '../src/verifiers.js';
import { checkDocumentCapabilities, type Snapshot } from '../src/snapshot.js';
import { selectRules } from '../src/selection.js';
import { decodeConfiguration } from '../src/bindings.js';

const read = (file: string) => readFileSync(new URL(`../../../testdata/${file}`, import.meta.url), 'utf8').trimEnd();
const fixture = parsePolicyDoc(JSON.parse(read('any-contract.json')));
const ACCOUNT = 'CC5QACNC45UM2FLTKPXD2TME7647YHUPF4PGHQBFRP26PHHDQ6LWAPBF';
const OWNER = 'GA327GGWT6747B57DRWJJ3SWBVIQ354TTDRHR76CVAWO6OBPZ4Z57YGA';
const admin = { name: 'admin', scope: { type: 'any-contract' }, principals: { type: 'all', signers: ['o'] } };
const doc = (rule: Record<string, unknown>) => ({ version: 1, signers: [{ id: 'o', address: OWNER }], rules: [rule] });

describe('any-contract scope', () => {
  it('shares the Rust canonical/hash vector', () => {
    expect(canonicalJson(fixture)).toBe(read('any-contract.canonical.json'));
    expect(docHash(fixture)).toBe(read('any-contract.doc-hash'));
    expect(isAccountDocument(fixture)).toBe(true);
  });

  it('builds an admin rule', () => {
    const built = policy().signer('o', delegated(OWNER)).rule('admin', (r) => r.anyContract().signedBy('o')).build();
    expect(built.rules[0]!.scope).toEqual({ type: 'any-contract' });
    expect(parsePolicyDoc(doc(admin))).toEqual(built);
  });

  it('refuses an any-contract rule that is not an admin rule', () => {
    for (const extra of [
      { functions: ['transfer'] },
      { 'not-after-ledger': 100 },
      { principals: { type: 'threshold', signers: ['o'], m: 1 } },
      { 'auth-root': { contract: ACCOUNT, function: 'guess' } },
      { args: [{ index: 0, pred: { type: 'is-self' } }] },
      { cap: { token: ACCOUNT, limit: '100', 'period-ledgers': 10 } },
    ]) {
      expect(() => parsePolicyDoc(doc({ ...admin, ...extra }))).toThrow('an any-contract rule must be an admin rule');
    }
    expect(() => parsePolicyDoc(doc({ ...admin, scope: { type: 'any-contract', address: ACCOUNT } }))).toThrow();
  });

  it('requires account interface 5 and snapshot 4', () => {
    const caps = { interfaceVersion: 4, snapshotVersion: 3, docIdentity: 'canon_v1', authDigest: 'addr_oz_v1', applyModes: ['one_tx'] };
    expect(() => checkDocumentCapabilities(fixture, caps)).toThrow('any-contract requires account interface 5 and snapshot 4');
    expect(() => checkDocumentCapabilities(fixture, { ...caps, interfaceVersion: 5, snapshotVersion: 4 })).not.toThrow();
  });

  it('reads the installed rule (OZ Default) and selects it by scope', () => {
    const configuration = decodeConfiguration({
      revision: 1n,
      doc_hash: undefined,
      rules: [{
        id: 0, recovery: false, name: 'admin', context_type: { tag: 'Default', values: undefined },
        valid_until: undefined, auth_root: undefined, signers: [{ tag: 'Delegated', values: [OWNER] }], policies: [],
      }],
      recovery_controller: undefined,
      recovery_rule: undefined,
      gate: [],
      recovery_generation: 0n,
      infra: { doc_compiler: ACCOUNT, interpreter: ACCOUNT, spending_limit: ACCOUNT },
    });
    expect(configuration.rules[0]!.contract).toBeNull();
    const snapshot = { account: ACCOUNT, configuration } as unknown as Snapshot;
    expect(selectRules(snapshot, { name: 'admin', scope: { type: 'any-contract' } }).ruleIds).toEqual([0]);
    expect(() => selectRules(snapshot, { name: 'admin', scope: { type: 'self-admin' } })).toThrow();
  });
});
