import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { policy, external, delegated, isSelf } from '../src/builder.js';
import { canonicalJson, docHash } from '../src/canonical.js';

const WEBAUTHN_VERIFIER = 'CD4IF75DNQJKCT35PAJAQDPW3K337EK6SJZDMQEVLXAH65K7ZVZMLXYN';
const ED25519_VERIFIER = 'CCYWLNWRYDCAEM2A2EMTWAMIGWESQGUJNDTRRFIOS5CBPRO54EZ27ABG';
const REGISTRY = 'CCA7QAA6OD6LQJTU2MKN6EAS5I52QIFPAYMMQYSU7KHWTGT26AN6N2AL';
const ADMIN_KEY =
  '045e2a7589b73c19d5341cf12ac0c5f6c45c298d4c20002c794daadafdb83f35f5be23963648d7aaccf5e273803f2fec7a8f0eb4d4845c9b89a972b4a09298b17e';
const CI_KEY = '1ce6040b0d03232ac6c911b0c375f1a52ebdefff56fd361d13680e23ca578a17';

describe('fluent builder', () => {
  it('reproduces the ci-publish fixture byte-for-byte (same doc_hash as Rust)', () => {
    const doc = policy()
      .network('Test SDF Network ; September 2015')
      .signer('admin', external(WEBAUTHN_VERIFIER, ADMIN_KEY))
      .signer('ci', external(ED25519_VERIFIER, CI_KEY))
      .rule('admin', (r) => r.selfAdmin().signedBy('admin'))
      .rule('ci-publish', (r) =>
        r
          .callContract(REGISTRY)
          .signedBy('ci')
          .func('publish', 'publish_hash')
          .arg(1, isSelf())
          .notAfter(55000000),
      )
      .build();

    expect(docHash(doc)).toBe('27cb38ef07bd8e4f86f07bef4d9272c070c2d9f05063d4c1ad1d4769b1d74a98');
  });

  it('accepts a raw byte key and hex-encodes it', () => {
    const doc = policy()
      .signer('k', external(WEBAUTHN_VERIFIER, new Uint8Array([0x04, 0xab, 0xcd])))
      .rule('r', (r) => r.selfAdmin().signedBy('k'))
      .build();
    const s = doc.signers[0]!;
    if (!('key' in s)) throw new Error('expected an external signer');
    expect(s.key).toBe('04abcd');
  });

  it('reproduces the ci-publish-threshold fixture (threshold + cap) byte-for-byte', () => {
    const doc = policy()
      .network('Test SDF Network ; September 2015')
      .signer('admin', external(WEBAUTHN_VERIFIER, ADMIN_KEY))
      .signer('ci', external(ED25519_VERIFIER, CI_KEY))
      .rule('admin', (r) => r.selfAdmin().signedBy('admin'))
      .rule('ci-publish', (r) =>
        r
          .callContract(REGISTRY)
          .signedByThreshold(1, 'admin', 'ci')
          .func('publish', 'publish_hash')
          .arg(1, isSelf())
          .notAfter(55000000)
          .cap({ limit: 1_000_000_000n, periodLedgers: 17280 }),
      )
      .build();

    expect(docHash(doc)).toBe('6748e7aa1340fbd97dce386fbeaef41c474edde0e4dd7fa75df482a2d58cd748');
  });

  it('cap() carries an explicit token and accepts a decimal-string limit', () => {
    const doc = policy()
      .signer('k', external(WEBAUTHN_VERIFIER, '04'))
      .rule('r', (r) =>
        r
          .callContract(REGISTRY)
          .signedBy('k')
          .cap({ token: REGISTRY, limit: '25', periodLedgers: 100 }),
      )
      .build();
    expect(doc.rules[0]!.cap).toEqual({ token: REGISTRY, limit: '25', 'period-ledgers': 100 });
  });

  it('.recovery() reproduces the ci-publish-recovery fixture (guardian-only) byte-for-byte', () => {
    const doc = policy()
      .network('Test SDF Network ; September 2015')
      .signer('admin', external(WEBAUTHN_VERIFIER, ADMIN_KEY))
      .signer('ci', external(ED25519_VERIFIER, CI_KEY))
      .rule('admin', (r) => r.selfAdmin().signedBy('admin'))
      .rule('ci-publish', (r) =>
        r
          .callContract(REGISTRY)
          .signedBy('ci')
          .func('publish', 'publish_hash')
          .arg(1, isSelf())
          .notAfter(55000000),
      )
      .recovery({
        profile: 'protected',
        mode: {
          kind: 'guardian-only',
          guardians: [
            'GALZMP2YGMVP6N57D2E6YVKMK3AONEOSC3F2RAXPOAKRIQVTSHJOOBVH',
            'GASP3KHU7JDP23WQINN5DDWC6BYMJ4MFBRLXBPGRAS3EX726YY67JISR',
            'GDWF3WL7PYYUOLQBRMP5V5I62QU73U4KCGN2CLJDW74LPCXWY3YAUVQZ',
          ],
          quorum: 2,
        },
        controller: 'CC5QACNC45UM2FLTKPXD2TME7647YHUPF4PGHQBFRP26PHHDQ6LWAPBF',
        baseline: { docHash: '27cb38ef07bd8e4f86f07bef4d9272c070c2d9f05063d4c1ad1d4769b1d74a98' },
        replaceable: ['admin'],
        delayLedgers: 17280,
        expiryLedgers: 120960,
        maxCancels: 3,
      })
      .build();

    expect(docHash(doc)).toBe('d348912f20a15189922d12a06e00a68498bef4f16c8c7e2eeaa919dae9d060b0');
  });

  // The Rust-emitted `recovery_canonical_json` fixtures with key guardians
  // (testdata/recovery/, written by perch-ir's `recovery` test): the builder
  // and the canonicalizer must reproduce them byte for byte, empty lists
  // omitted.
  const fixture = (name: string) =>
    readFileSync(
      resolve(fileURLToPath(new URL('.', import.meta.url)), '../../../testdata/recovery', name),
      'utf8',
    ).trimEnd();
  const keyGuardian = (key: string) => ({
    verifierName: 'perch-mldsa-verifier@0.2.0',
    verifier: ED25519_VERIFIER,
    key,
  });
  const keyGuardians = [
    keyGuardian('619e07251dc77fab57848cc26e24da309a973a9f0a816e073768a87ed1bce34d'),
    keyGuardian('2e33d8d59452b5ced1cacb117cb94eacaff158eca9e911dec1d6aabbf13ade44'),
  ];
  const guardians = [
    'GALZMP2YGMVP6N57D2E6YVKMK3AONEOSC3F2RAXPOAKRIQVTSHJOOBVH',
    'GASP3KHU7JDP23WQINN5DDWC6BYMJ4MFBRLXBPGRAS3EX726YY67JISR',
    'GDWF3WL7PYYUOLQBRMP5V5I62QU73U4KCGN2CLJDW74LPCXWY3YAUVQZ',
  ];
  const recoveryMember = (
    profile: 'loss' | 'protected',
    mode: { guardians?: string[]; keyGuardians?: typeof keyGuardians; quorum: number },
  ) =>
    canonicalJson(
      policy()
        .signer('admin', external(WEBAUTHN_VERIFIER, ADMIN_KEY))
        .rule('admin', (r) => r.selfAdmin().signedBy('admin'))
        .recovery({
          profile,
          mode: { kind: 'guardian-only', ...mode },
          controller: 'CC5QACNC45UM2FLTKPXD2TME7647YHUPF4PGHQBFRP26PHHDQ6LWAPBF',
          ...(profile === 'protected'
            ? { baseline: { docHash: '27cb38ef07bd8e4f86f07bef4d9272c070c2d9f05063d4c1ad1d4769b1d74a98' } }
            : {}),
          replaceable: ['admin'],
          delayLedgers: 17280,
          expiryLedgers: 120960,
          maxCancels: 3,
        })
        .build().recovery,
    );

  it('.recovery() with key guardians reproduces the Rust recovery fixtures', () => {
    expect(recoveryMember('protected', { guardians, keyGuardians, quorum: 3 })).toBe(
      fixture('config-key-guardians.canonical.json'),
    );
    expect(recoveryMember('loss', { keyGuardians, quorum: 2 })).toBe(
      fixture('config-key-guardians-only.canonical.json'),
    );
    // An empty list is left out, as an absent one is.
    expect(recoveryMember('loss', { guardians: [], keyGuardians, quorum: 2 })).toBe(
      fixture('config-key-guardians-only.canonical.json'),
    );
    expect(recoveryMember('loss', { guardians, keyGuardians: [], quorum: 2 })).toBe(
      fixture('config-guardian-only-loss.canonical.json'),
    );
  });

  it('throws on build() when a rule has no scope', () => {
    expect(() =>
      policy()
        .signer('k', external(WEBAUTHN_VERIFIER, '04'))
        .rule('r', (r) => r.signedBy('k'))
        .build(),
    ).toThrow(/scope not set/);
  });
});

describe('delegated signers', () => {
  const CI_G = 'GA327GGWT6747B57DRWJJ3SWBVIQ354TTDRHR76CVAWO6OBPZ4Z57YGA';

  it('reproduces the ci-publish-delegated fixture doc_hash', () => {
    const doc = policy()
      .network('Test SDF Network ; September 2015')
      .signer('admin', external(WEBAUTHN_VERIFIER, ADMIN_KEY))
      .signer('ci', delegated(CI_G))
      .rule('admin', (r) => r.selfAdmin().signedBy('admin'))
      .rule('ci-publish', (r) =>
        r
          .callContract(REGISTRY)
          .signedBy('ci')
          .func('publish', 'publish_hash')
          .arg(1, isSelf())
          .notAfter(55000000),
      )
      .build();
    expect(docHash(doc)).toBe('0e2f8e7c826d8252ce0bec1528a079e21ba6b628649762a7cae3fb823e6155ea');
  });
});
