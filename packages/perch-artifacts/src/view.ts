// The view of a deployment manifest: the schema-1 shape with every address
// derived from the hashes. The twin of the repository's
// scripts/manifest-view.py, which documents the rules; both read schema 1
// (deployments/<network>.json) and schema 2 (a lockfile no deploy writes yet).

import { contentAddress } from './derive.js';
import type { DeployedContract, DeployedVerifier, Deployment } from './index.js';

/** A contract in a schema-2 manifest: its hash and build inputs, no address. */
export interface LockedContract {
  version: string;
  sha256: string;
  bytes: number;
  tier: number;
  pins: Record<string, string>;
  /** `install` for a contract installed only (the account, which the
   * factory deploys by hash); otherwise it sits at its content address. */
  deploy?: 'install';
}

/** A schema-2 manifest: every address left out, as each derives. */
export interface DeploymentLock extends Omit<Deployment, 'schema' | 'contracts' | 'verifiers'> {
  schema: 2;
  verifiers?: Omit<NonNullable<Deployment['verifiers']>, 'contracts'>;
  contracts: Record<string, LockedContract>;
}

const VERIFIER = /^perch-[a-z0-9]+-verifier$/;
const VERIFIER_FIELDS = ['version', 'sha256', 'bytes', 'name', 'address'] as const;

const address = (parent: string, sha256: string, passphrase: string, where: string): string => {
  if (!/^[0-9a-f]{64}$/.test(sha256)) throw new Error(`${where}.sha256 is not a 32-byte lowercase hex hash`);
  return contentAddress(parent, sha256, passphrase);
};

/**
 * The schema-1 view of a schema-1 or schema-2 manifest. A schema-1 manifest
 * whose stored address or `perch/verifiers` entry disagrees with its
 * derivation is refused; one that leaves out a verifier its contracts carry
 * gets it in the view.
 */
export function deploymentView(doc: Deployment | DeploymentLock): Deployment {
  if (doc.schema !== 1 && doc.schema !== 2) throw new Error(`schema ${String(doc.schema)}: only schema 1 and 2 are read`);
  const { network_passphrase: passphrase } = doc;
  const registry = doc.registry.id;
  const problems: string[] = [];

  const contracts: Record<string, DeployedContract> = {};
  for (const [name, c] of Object.entries(doc.contracts)) {
    const where = `contracts.${name}`;
    if (doc.schema === 1) {
      const stored = c as DeployedContract;
      if (stored.address !== undefined) {
        const want = address(registry, stored.sha256, passphrase, where);
        if (stored.address !== want) problems.push(`${where}.address is ${stored.address}, not its content address ${want}`);
      }
      contracts[name] = structuredClone(stored);
    } else {
      const { deploy, version, ...rest } = c as LockedContract;
      const installed = 'deploy' in c;
      if (installed && deploy !== 'install') throw new Error(`${where}.deploy is ${String(deploy)}, not install`);
      for (const k of ['wasm', 'address']) {
        if (k in c) problems.push(`${where}.${k}: a schema-2 manifest derives it, and must not record it`);
      }
      contracts[name] = {
        version,
        wasm: `${name.replaceAll('-', '_')}.wasm`,
        ...structuredClone(rest),
        ...(installed ? {} : { address: address(registry, rest.sha256, passphrase, where) }),
      };
    }
  }

  let verifiers: Deployment['verifiers'];
  if (doc.verifiers) {
    const { contracts: stored, ...registryFields } = doc.verifiers as NonNullable<Deployment['verifiers']>;
    const derived: Record<string, DeployedVerifier> = {};
    for (const [name, c] of Object.entries(doc.contracts)) {
      if (!VERIFIER.test(name) || c.tier !== 0) continue;
      derived[name] = {
        version: c.version,
        sha256: c.sha256,
        bytes: c.bytes,
        name: `${name}@${c.version}`,
        address: address(registryFields.id, c.sha256, passphrase, `contracts.${name}`),
      };
    }
    if (doc.schema === 2 && stored !== undefined) {
      problems.push('verifiers.contracts: a schema-2 manifest derives it from contracts, and must not record it');
    } else {
      for (const [name, e] of Object.entries(stored ?? {})) {
        const want = derived[name];
        if (!want) {
          problems.push(`verifiers.contracts.${name}: contracts carries no tier-0 ${name} for perch/verifiers to serve`);
          continue;
        }
        for (const k of VERIFIER_FIELDS) {
          if (e[k] !== want[k]) problems.push(`verifiers.contracts.${name}.${k} is ${String(e[k])}, but the stack's is ${String(want[k])}`);
        }
      }
    }
    verifiers = { ...structuredClone(registryFields), contracts: derived };
  }

  if (problems.length) throw new Error(problems.join('\n'));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(doc)) {
    out[k] = k === 'schema' ? 1 : k === 'contracts' ? contracts : k === 'verifiers' ? verifiers : structuredClone(v);
  }
  return out as unknown as Deployment;
}

/** The schema-2 form of a manifest: its view with every derived field left out. */
export function deploymentLock(doc: Deployment | DeploymentLock): DeploymentLock {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(deploymentView(doc))) {
    if (k === 'schema') out[k] = 2;
    else if (k === 'contracts') {
      out[k] = Object.fromEntries(
        Object.entries(v as Deployment['contracts']).map(([name, { wasm: _wasm, address: at, ...c }]) => [
          name,
          at === undefined ? { ...c, deploy: 'install' } : c,
        ]),
      );
    } else if (k === 'verifiers') {
      const { contracts: _derived, ...registryFields } = v as NonNullable<Deployment['verifiers']>;
      out[k] = registryFields;
    } else out[k] = v;
  }
  return out as unknown as DeploymentLock;
}
