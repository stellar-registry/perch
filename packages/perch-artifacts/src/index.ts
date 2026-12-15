// Perch's consumable artifacts as files: the deployment manifests, the ZK
// recovery circuits, the test vectors, and the program and compiler limits.
// Import a JSON file directly
// (`@stellar-registry/perch-artifacts/deployments/testnet.json`), or take a
// path from here for tools that want one on disk.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { deploymentView } from './view.js';

export { contentAddress, decodeContract, deployedAddress } from './derive.js';
export { deploymentLock, deploymentView, type DeploymentLock, type LockedContract } from './view.js';

/** The installed package's directory. */
export const root = fileURLToPath(new URL('..', import.meta.url));

const json = <T>(rel: string): T => JSON.parse(readFileSync(join(root, rel), 'utf8')) as T;

/** Absolute paths to the shipped artifacts. */
export const paths = {
  /** `deployments/<network>.json`, one manifest per network. */
  deployments: join(root, 'deployments'),
  /** The Noir workspace (`nargo compile --workspace` runs here), with `manifest.json` and the compiled `artifacts/`. */
  circuits: join(root, 'circuits'),
  vectors: join(root, 'vectors'),
  constants: join(root, 'constants.json'),
  /** The repository's scripts/fetch-infra-wasm.sh (`perch-fetch-infra-wasm`). */
  fetchInfraWasm: join(root, 'scripts', 'fetch-infra-wasm.sh'),
  /** The repository's scripts/zk-toolchain.sh (`perch-zk-toolchain`). */
  zkToolchain: join(root, 'scripts', 'zk-toolchain.sh'),
};

/** The vectors under `vectors/`, each a copy of one in the repository's testdata/. */
export type VectorName =
  | 'auth-vectors.json'
  | 'diagnostic-events.json'
  | 'statement-v2.json'
  | 'rule-hashes.json'
  | 'eval-vectors.json';

export const vectorPath = (name: VectorName): string => join(paths.vectors, name);

export const deploymentPath = (network: string): string => join(paths.deployments, `${network}.json`);

/** A deployed contract in a deployment manifest. */
export interface DeployedContract {
  version: string;
  /** sha256 of the deployed wasm. */
  sha256: string;
  /** The content address under the manifest's registry; absent for the
   * account, which is installed for the factory, not deployed. */
  address?: string;
  tier: number;
  bytes: number;
  wasm: string;
  /** sha256 of every contract this one was built against. */
  pins: Record<string, string>;
}

/** A verifier in `perch/verifiers`. `contracts.<name>.address` is the
 * registry's copy of the same bytes, which no account admits as an admin
 * verifier. */
export interface DeployedVerifier {
  version: string;
  sha256: string;
  bytes: number;
  /** Its `verifier-name`: `<name>@<version>`. */
  name: string;
  /** Its content address in `perch/verifiers`: what a document names. */
  address: string;
}

/** A deployment manifest (`deployments/<network>.json`, written by
 * scripts/deploy-stack.sh), or the view {@link deploymentView} derives. */
export interface Deployment {
  schema: number;
  network: string;
  network_passphrase: string;
  rpc_url: string;
  channel: string;
  deployed_at: string;
  /** The first ledger an indexer needs to scan. */
  deployed_ledger: number;
  source: { commit: string; dirty: boolean };
  toolchain: Record<string, string>;
  registry: { id: string; wasm_hash: string; admin: string; manager: string; root: string };
  /** `perch/verifiers`, where a document's `verifier-name` resolves and the
   * factory pins its WebAuthn verifier, with each stack verifier it serves.
   * Absent from a deployment that predates it, whose factory pins the
   * registry's copy. */
  verifiers?: {
    id: string;
    wasm_hash: string;
    admin: string;
    manager: string;
    root: string;
    contracts: Record<string, DeployedVerifier>;
  };
  zk: { circuit_id: string; tree_depth: number; circuit_manifest: string };
  contracts: Record<string, DeployedContract>;
}

/** The manifest for `network`, as its view: every address derived from its
 * hashes ({@link deploymentView}). */
export const deployment = (network = 'testnet'): Deployment => deploymentView(json(`deployments/${network}.json`));

/** `circuits/manifest.json`. Its paths are repository-relative: the
 * `circuits/` ones resolve against {@link root}; the `vk` files are not
 * shipped (the ZK adapter compiles them in). */
export interface CircuitManifest {
  circuits: Record<
    string,
    {
      acir_bytecode_sha256: string;
      artifact: string;
      artifact_sha256: string;
      circuit_size: number;
      depth: number;
      public_inputs: string[];
      vk: string;
      vk_sha256: string;
    }
  >;
  fixtures: Record<string, { action: string; proof_sha256: string; public_inputs_sha256: string }>;
  /** sha256 of every circuit source file, by repository path. */
  sources: Record<string, string>;
  toolchain: Record<string, string>;
}

export const circuitManifest: CircuitManifest = json('circuits/manifest.json');

/** Limits no contract view reports, written from the crates' own constants
 * by crates/integration-tests/tests/artifact_constants.rs. */
export interface Constants {
  /** An account document's caps (`MAX_DOC_*`), a grant document's
   * (`MAX_GRANT_*`), and the rule-name cap both share. */
  doc_compiler: {
    MAX_DOC_SIGNERS: number;
    MAX_DOC_RULES: number;
    MAX_DOC_CANONICAL_BYTES: number;
    MAX_GRANT_SIGNERS: number;
    MAX_GRANT_RULES: number;
    MAX_GRANT_CANONICAL_BYTES: number;
    /** The largest ledger entry a grant document may make its account store. */
    MAX_GRANT_STORED_BYTES: number;
    MAX_RULE_NAME_BYTES: number;
  };
  program: { PROGRAM_VERSION: number; MAX_PROGRAM_LEN: number; MAX_STACK_DEPTH: number };
}

export const constants: Constants = json('constants.json');
