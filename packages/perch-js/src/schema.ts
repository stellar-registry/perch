// Fail-closed zod schemas mirroring perch-ir's PolicyDoc, using the wire
// (kebab-case) field names verbatim so a parsed document canonicalizes to bytes
// identical to the Rust model. Every object is `.strict()` — an unknown field
// anywhere in the tree is rejected, matching perch-ir's `deny_unknown_fields`.
//
// Not mirrored from perch-ir: duplicate JSON key rejection (JSON.parse silently
// keeps the last value; perch-ir rejects at the raw-text level) and the full
// semantic `validate()` pass. This schema covers shape + version + fail-closed
// unknown-field rejection.

import { z } from 'zod';

/** Author must paste this verbatim to acknowledge a rule with no signature
 *  check of its own. Mirrors perch-ir's ACK_SENTINEL. */
export const ACK_SENTINEL = 'this-policy-authenticates-or-anyone-can-fire-this-rule';

const u32 = z.number().int().gte(0).lte(0xffff_ffff);

// Signer shapes are discriminated by fields, not a `type` tag (mirroring
// perch-ir): `verifier`+`key` is external, `address` is delegated (CAP-0071 —
// the host authenticates the address inside the account's own auth entry).
// Both branches are strict, so a mixed shape matches neither and fails closed.
// An external signer's optional `verifier-name` (`<name>@<version>`) names its
// verifier in Perch's `perch/verifiers` registry (see verifiers.ts).
const externalSignerDecl = z
  .object({
    id: z.string(),
    verifier: z.string(),
    'verifier-name': z.string().optional(),
    key: z.string(),
  })
  .strict();
const delegatedSignerDecl = z.object({ id: z.string(), address: z.string() }).strict();
const signerDecl = z.union([externalSignerDecl, delegatedSignerDecl]);

const contractScope = z.object({ type: z.literal('contract'), address: z.string() }).strict();
const selfAdminScope = z.object({ type: z.literal('self-admin') }).strict();
// Every contract but the document's recovery contracts, the account
// included: the any-contract shape of the admin rule (perch-ir's
// `Scope::AnyContract`).
const anyContractScope = z.object({ type: z.literal('any-contract') }).strict();
const scope = z.discriminatedUnion('type', [contractScope, selfAdminScope, anyContractScope]);

const allPrincipals = z
  .object({ type: z.literal('all'), signers: z.array(z.string()) })
  .strict();
// M-of-N quorum over declared signers, mirroring perch-ir's
// Principals::Threshold. `m` is shape-checked as a u32 here; the semantic
// range `1 <= m <= signers.length` (INV-1) lives only in Rust `validate()`,
// like the ack-sentinel check below.
const thresholdPrincipals = z
  .object({ type: z.literal('threshold'), signers: z.array(z.string()), m: u32 })
  .strict();
const selfAuthenticatingPrincipals = z
  .object({
    type: z.literal('self-authenticating'),
    policy: z.string(),
    'install-param-hex': z.string(),
    ack: z.string(),
  })
  .strict();
const principals = z.discriminatedUnion('type', [
  allPrincipals,
  thresholdPrincipals,
  selfAuthenticatingPrincipals,
]);

const isSelfPred = z.object({ type: z.literal('is-self') }).strict();
const addressEqPred = z.object({ type: z.literal('address-eq'), address: z.string() }).strict();
const stringInPred = z.object({ type: z.literal('string-in'), values: z.array(z.string()) }).strict();
const stringPrefixPred = z.object({ type: z.literal('string-prefix'), prefix: z.string() }).strict();
const u32EqPred = z.object({ type: z.literal('u32-eq'), value: u32 }).strict();
const argPred = z.discriminatedUnion('type', [
  isSelfPred,
  addressEqPred,
  stringInPred,
  stringPrefixPred,
  u32EqPred,
]);

const argConstraint = z.object({ index: u32, pred: argPred }).strict();

// A cumulative spend cap; lowers (Rust-side) to an OZ spending_limit policy.
// `limit` is a decimal string, not a number, because the canonical form carries
// only u32 numbers (see CANONICAL.md) and an i128 amount does not fit a JSON
// number safely. Mirrors perch-ir's CapConstraint.
const capConstraint = z
  .object({
    token: z.string().optional(),
    limit: z.string(),
    'period-ledgers': u32,
  })
  .strict();

const authRoot = z.object({
  contract: z.string().regex(/^C[A-Z2-7]{55}$/),
  function: z.string().regex(/^[a-zA-Z0-9_]{1,32}$/),
}).strict();

const rule = z
  .object({
    name: z.string(),
    scope,
    principals,
    functions: z.array(z.string()).optional(),
    args: z.array(argConstraint).optional(),
    'not-after-ledger': u32.optional(),
    cap: capConstraint.optional(),
    'auth-root': authRoot.optional(),
  })
  .strict()
  .refine((r) => r['auth-root'] === undefined || r.scope.type !== 'self-admin', {
    message: 'self-admin cannot carry auth-root', path: ['auth-root'],
  })
  // perch-ir's `AnyContractNotAdmin`: an any-contract rule reaches the
  // account, so it must be an admin rule, asking its signers nothing else.
  .refine((r) => r.scope.type !== 'any-contract' || (
    r.principals.type === 'all' && r.functions === undefined && r.args === undefined &&
    r['not-after-ledger'] === undefined && r.cap === undefined && r['auth-root'] === undefined
  ), {
    message: 'an any-contract rule must be an admin rule (all principals, no functions, args, not-after-ledger, cap or auth-root)',
    path: ['scope'],
  });

// Opt-in account-recovery enrollment, mirroring perch-ir's `RecoveryConfig`.
// Reviewable configuration only — never the recovery attempt itself. See
// `docs/recovery/` for the full design and CANONICAL.md for why this field
// being omitted (not `undefined`-but-present) is what keeps recovery-absent
// documents hash-identical to before this field existed.

// perch-ir's `KeyGuardian`: a verifier named in `perch/verifiers` and its
// canonical key data. The name is required: a key guardian's verifier is
// always resolved (spec D17).
const keyGuardian = z
  .object({ 'verifier-name': z.string(), verifier: z.string(), key: z.string() })
  .strict();

// perch-ir's `RecoveryMode`: address guardians, key guardians, and their
// quorum. Each member is optional and non-empty when present: an empty one is
// spelled by omitting it, so a guardian set has one spelling. That at least
// one guardian exists, the 64-lowercase-hex shapes of a key guardian's `key`
// and `baseline`'s `doc-hash`, and distinct keys are checked only by Rust
// `validate()`.
const recoveryMode = z
  .object({
    type: z.literal('guardian-only'),
    guardians: z.array(z.string()).min(1).optional(),
    'key-guardians': z.array(keyGuardian).min(1).optional(),
    quorum: u32,
  })
  .strict();

const baselineCommitment = z.object({ 'doc-hash': z.string() }).strict();

const recoveryConfig = z
  .object({
    profile: z.enum(['loss', 'protected']),
    mode: recoveryMode,
    controller: z.string(),
    baseline: baselineCommitment.optional(),
    replaceable: z.array(z.string()),
    'delay-ledgers': u32,
    'expiry-ledgers': u32,
    'max-cancels': u32,
  })
  .strict();

export const policyDocSchema = z
  .object({
    version: z.literal(1),
    network: z.string().optional(),
    signers: z.array(signerDecl),
    rules: z.array(rule),
    recovery: recoveryConfig.optional(),
  })
  .strict();

export type PolicyDoc = z.infer<typeof policyDocSchema>;
export type SignerDecl = z.infer<typeof signerDecl>;
export type Scope = z.infer<typeof scope>;
export type Principals = z.infer<typeof principals>;
export type Rule = z.infer<typeof rule>;
export type ArgConstraint = z.infer<typeof argConstraint>;
export type ArgPred = z.infer<typeof argPred>;
export type AuthRoot = z.infer<typeof authRoot>;
export type CapConstraint = z.infer<typeof capConstraint>;
export type RecoveryConfig = z.infer<typeof recoveryConfig>;
export type RecoveryMode = z.infer<typeof recoveryMode>;
export type KeyGuardian = z.infer<typeof keyGuardian>;

/** Parse and validate an already-JSON-parsed value into a PolicyDoc, throwing a
 *  ZodError on any shape/version/unknown-field violation (fail-closed). */
export function parsePolicyDoc(value: unknown): PolicyDoc {
  return policyDocSchema.parse(value);
}

/** Parse from a JSON string. JSON.parse silently keeps the last of any
 *  duplicate keys; this does not reject them. */
export function parsePolicyDocJson(json: string): PolicyDoc {
  return parsePolicyDoc(JSON.parse(json));
}
