# Fee-refill decision

`plan(registered_f, budget, balance, ledger)` returns a refill only while the
balance is below the low mark and filling to the target fits the remaining
lifetime budget. The caller supplies no destination or amount.

Amounts (`cap`, `spent`, `low`, `target`, the balance, and a refill's `amount`
and `total`) are `u128` in the token's smallest units, wide enough for any
non-negative SEP-41 `i128` amount.

`proof/RefillProof.lean` verifies the actual Rust function extracted by Charon
and Aeneas: accepted plans target registered F, add exactly their positive
amount to spent, stay within cap, and fill to target before expiry. A trace
lemma extends the accounting bound to committed refill sequences.

Only the standard Lean axioms propext, Classical.choice, and Quot.sound are
used. `proof/evidence.json` records the tool versions, the image, and the
hashes of the sources the proof checked.

This is a proof of the planner and committed-plan trace, not of the Soroban
host, token contract, key custody, deployment, or wallet application.

## Running the proof

The proof runs in a Docker image with Charon, Aeneas, the Rust toolchains they
drive, and Lean with Aeneas's Lean library already built.
`proof/image/Dockerfile` builds it from pinned inputs; `proof/image/` also
holds the Lean project files the image is built from. Build it from the
repository root (about 4 GB, mostly Mathlib's prebuilt cache, which the build
downloads). The Dockerfile picks the `linux/arm64` or `linux/amd64` downloads;
the committed evidence comes from a `linux/arm64` build.

```
docker build -t perch-fee-budget-proof crates/perch-fee-budget-core/proof/image
```

`proof/run.sh` never pulls or builds an image. By default it uses the image id
pinned in the script, which is the image that produced the committed
`evidence.json`. A rebuild from the same Dockerfile gets a different image id,
because every layer above the base records the file times of its build; pass
the image you built instead:

```
PROOF_IMAGE=perch-fee-budget-proof bash crates/perch-fee-budget-core/proof/run.sh
```

The script runs the image without network access. It regenerates
`proof/generated/RefillCore.lean` from `src/lib.rs`, checks `RefillProof.lean`
against it, writes the axiom audit to `proof/audit.log`, and rewrites
`proof/evidence.json`. On a correct toolchain, `git diff` afterwards shows only
`evidence.json`'s `checkedAt`, `image` and `imageId`: the extraction and the
audit match the committed files byte for byte. CI does not run the proof.
