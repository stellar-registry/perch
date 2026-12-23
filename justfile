test:
    cargo test --workspace

build:
    cargo build --workspace

# Builds every cdylib package (the deployable contracts and bench-rpn) but
# perch-mldsa-verifier to target/stellar/$STELLAR_NETWORK/ ("local" when
# unset). The deployable crates carry [package.metadata.stellar] cargo_inherit,
# so scaffold injects their name/binver wasm meta; bench-rpn has no metadata
# section (it is never published) and builds meta-less. Plain
# `stellar contract build` would produce meta-less wasm for ALL of them — don't
# mix. perch-mldsa-verifier is on soroban-sdk 30 and builds only with
# stellar-cli >= 30: `stellar contract build --package perch-mldsa-verifier`.
build-contracts:
    #!/usr/bin/env bash
    set -euo pipefail
    packages=$(cargo metadata --no-deps --format-version 1 | jq -r '
      .packages[]
      | select(any(.targets[]; .crate_types | index("cdylib")))
      | .name
      | select(. != "perch-mldsa-verifier")')
    for package in $packages; do
      stellar scaffold build --package "$package"
    done

# Regenerate the interpreter TS bindings (packages/perch-interpreter-js/
# src/index.ts) from the scaffold-built wasm. The committed file is generated,
# never hand-edited; the recipe preserves its leading comment header. Run after
# changing the interpreter's exported surface or `#[contracttype]`s, review the
# diff, then rerun the package suite (its golden XDR tests catch wire drift).
bindings-interpreter-js:
    #!/usr/bin/env bash
    set -euo pipefail
    stellar scaffold build --package perch-interpreter
    out=$(mktemp -d)
    stellar contract bindings typescript \
      --wasm "target/stellar/${STELLAR_NETWORK:-local}/perch_interpreter.wasm" \
      --output-dir "$out/bindings" --overwrite
    dst=packages/perch-interpreter-js/src/index.ts
    awk '/^import/{exit} {print}' "$dst" > "$out/header"
    cat "$out/header" "$out/bindings/src/index.ts" > "$dst"
    rm -rf "$out"
    echo "regenerated $dst"

# Regenerate the committed PolicyDoc JSON Schema (draft 2020-12) from perch-ir's
# constants. The artifact is packages/perch-js/schemas/policy.schema.json,
# shipped in the @stellar-registry/perch npm package. It is generated, never
# hand-edited; CI fails on drift (perch-schema's drift test under
# `cargo test --workspace`). See docs/schema.md.
schema:
    cargo run -q -p perch-schema --bin perch-schema-gen -- --write

# Build the ZK recovery pool and adapter wasm, plus the depth-24 fallback build
# of both under target/zk-d24/ (for the depth comparison in docs/zk/). Wasm
# builds go through `stellar contract build` (soroban-sdk 28+ refuses any
# build system that does not shake the contract spec); `--optimize=false`
# keeps the bytes cargo emits.
zk-wasm:
    stellar contract build --package perch-zk-pool --optimize=false
    stellar contract build --package perch-zk-adapter --optimize=false
    CARGO_TARGET_DIR=target/zk-d24 stellar contract build --package perch-zk-pool \
      --optimize=false --features tree-depth-24
    CARGO_TARGET_DIR=target/zk-d24 stellar contract build --package perch-zk-adapter \
      --optimize=false --features tree-depth-24

# Regenerate (or `just zk-artifacts check`) the circuit artifacts, VKs, proof
# fixtures, and circuits/manifest.json. Installs the pinned nargo/bb under
# target/zk-toolchain/ first; never touches a global nargo or bb.
zk-artifacts mode="generate":
    #!/usr/bin/env bash
    set -euo pipefail
    eval "$(scripts/zk-toolchain.sh)"
    cargo run -q -p perch-zk-prover --bin perch-zk-fixtures -- {{mode}}

# Measure proving (native bb, both depths) and on-chain costs (metered wasm,
# both depths) for docs/zk/measurements.md.
zk-bench runs="7": zk-wasm
    #!/usr/bin/env bash
    set -euo pipefail
    eval "$(scripts/zk-toolchain.sh)"
    cargo run -q -p perch-zk-prover --bin perch-zk-fixtures -- bench {{runs}}
    cargo test -q -p perch-zk-adapter --test costs -- --ignored --nocapture --test-threads 1

check:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings

fmt:
    cargo fmt --all

# Build the RPN bench contract to metered wasm.
bench-build:
    stellar contract build --package perch-bench-rpn --optimize=false

# Run the metered RPN benchmark — the instruction-count canary for the frozen
# v1 format. Reference numbers: crates/perch-program/BENCH.md.
bench: bench-build
    cargo test -p perch-bench --test metered -- --ignored --nocapture

# Build the Lean 4 formal model, check every theorem, and audit that nothing
# depends on more than Lean's standard axioms (formal/). Setup:
# `curl -sSf https://elan.lean-lang.org/elan-init.sh | sh` — elan then picks
# the pinned toolchain from formal/lean-toolchain automatically.
formal:
    cd formal && lake build && lake env lean CheckAxioms.lean

# Keep the fixture list below in sync with .github/workflows/assurance.yml.
# Differential conformance: run the frozen eval vectors through the real Rust
# evaluator AND the proved Lean model, and round-trip the Rust-emitted
# canonical fixtures (whole documents, then recovery members after
# `--recovery`) through the model's verified parser. Green = spec,
# implementation, and model agree on every case.
drt: formal
    cargo test -p perch-conformance
    cd formal && lake exe drt ../testdata/eval/eval-vectors.json \
      ../testdata/auth-root.canonical.json \
      ../testdata/any-contract.canonical.json \
      ../testdata/ci-publish.canonical.json \
      ../testdata/ci-publish-delegated.canonical.json \
      ../testdata/ci-publish-threshold.canonical.json \
      ../testdata/ci-publish-recovery.canonical.json \
      ../testdata/ci-publish-recovery-combined.canonical.json \
      --recovery \
      ../testdata/recovery/config-guardian-only.canonical.json \
      ../testdata/recovery/config-key-guardians.canonical.json \
      ../testdata/recovery/config-key-guardians-only.canonical.json \
      ../testdata/recovery/config-zk-only.canonical.json \
      ../testdata/recovery/config-combined.canonical.json

# Per-policy SMT prover (needs z3, e.g. `brew install z3`): dead rules,
# intent conformance, semantic attenuation. Example:
#   just analyze only-calls testdata/ci-publish.json C... publish publish_hash
analyze *ARGS:
    cargo run -q -p perch-analyze -- {{ARGS}}

# Wasm leg of the conformance vectors: replay every case through the COMPILED
# wasm32 artifact under the soroban test host — rustc, LLVM, and the wasm
# interpreter join the parity boundary.
conformance-wasm:
    stellar contract build --package perch-bench-rpn --optimize=false
    cargo test -p perch-conformance --test wasm_leg -- --ignored

# Coverage-guided fuzzing of a target in fuzz/fuzz_targets/ (default: the
# evaluator's fail-closed totality). Setup: `cargo install cargo-fuzz` and a
# nightly toolchain (the flux pin below works: nightly-2026-02-05). A target's
# fuzz/dicts/<target>.dict, if any, is passed with -dict.
# `-s none`: ASan fails to link soroban-sdk's rlib ("initializer pointer has
# no target"), and these targets are pure safe Rust — panic/divergence
# detection is the point, not memory errors.
fuzz target="eval_fail_closed" time="60":
    cargo +nightly-2026-02-05 fuzz run -s none {{target}} -- -max_total_time={{time}} \
      {{ if path_exists("fuzz/dicts/" + target + ".dict") == "true" { "-dict=fuzz/dicts/" + target + ".dict" } else { "" } }}

# Mutation testing over the security core: seeds small semantic bugs and
# checks the suite kills them — measures whether the golden vectors + property
# tests would actually catch a silent fail-open. Setup: `cargo install cargo-mutants`.
mutants:
    cargo mutants -p perch-program -p perch-compile -p perch-ir

# Branch coverage of the security core, including the conformance vectors.
# Every deny path in the evaluator should be exercised. Setup:
# `cargo install cargo-llvm-cov`; --branch needs a nightly toolchain (the
# flux pin works) with llvm-tools.
coverage:
    cargo +nightly-2026-02-05 llvm-cov -p perch-program -p perch-compile -p perch-ir -p perch-conformance --branch

# Komet (Runtime Verification, K framework) property tests: execute the RPN
# evaluator's wasm under the mechanized Soroban + KWasm semantics — an
# independent second opinion (trusted base = K, not rustc/LLVM+wasmi). Needs
# komet (via Nix) + stellar-cli; see komet/README.md. `komet test` is what CI
# runs; `komet prove run` is the stronger symbolic check (local — too slow for CI).
komet:
    cd komet && stellar contract build --optimize=false
    cd komet && python3 strip_datacount.py \
      target/wasm32v1-none/release/perch_komet_tests.wasm \
      target/perch_komet_tests.komet.wasm
    cd komet && komet test --wasm target/perch_komet_tests.komet.wasm
    cd komet && komet prove run --wasm target/perch_komet_tests.komet.wasm

# Flux refinement verification of perch-program (nidohq/soroban-flux). Runs
# under flux's pinned nightly toolchain; the repo's toolchain pin is untouched —
# the flux attributes are no-ops in normal builds. Setup: see
# https://github.com/nidohq/soroban-flux (`just flux-setup` there).
flux:
    PATH="$HOME/.cargo/bin:$PATH" RUSTUP_TOOLCHAIN=nightly-2026-02-05 FLUXFLAGS="-Fpointer-width=32 -Fcheck-overflow=strict -Fcache=target/flux-cache" cargo flux -p perch-program
