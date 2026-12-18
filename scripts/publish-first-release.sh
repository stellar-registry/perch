#!/usr/bin/env bash
# The first publish of a NEW wasm name into a network's managed registry,
# signed by that registry's manager: the attested release itself, at its own
# version. A name's first publish there needs the manager's signature (#12
# ManagerRequired otherwise) and binds the name's author for good; every later
# version needs only the author's authorization, which a CI delegate signs:
# on testnet release.yml's publish leg, on mainnet release-mainnet.yml.
# release.yml's header ("ONE-TIME BOOTSTRAP") and docs/deploy/README.md
# ("One-time manager bootstrap", "Mainnet") say when it is needed.
#
#   1. Download the tag's release asset (<name>_v<version>.wasm) and verify it
#      with `gh attestation verify`: built from stellar-registry/perch's main,
#      at the tag's commit, by the contract-release.yml commit release.yml
#      pins at that commit (the signer digest). Its meta binver must be the
#      version. Both networks publish this one asset: release-mainnet.yml
#      publishes the testnet release's bytes and pins no build of its own.
#   2. The registry and the author, as each network's release workflow has
#      them:
#        testnet  the registry release.yml's publish-plan computes
#                 (scripts/registry-target.sh); the author is the repository
#                 variable PERCH_AUTHOR_ADDRESS
#        mainnet  the registry crates/*/wasm/registry.path derives under the
#                 mainnet passphrase (scripts/derive-id.py, as
#                 release-mainnet.yml's mainnet-plan does), with no mainnet
#                 migration pending; the author is the mainnet environment's
#                 PERCH_MAINNET_AUTHOR_ADDRESS. The tag's contract must be in
#                 release-mainnet.yml's MAINNET_ALLOW
#      --author gives the author when gh cannot read that variable (reading
#      it needs access to the repository's, or the mainnet environment's,
#      variables); when it can, the two must agree.
#   3. Refuse a name the registry already publishes, unless it is this
#      version with this hash (a rerun: then only what is left is done).
#   4. scripts/publish-wasm.sh: upload (hash-checked), publish_hash at the
#      tag's version, deploy_stateless (salt = the wasm hash), and the
#      deployed code-hash check. Then the address must be
#      deployer(registry, sha256), derived offline (scripts/derive-id.py).
#
# The release workflow's own publish of the same tag then finds that version
# published with the same hash and skips it (publish-wasm.sh on mainnet,
# registry-publish.yml on testnet); deploy_stateless returns the same address.
#
# Usage: scripts/publish-first-release.sh <wasm-name> --source-account <manager>
#            [--network testnet | --network mainnet --i-mean-mainnet]
#            [--tag <wasm-name>-v<version>] [--author <C…>] [--send]
#
#   --source-account  the registry manager: a stellar-cli identity (or, for a
#                     dry run, its G address). Only its address is read here;
#                     with --send the stellar CLI signs with it
#   --network         testnet (default) or mainnet
#   --i-mean-mainnet  required with --network mainnet, dry run or not
#   --tag             the release to publish (default: <wasm-name>-v<the
#                     version in crates/<wasm-name>/Cargo.toml>)
#   --author          the network's perch-author account, when gh cannot read
#                     its variable (see 2.)
#   --send            submit. Without it nothing is sent: every transaction
#                     is simulated, and the commands and fees are printed
#
# Env: STELLAR_RPC_URL overrides the network's RPC (deployments/<network>.json's
# rpc_url); on mainnet STELLAR_INCLUSION_FEE defaults to 10000 stroops, as in
# release-mainnet.yml. No key is read, printed or stored: signing happens only
# inside the stellar CLI, as --source-account. The asset is kept in
# target/publish-first-release/<tag>/.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GH_REPO=stellar-registry/perch
RELEASE_YML="$REPO/.github/workflows/release.yml"
SIGNER=stellar-registry/actions/.github/workflows/contract-release.yml

log() { printf '\033[1;34m==>\033[0m %s\n' "$*" >&2; }
plan() { printf '\033[1;36m  ->\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[1;33m!!\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }
usage() { awk 'NR>1 && /^#/{sub(/^# ?/,""); print; next} NR>1{exit}' "$0"; }

NAME="" SOURCE="" NETWORK=testnet TAG="" AUTHOR_ARG="" SEND=0 I_MEAN_MAINNET=0
while [ $# -gt 0 ]; do
    case "$1" in
        --source-account|--network|--tag|--author) [ $# -ge 2 ] || die "$1 needs a value" ;;
    esac
    case "$1" in
        --source-account) SOURCE="$2"; shift 2 ;;
        --network) NETWORK="$2"; shift 2 ;;
        --tag) TAG="$2"; shift 2 ;;
        --author) AUTHOR_ARG="$2"; shift 2 ;;
        --send) SEND=1; shift ;;
        --i-mean-mainnet) I_MEAN_MAINNET=1; shift ;;
        -h|--help) usage; exit 0 ;;
        -*) die "unknown option: $1" ;;
        *) [ -z "$NAME" ] || die "one wasm name at a time (got $NAME and $1)"; NAME="$1"; shift ;;
    esac
done
[ -n "$NAME" ] || { usage >&2; exit 2; }
[ -n "$SOURCE" ] || die "--source-account is required: the registry manager's identity"
for tool in stellar gh jq python3; do
    command -v "$tool" >/dev/null || die "$tool not found on PATH"
done

# Everything per network is chosen here.
case "$NETWORK" in
    testnet)
        PASSPHRASE="Test SDF Network ; September 2015"
        AUTHOR_VAR=PERCH_AUTHOR_ADDRESS AUTHOR_SCOPE=() AUTHOR_WHERE="$GH_REPO's variable PERCH_AUTHOR_ADDRESS" ;;
    mainnet)
        [ "$I_MEAN_MAINNET" = 1 ] || die "--network mainnet also needs --i-mean-mainnet"
        PASSPHRASE="Public Global Stellar Network ; September 2015"
        AUTHOR_VAR=PERCH_MAINNET_AUTHOR_ADDRESS AUTHOR_SCOPE=(--env mainnet)
        AUTHOR_WHERE="$GH_REPO's mainnet environment variable PERCH_MAINNET_AUTHOR_ADDRESS"
        export STELLAR_INCLUSION_FEE="${STELLAR_INCLUSION_FEE:-10000}" ;;
    *) die "--network testnet or --network mainnet" ;;
esac
[ "$I_MEAN_MAINNET" = 0 ] || [ "$NETWORK" = mainnet ] || die "--i-mean-mainnet is for --network mainnet"
# Every stellar call here and in publish-wasm.sh reads the network from the
# environment. Only the source account signs: a delegate key in the caller's
# environment must not.
export STELLAR_NETWORK="$NETWORK" STELLAR_NETWORK_PASSPHRASE="$PASSPHRASE"
export STELLAR_RPC_URL="${STELLAR_RPC_URL:-$(jq -r .rpc_url "$REPO/deployments/$NETWORK.json")}"
unset STELLAR_SIGN_WITH_KEY STELLAR_ACCOUNT

# --- the release ------------------------------------------------------------------

manifest="$REPO/crates/$NAME/Cargo.toml"
[ -f "$manifest" ] || die "no crate $NAME (crates/$NAME/Cargo.toml)"
if [ -z "$TAG" ]; then
    v="$(awk '/^\[/{on=($0=="[package]")} on && /^version *=/{gsub(/.*= *"|".*/,""); print; exit}' "$manifest")"
    [ -n "$v" ] || die "crates/$NAME/Cargo.toml has no [package] version: pass --tag"
    TAG="$NAME-v$v"
fi
[[ "$TAG" =~ ^${NAME}-v((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))$ ]] ||
    die "--tag '$TAG' is not $NAME-v<x.y.z>"
VERSION="${BASH_REMATCH[1]}"
if [ "$NETWORK" = mainnet ]; then
    mainnet_allow="$(sed -n 's/^ *MAINNET_ALLOW: *"\(.*\)"$/\1/p' "$REPO/.github/workflows/release-mainnet.yml")"
    [[ " $mainnet_allow " == *" $NAME "* ]] ||
        die "$NAME is not in release-mainnet.yml's MAINNET_ALLOW (${mainnet_allow:-empty}): release-mainnet.yml could never publish its later versions"
fi
ASSET="${NAME}_v${VERSION}.wasm"
WORK="$REPO/target/publish-first-release/$TAG"
WASM="$WORK/$ASSET"

commit="$(gh api "repos/$GH_REPO/commits/$TAG" --jq .sha </dev/null 2>/dev/null)" ||
    die "no tag $TAG in $GH_REPO: a release run tags it when CI passes on main"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || die "tag $TAG names no commit ('$commit')"
log "$TAG: $GH_REPO@$commit"
# The attestation's signer digest: the contract-release.yml commit that
# release.yml pinned at the tag's commit, the workflow file its release run ran.
pins="$(gh api -H 'Accept: application/vnd.github.raw' "repos/$GH_REPO/contents/.github/workflows/release.yml?ref=$commit" </dev/null |
    grep -oE "$SIGNER@[0-9a-f]{40}" | sort -u || true)"
[ "$(grep -c . <<<"$pins")" = 1 ] || die "release.yml at $commit must pin $SIGNER at exactly one commit (got: ${pins:-none})"
SIGNER_DIGEST="${pins##*@}"

mkdir -p "$WORK"
rm -f "$WASM"
gh release download "$TAG" -R "$GH_REPO" -p "$ASSET" -D "$WORK" </dev/null >&2 ||
    die "release $TAG has no $ASSET yet: its release run builds and attests it (constructorless-build)"
[ -s "$WASM" ] || die "release $TAG's $ASSET is empty"
if command -v sha256sum >/dev/null; then HASH="$(sha256sum "$WASM" | cut -d' ' -f1)"; else HASH="$(shasum -a 256 "$WASM" | cut -d' ' -f1)"; fi

gh attestation verify "$WASM" -R "$GH_REPO" --signer-workflow "$SIGNER" --signer-digest "$SIGNER_DIGEST" \
    --source-ref refs/heads/main --source-digest "$commit" </dev/null >&2 ||
    die "$ASSET ($HASH) has no attestation by $SIGNER@$SIGNER_DIGEST of $GH_REPO main at $commit: refusing to publish it"
log "$ASSET $HASH is attested: built by $SIGNER@$SIGNER_DIGEST from $GH_REPO@$commit"
binver="$(stellar contract info meta --wasm "$WASM" </dev/null 2>/dev/null | sed -n 's/^ • binver: \(.*\)$/\1/p')"
[ "$binver" = "$VERSION" ] || die "$ASSET carries binver '$binver', the tag is $VERSION"

# --- the registry and the author ------------------------------------------------------

if [ "$NETWORK" = mainnet ]; then
    # release-mainnet.yml publishes only into the derived registry
    # (mainnet-plan; scripts/mainnet-settings.sh refuses a pending migration).
    pending="$REPO/deployments/pending-registry.json"
    [ ! -f "$pending" ] || [ -z "$(jq -r '.mainnet // empty' "$pending")" ] ||
        die "deployments/pending-registry.json declares a mainnet migration: mainnet publishes only into the registry registry.path derives"
    REGISTRY="$("$REPO/scripts/derive-id.py" registry "$PASSPHRASE")" || die "scripts/derive-id.py refused (above)"
    log "registry $REGISTRY: derived from crates/*/wasm/registry.path on mainnet (scripts/derive-id.py, as release-mainnet.yml's mainnet-plan does)"
else
    target="$("$REPO/scripts/registry-target.sh" "$NETWORK" "$PASSPHRASE")" || die "scripts/registry-target.sh refused (above)"
    REGISTRY="$(sed -n 's/^registry=//p' <<<"$target")"
    DERIVED="$(sed -n 's/^derived=//p' <<<"$target")"
    if [ "$REGISTRY" = "$DERIVED" ]; then
        log "registry $REGISTRY: derived from crates/*/wasm/registry.path on $NETWORK (scripts/registry-target.sh, as publish-plan computes it)"
    else
        log "registry $REGISTRY: deployments/pending-registry.json declares a $NETWORK migration that has not switched, so releases still publish to the recorded registry (registry.path derives $DERIVED)"
    fi
fi
[[ "$REGISTRY" =~ ^C[A-Z2-7]{55}$ ]] || die "no registry for $NETWORK"
ADDRESS="$("$REPO/scripts/derive-id.py" content "$REGISTRY" "$HASH" "$PASSPHRASE")"

# The author the network's release workflow publishes as.
if AUTHOR="$(gh variable get "$AUTHOR_VAR" -R "$GH_REPO" ${AUTHOR_SCOPE[@]+"${AUTHOR_SCOPE[@]}"} </dev/null 2>/dev/null)"; then
    [ -z "$AUTHOR_ARG" ] || [ "$AUTHOR_ARG" = "$AUTHOR" ] ||
        die "--author $AUTHOR_ARG is not $AUTHOR_WHERE ($AUTHOR): the release workflow publishes as $AUTHOR, so it could never publish a later version"
    log "author $AUTHOR: $AUTHOR_WHERE, the account $NETWORK's release workflow publishes as"
elif [ -n "$AUTHOR_ARG" ]; then
    AUTHOR="$AUTHOR_ARG"
    warn "could not read $AUTHOR_WHERE with gh: using --author $AUTHOR, which must be that variable's value"
else
    die "could not read $AUTHOR_WHERE with gh (that needs access to its variables): pass its value as --author <C…>"
fi
[[ "$AUTHOR" =~ ^C[A-Z2-7]{55}$ ]] || die "author '$AUTHOR' is not a contract address"
warn "PERMANENT: this first publish binds $NAME's author in $REGISTRY to $AUTHOR for good."
warn "PERMANENT: the registry has no author transfer; only $AUTHOR can publish $NAME there again."

# --- the signer and the name ------------------------------------------------------------

# Only the identity's public address: no secret is loaded.
if [[ "$SOURCE" =~ ^G[A-Z2-7]{55}$ ]]; then
    SOURCE_G="$SOURCE"
else
    SOURCE_G="$(stellar keys address "$SOURCE" </dev/null)" || die "no stellar-cli identity '$SOURCE' (stellar keys ls)"
fi
# A registry view, simulated from the manager's address: the result, or the
# whole output (and failure).
view() {
    local out
    if out="$(stellar contract invoke --id "$REGISTRY" --source-account "$SOURCE_G" --send=no -- "$@" </dev/null 2>&1)"; then
        grep -v '^[[:space:]]*$' <<<"$out" | tail -n 1 | tr -d '"'
    else
        printf '%s\n' "$out"
        return 1
    fi
}

manager="$(view manager)" || die "could not read $REGISTRY's manager: $manager"
[[ "$manager" =~ ^G[A-Z2-7]{55}$ ]] || die "$REGISTRY's manager is '$manager', not a key: this script is for a managed registry"
if [ "$manager" = "$SOURCE_G" ]; then
    log "signer $SOURCE ($SOURCE_G): $REGISTRY's manager"
elif [ "$SEND" = 1 ]; then
    die "--source-account $SOURCE is $SOURCE_G, but $REGISTRY's manager is $manager: only the manager signs a name's first publish"
else
    warn "--source-account $SOURCE is $SOURCE_G, not $REGISTRY's manager $manager: --send would be refused"
fi

if current="$(view current_version --wasm_name "$NAME")"; then
    published="$(view fetch_hash --wasm_name "$NAME" --version "\"$VERSION\"")" || published=""
    [ "$current" = "$VERSION" ] && [ "$published" = "$HASH" ] ||
        die "$NAME is already published in $REGISTRY (current version $current): its author publishes every later version through $NETWORK's release workflow, not the manager"
    log "$NAME $VERSION is already published in $REGISTRY with this hash: finishing what is left"
elif [[ "$current" != *"Error(Contract, #1)"* ]]; then
    die "could not read $NAME in $REGISTRY: $current"
else
    log "$NAME is not published in $REGISTRY yet (#1 NoSuchWasmPublished)"
fi

# --- the transactions ---------------------------------------------------------------------

q() { printf '%q ' "$@"; }
log "the transactions --send makes, each signed by $SOURCE (the manager pays):"
plan "$(q stellar contract upload --network "$NETWORK" --source-account "$SOURCE" --wasm "$WASM")  # unless the code is on $NETWORK"
plan "$(q stellar contract invoke --network "$NETWORK" --source-account "$SOURCE" --id "$REGISTRY" -- publish_hash --wasm_name "$NAME" --author "$AUTHOR" --wasm_hash "$HASH" --version "$VERSION")"
plan "$(q stellar contract invoke --network "$NETWORK" --source-account "$SOURCE" --id "$REGISTRY" -- deploy_stateless --wasm_name "$NAME" --version "\"$VERSION\"")  # -> $ADDRESS"
log "run by: scripts/publish-wasm.sh, with STELLAR_ACCOUNT=$SOURCE${STELLAR_INCLUSION_FEE:+ and STELLAR_INCLUSION_FEE=$STELLAR_INCLUSION_FEE}"

args=(--registry "$REGISTRY" --author "$AUTHOR" --name "$NAME" --version "$VERSION" --wasm "$WASM")
receipt="$WORK/receipt.json"
if [ "$SEND" = 1 ]; then
    STELLAR_ACCOUNT="$SOURCE" "$REPO/scripts/publish-wasm.sh" "${args[@]}" >"$receipt" || die "publishing $TAG failed (above)"
else
    STELLAR_ACCOUNT="$SOURCE_G" "$REPO/scripts/publish-wasm.sh" "${args[@]}" --plan >"$receipt" || die "simulating $TAG failed (above)"
fi
"$REPO/scripts/publish-wasm.sh" --summary "$receipt" >&2
got="$(jq -r '.address // empty' "$receipt")"
[ -z "$got" ] || [ "$got" = "$ADDRESS" ] || die "$NAME $VERSION is at $got, not deployer($REGISTRY, $HASH) = $ADDRESS"
cat "$receipt"

if [ "$SEND" = 0 ]; then
    if [ "$(jq '.txs | length' "$receipt")" = 0 ]; then
        log "dry run: nothing was sent, and $TAG is published and deployed at $ADDRESS: nothing is left to send"
    else
        log "dry run: nothing was sent. Again with --send, as the manager, to publish $TAG at $ADDRESS."
    fi
    exit 0
fi
log "$TAG is published in $REGISTRY and deployed at $ADDRESS (deployer(registry, sha256), checked)"

# --- next -----------------------------------------------------------------------------------

log "next:"
if [ "$NETWORK" = mainnet ]; then
    plan "every later version of $NAME publishes to mainnet through a release-mainnet.yml dispatch (publish_tags), authored by $AUTHOR and signed by the mainnet delegate"
    plan "a release-mainnet.yml dispatch of $TAG itself finds $VERSION published with this hash and skips the publish (scripts/publish-wasm.sh)"
    exit 0
fi
allow="$(sed -n "s/^ *ALLOW='\(.*\)'$/\1/p" "$RELEASE_YML" | jq -r '.[]' 2>/dev/null || true)"
if ! grep -qxF "$NAME" <<<"$allow"; then
    warn "$NAME is not in release.yml's publish-plan ALLOW list: no release run publishes it until it is (ALLOW, DISPATCH_TAG, and release-mainnet.yml's MAINNET_ALLOW)"
fi
plan "if the release run for $TAG is waiting on the testnet environment: approve it. Its publish leg finds $VERSION published with this hash and skips it, and its deploy_stateless returns $ADDRESS; it attaches no publish receipt"
plan "if that leg already failed with #12 ManagerRequired: nothing is missing on-chain. For a green run, dispatch release.yml with publish_tag=$TAG (gh workflow run release.yml -R $GH_REPO -f publish_tag=$TAG) and approve its testnet environment"
plan "every later version of $NAME publishes through CI alone, authored by $AUTHOR"
