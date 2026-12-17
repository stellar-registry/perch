#!/usr/bin/env bash
# The next version of a release-tracked component and its changelog section,
# counted from its latest `<name>-v<version>` tag. Shared by release.yml's
# release-pr job (each contract) and scripts/npm-release.sh (each npm
# package).
#
#   scripts/release-bump.sh <name> <current> <changelog> [<git-cliff arg>...]
#
# The git-cliff arguments are the component's scope (--include-path,
# --exclude-path, --with-commit). When git-cliff (cliff.toml's [bump] rules)
# finds a version above <current> in the commits since the tag, this prints
# it and adds its section to the top of <changelog> (none when <changelog> is
# empty, as scripts/rehearse-migration.sh asks); otherwise it prints nothing
# and writes nothing. A component with no tag yet prints nothing:
# detect-releases tags and publishes its manifest version. Any git-cliff
# failure exits non-zero rather than reading as nothing to release.
#
# The tag is named here, as the start of the commit range, rather than left
# for git-cliff to find: git-cliff registers a tag only on a commit its path
# filter keeps, so a tag on a merge commit outside the scope was no release
# to it, and it counted from the tag before. perch-account-v0.6.0, on a
# merge commit, hid #235's breaking change that way. The range also leaves
# the older sections of <changelog> as they are, instead of regenerating
# them. Run from the repository root, with the full history and tags, and
# git-cliff, jq, and python3 on PATH.
set -euo pipefail

[ $# -ge 3 ] || { echo "usage: $0 <name> <current> <changelog> [<git-cliff arg>...]" >&2; exit 2; }
name=$1 cur=$2 changelog=$3
shift 3

tag=$(python3 "$(dirname "$0")/release-deps.py" latest-tag "$name")
[ -n "$tag" ] || exit 0
cliff=(git cliff --config cliff.toml --tag-pattern "^$name-v[0-9]+\.[0-9]+\.[0-9]+\$" "$@" "$tag..HEAD")

# Nothing releasable since the tag: no commit in the scope, or only ones
# cliff.toml skips. (git-cliff fails --bumped-version when the range holds
# no commit at all, so this is asked first.)
ctx=$("${cliff[@]}" --context)
[ "$(jq '[.[].commits[]] | length' <<<"$ctx")" -gt 0 ] || exit 0
base=$(jq -r 'if length == 1 then .[0].previous.version // "" else "" end' <<<"$ctx")
if [ "$base" != "$tag" ]; then
  echo "$0: git-cliff counted $name from '$base', not its latest tag $tag" >&2
  exit 1
fi

next_tag=$("${cliff[@]}" --bumped-version)
[[ "$next_tag" =~ ^$name-v([0-9]+\.[0-9]+\.[0-9]+)$ ]] || { echo "$0: unexpected next version '$next_tag' for $name" >&2; exit 1; }
next=${BASH_REMATCH[1]}
# Only a strict increase (guards the race where detect-releases has already
# tagged this version on the release-PR merge push).
[ "$next" != "$cur" ] && [ "$(printf '%s\n%s\n' "$cur" "$next" | sort -V | tail -1)" = "$next" ] || exit 0

if [ -f "$changelog" ]; then
  "${cliff[@]}" --bump --prepend "$changelog"
elif [ -n "$changelog" ]; then
  "${cliff[@]}" --bump -o "$changelog"
fi
echo "$next"
