#!/usr/bin/env python3
"""Tests for the release and build-provenance scripts: what a contract's
release scope covers (scripts/release-deps.py, used by release.yml's
release-pr job), the next version and changelog section counted from a
component's latest tag (scripts/release-bump.sh, used by release-pr and
scripts/npm-release.sh), that release.yml publishes every npm package under
packages/ with a manifest that installs from the registry, an npm package's
scope and version bump (scripts/npm-release.sh, used by release-pr and by
deploy-stack's perch-artifacts bump), the Nido dispatch plan
(scripts/nido-dispatch-plan.sh), that no release job holding a signing
credential builds or puts it in argv, that release-mainnet.yml runs only by
dispatch, compiles nothing, reads only the mainnet environment's settings,
and checks each stack wasm against the build that attested it, which released commits a mainnet dispatch may publish
(scripts/mainnet-plan.sh), what a mainnet publish sends and that its plan
sends nothing (scripts/publish-wasm.sh), that a new name's first publish
takes only an attested release, as the registry's manager, into the registry
publish-plan computes, or on mainnet the derived one for a MAINNET_ALLOW
contract (scripts/publish-first-release.sh), what a stack deploy sends and
records (scripts/deploy-stack.sh), that a registry bootstrap fails on a
refused submission and uses only attested wasm, by default the testnet
deployment's (scripts/bootstrap-registry.sh), that npm-publish passes its
tarball to npm as a file and the npm_publish_tag dispatch, the contract-id derivation the release
scripts share (scripts/derive-id.py), the manifest view every address reader
reads and its round trip through schema 2 (scripts/manifest-view.py), and the
registry each network publishes into (scripts/registry-target.sh), the deploy-record perch-artifacts bump
(scripts/deploy-record-bump.sh), what a stack build records as dirty
(scripts/source-dirty.sh, used by scripts/build-stack.sh), and the committed
build-time pins' drift check (scripts/check-pins.sh, with
scripts/manifest-registry.sh).

  python3 scripts/test-release-scripts.py

The git-cliff tests need `git-cliff` on PATH (CI installs the release job's
pinned build); without it they are skipped unless PERCH_REQUIRE_GIT_CLIFF=1.
The derivation's cross-check against the account's own runs when
PERCH_RUST_DERIVE_ID names a build of crates/perch-derive-id:

  cargo build -p perch-derive-id
  PERCH_RUST_DERIVE_ID=target/debug/perch-derive-id python3 scripts/test-release-scripts.py DeriveId
"""

import base64
import hashlib
import http.server
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import textwrap
import threading
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RELEASE_DEPS = os.path.join(REPO, "scripts", "release-deps.py")
SOURCE_DIRTY = os.path.join(REPO, "scripts", "source-dirty.sh")
DEPLOYMENT_STATE = os.path.join(REPO, "scripts", "deployment-state.sh")
CHECK_PINS = os.path.join(REPO, "scripts", "check-pins.sh")
MANIFEST_REGISTRY = os.path.join(REPO, "scripts", "manifest-registry.sh")
NPM_RELEASE = os.path.join(REPO, "scripts", "npm-release.sh")
RELEASE_BUMP = os.path.join(REPO, "scripts", "release-bump.sh")
NIDO_PLAN = os.path.join(REPO, "scripts", "nido-dispatch-plan.sh")
DEPLOY_RECORD_BUMP = os.path.join(REPO, "scripts", "deploy-record-bump.sh")
DERIVE_ID = os.path.join(REPO, "scripts", "derive-id.py")
REGISTRY_TARGET = os.path.join(REPO, "scripts", "registry-target.sh")
DEPLOY_STACK = os.path.join(REPO, "scripts", "deploy-stack.sh")
VERIFY_DEPLOYMENT = os.path.join(REPO, "scripts", "verify-deployment.sh")
MANIFEST_VIEW = os.path.join(REPO, "scripts", "manifest-view.py")
_spec = importlib.util.spec_from_file_location("manifest_view", MANIFEST_VIEW)
manifest_view = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(manifest_view)
VERIFIERS_PATH = os.path.join(REPO, "crates", "perch-smart-account", "wasm", "verifiers.path")
PASSPHRASES = {
    "testnet": "Test SDF Network ; September 2015",
    "mainnet": "Public Global Stellar Network ; September 2015",
    "futurenet": "Test SDF Future Network ; October 2022",
}
with open(os.path.join(REPO, "crates", "perch-smart-account", "wasm", "registry.path")) as _f:
    REGISTRY_PATH_TEXT = _f.read()
RELEASE_YML = os.path.join(REPO, ".github", "workflows", "release.yml")
RELEASE_MAINNET_YML = os.path.join(REPO, ".github", "workflows", "release-mainnet.yml")
GIT_CLIFF = shutil.which("git-cliff")


def run(cmd, cwd, check=True):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=check)


class Repo:
    def __init__(self):
        self.dir = tempfile.mkdtemp()
        run(["git", "init", "-q"], self.dir)
        run(["git", "config", "user.email", "t@example.com"], self.dir)
        run(["git", "config", "user.name", "t"], self.dir)
        run(["git", "config", "commit.gpgsign", "false"], self.dir)

    def write(self, path, text):
        full = os.path.join(self.dir, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(textwrap.dedent(text))

    def commit(self, message):
        run(["git", "add", "-A"], self.dir)
        run(["git", "commit", "-q", "--allow-empty", "-m", message], self.dir)

    def deps(self, *args):
        return run(["python3", RELEASE_DEPS, *args], self.dir).stdout.splitlines()

    def cleanup(self):
        shutil.rmtree(self.dir)


# A workspace whose contract links lib (which links a vendored path crate)
# and two external pins; a tool crate's and a dev dependency's packages are
# in the lockfile but not linked by the contract.
DEFAULTS = dict(
    oz_rev="aaaaaaaaaaaaaaaa",
    sdk_features="",
    macros="1.0.0",
    field="3.0.0",
    devonly="1.0.0",
    toolonly="1.0.0",
    member_version="0.1.0",
    tool_version=None,
    members='"crates/contract", "crates/lib", "crates/tool"',
    opt_level="z",
    sdk_deps='"sdk-macros"',
)


def workspace(repo, **over):
    v = {**DEFAULTS, **over}
    v["tool_version"] = v["tool_version"] or v["member_version"]
    sdk = f'{{ version = "1.0.0", features = [{v["sdk_features"]}] }}' if v["sdk_features"] else '"1.0.0"'
    repo.write("Cargo.toml", f"""\
        [workspace]
        members = [{v["members"]}]

        [workspace.dependencies]
        sdk = {sdk}
        oz = {{ version = "0.7.1", git = "https://example.com/oz.git", rev = "{v["oz_rev"]}", package = "oz-accounts" }}
        lib = {{ version = "{v["member_version"]}", path = "crates/lib" }}

        [profile.release]
        opt-level = "{v["opt_level"]}"
        """)
    repo.write("crates/contract/Cargo.toml", f"""\
        [package]
        name = "contract"
        version = "{v["member_version"]}"

        [dependencies]
        lib = {{ workspace = true }}
        sdk = {{ workspace = true }}
        oz = {{ workspace = true }}

        [dev-dependencies]
        devonly = "1.0.0"
        """)
    repo.write("crates/lib/Cargo.toml", f"""\
        [package]
        name = "lib"
        version = "{v["member_version"]}"

        [target.'cfg(target_family = "wasm")'.dependencies]
        v = {{ path = "../../vendor/v" }}
        """)
    repo.write("vendor/v/Cargo.toml", """\
        [package]
        name = "v"
        version = "0.1.0"

        [dependencies]
        field = "3"
        """)
    repo.write("crates/tool/Cargo.toml", f"""\
        [package]
        name = "tool"
        version = "{v["tool_version"]}"

        [dependencies]
        sdk = {{ workspace = true }}
        toolonly = "1"
        """)
    reg = 'source = "registry+https://github.com/rust-lang/crates.io-index"'
    repo.write("Cargo.lock", f"""\
        version = 3

        [[package]]
        name = "contract"
        version = "{v["member_version"]}"
        dependencies = ["devonly", "lib", "oz-accounts", "sdk"]

        [[package]]
        name = "lib"
        version = "{v["member_version"]}"
        dependencies = ["v"]

        [[package]]
        name = "v"
        version = "0.1.0"
        dependencies = ["field"]

        [[package]]
        name = "tool"
        version = "{v["tool_version"]}"
        dependencies = ["sdk", "toolonly"]

        [[package]]
        name = "sdk"
        version = "1.0.0"
        {reg}
        dependencies = [{v["sdk_deps"]}]

        [[package]]
        name = "pem"
        version = "0.7.0"
        {reg}

        [[package]]
        name = "sdk-macros"
        version = "{v["macros"]}"
        {reg}

        [[package]]
        name = "oz-accounts"
        version = "0.7.1"
        source = "git+https://example.com/oz.git?rev={v["oz_rev"]}#{v["oz_rev"]}"
        dependencies = ["sdk"]

        [[package]]
        name = "field"
        version = "{v["field"]}"
        {reg}

        [[package]]
        name = "devonly"
        version = "{v["devonly"]}"
        {reg}

        [[package]]
        name = "toolonly"
        version = "{v["toolonly"]}"
        {reg}
        """)


class ReleaseDeps(unittest.TestCase):
    def setUp(self):
        self.repo = Repo()
        workspace(self.repo)
        self.repo.write("rust-toolchain.toml", '[toolchain]\nchannel = "stable"\n')
        self.repo.commit("feat(contract): first release")

    def tearDown(self):
        self.repo.cleanup()

    def changed(self, extra=None, **over):
        workspace(self.repo, **over)
        if extra:
            extra(self.repo)
        self.repo.commit("chore(deps): change")
        return self.repo.deps("changes", "contract", "HEAD~1", "HEAD")

    def test_a_dependency_re_pin_is_a_change(self):
        # The OZ fork re-pin of #111: Cargo.toml and Cargo.lock only.
        self.assertEqual(
            self.changed(oz_rev="bbbbbbbbbbbbbbbb"),
            ["oz-accounts 0.7.1 (git aaaaaaaaaaaa) -> 0.7.1 (git bbbbbbbbbbbb)"],
        )

    def test_a_transitive_dependency_is_a_change(self):
        self.assertEqual(self.changed(macros="1.0.1"), ["sdk-macros 1.0.0 -> 1.0.1"])

    def test_a_vendored_crates_dependency_is_a_change(self):
        self.assertEqual(self.changed(field="3.1.0"), ["field 3.0.0 -> 3.1.0"])

    def test_inherited_features_are_a_change(self):
        self.assertEqual(self.changed(sdk_features='"testutils"'), ["workspace dependency sdk changed"])

    def test_the_release_profile_and_the_toolchain_are_changes(self):
        self.assertEqual(self.changed(opt_level="s"), ["Cargo.toml [profile] changed"])

        def toolchain(r):
            r.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.97.1"\n')
            r.write(".cargo/config.toml", '[build]\nrustflags = ["-Cdebuginfo=0"]\n')

        self.assertEqual(self.changed(extra=toolchain, opt_level="s"), ["rust-toolchain.toml changed", ".cargo/config.toml changed"])

    def test_what_the_contract_does_not_link_is_no_change(self):
        # A release commit's member versions, another crate's dependency, a
        # dev dependency, and a new workspace member.
        self.assertEqual(self.changed(member_version="0.2.0"), [])
        self.assertEqual(self.changed(member_version="0.2.0", toolonly="1.5.0"), [])
        self.assertEqual(self.changed(member_version="0.2.0", devonly="2.0.0"), [])

        def other(r):
            r.write("crates/other/Cargo.toml", '[package]\nname = "other"\nversion = "0.1.0"\n')

        members = DEFAULTS["members"] + ', "crates/other"'
        self.assertEqual(self.changed(extra=other, member_version="0.2.0", members=members), [])
        # A package entering the walk only through another crate's feature
        # (the lockfile is the union of every crate's features).
        self.assertEqual(self.changed(member_version="0.2.0", members=members, extra=other, sdk_deps='"pem", "sdk-macros"'), [])

    def test_the_scope_is_every_path_package_linked(self):
        self.assertEqual(self.repo.deps("scope", "contract"), ["crates/contract", "crates/lib", "vendor/v"])

    def test_cliff_args_count_from_the_latest_tag(self):
        run(["git", "tag", "contract-v0.1.0"], self.repo.dir)
        # Another crate whose name extends this one is not its tag.
        run(["git", "tag", "contract-factory-v9.0.0"], self.repo.dir)
        self.assertEqual(self.repo.deps("cliff-args", "contract"), [])
        workspace(self.repo, oz_rev="bbbbbbbbbbbbbbbb")
        self.repo.commit("chore(deps): re-pin oz")
        run(["git", "tag", "contract-v0.1.1"], self.repo.dir)
        workspace(self.repo, oz_rev="cccccccccccccccc")
        self.repo.commit("chore(deps): re-pin oz again")
        self.assertEqual(
            self.repo.deps("cliff-args", "contract"),
            ["--with-commit", "fix(deps): oz-accounts 0.7.1 (git bbbbbbbbbbbb) -> 0.7.1 (git cccccccccccc)"],
        )

    @unittest.skipUnless(GIT_CLIFF or os.environ.get("PERCH_REQUIRE_GIT_CLIFF"), "git-cliff not on PATH")
    def test_git_cliff_bumps_a_contract_whose_dependencies_moved(self):
        # release.yml's invocation, on a `chore(deps)` re-pin that touches no
        # crate tree: git-cliff alone finds nothing to bump. (The tag is on a
        # commit in the scope, as a release commit is.)
        shutil.copy(os.path.join(REPO, "cliff.toml"), os.path.join(self.repo.dir, ".git", "cliff.toml"))
        run(["git", "tag", "contract-v0.1.0"], self.repo.dir)
        workspace(self.repo, oz_rev="bbbbbbbbbbbbbbbb")
        self.repo.commit("chore(deps): re-pin oz")
        scope = [a for d in self.repo.deps("scope", "contract") for a in ("--include-path", f"{d}/**")]
        cliff = [GIT_CLIFF or "git-cliff", "--config", ".git/cliff.toml", "--tag-pattern", "contract-v.*", *scope]
        self.assertEqual(run([*cliff, "--bumped-version"], self.repo.dir).stdout.strip(), "contract-v0.1.0")
        deps = self.repo.deps("cliff-args", "contract")
        self.assertEqual(run([*cliff, *deps, "--bumped-version"], self.repo.dir).stdout.strip(), "contract-v0.1.1")
        changelog = run([*cliff, *deps, "--bump"], self.repo.dir).stdout
        self.assertIn("## [0.1.1]", changelog)
        self.assertIn("Oz-accounts 0.7.1 (git aaaaaaaaaaaa) -> 0.7.1 (git bbbbbbbbbbbb)", changelog)

    @unittest.skipUnless(GIT_CLIFF or os.environ.get("PERCH_REQUIRE_GIT_CLIFF"), "git-cliff not on PATH")
    def test_a_pin_refresh_is_no_release(self):
        # The deploy(<network>) commit rewrites the contract's committed
        # build-time pins after a release built new bytes: release.yml's
        # `pins` exclusion keeps it from releasing the contract again.
        shutil.copy(os.path.join(REPO, "cliff.toml"), os.path.join(self.repo.dir, ".git", "cliff.toml"))
        run(["git", "tag", "contract-v0.1.0"], self.repo.dir)
        self.repo.write("crates/contract/wasm/dep.sha256", "bb\n")
        self.repo.write("deployments/testnet.json", "{}\n")
        self.repo.commit("deploy(testnet): recovery stack")
        scope = [a for d in self.repo.deps("scope", "contract") for a in ("--include-path", f"{d}/**")]
        pins = shlex.split(re.search(r"^ *pins=\((.*)\)$", release_yml(), re.M).group(1))
        cliff = [GIT_CLIFF or "git-cliff", "--config", ".git/cliff.toml", "--tag-pattern", "contract-v.*", *scope]
        self.assertEqual(run([*cliff, "--bumped-version"], self.repo.dir).stdout.strip(), "contract-v0.1.1")
        self.assertEqual(run([*cliff, *pins, "--bumped-version"], self.repo.dir).stdout.strip(), "contract-v0.1.0")

    @unittest.skipUnless(GIT_CLIFF or os.environ.get("PERCH_REQUIRE_GIT_CLIFF"), "git-cliff not on PATH")
    def test_a_test_snapshot_change_is_no_release(self):
        # soroban-sdk test snapshots are test output, never part of a wasm:
        # deleting them under every crate must not re-release every contract.
        shutil.copy(os.path.join(REPO, "cliff.toml"), os.path.join(self.repo.dir, ".git", "cliff.toml"))
        run(["git", "tag", "contract-v0.1.0"], self.repo.dir)
        self.repo.write("crates/contract/test_snapshots/test/a_test.1.json", "{}\n")
        self.repo.commit("feat: ship a new feature elsewhere")
        scope = [a for d in self.repo.deps("scope", "contract") for a in ("--include-path", f"{d}/**")]
        pins = shlex.split(re.search(r"^ *pins=\((.*)\)$", release_yml(), re.M).group(1))
        cliff = [GIT_CLIFF or "git-cliff", "--config", ".git/cliff.toml", "--tag-pattern", "contract-v.*", *scope]
        self.assertEqual(run([*cliff, "--bumped-version"], self.repo.dir).stdout.strip(), "contract-v0.2.0")
        self.assertEqual(run([*cliff, *pins, "--bumped-version"], self.repo.dir).stdout.strip(), "contract-v0.1.0")

    @unittest.skipUnless(GIT_CLIFF or os.environ.get("PERCH_REQUIRE_GIT_CLIFF"), "git-cliff not on PATH")
    def test_a_registry_path_edit_is_a_release(self):
        # The registry path sits beside the hash pins but is compiled in and
        # rewritten by no deployment: editing it changes the contract's
        # bytes, so release.yml's `pins` exclusion leaves it in.
        shutil.copy(os.path.join(REPO, "cliff.toml"), os.path.join(self.repo.dir, ".git", "cliff.toml"))
        run(["git", "tag", "contract-v0.1.0"], self.repo.dir)
        self.repo.write("crates/contract/wasm/registry.path", "root-deployer G\nroot-salt s\npath a/b\n")
        self.repo.commit("fix(contract): move the registry")
        scope = [a for d in self.repo.deps("scope", "contract") for a in ("--include-path", f"{d}/**")]
        pins = shlex.split(re.search(r"^ *pins=\((.*)\)$", release_yml(), re.M).group(1))
        cliff = [GIT_CLIFF or "git-cliff", "--config", ".git/cliff.toml", "--tag-pattern", "contract-v.*", *scope]
        self.assertEqual(run([*cliff, *pins, "--bumped-version"], self.repo.dir).stdout.strip(), "contract-v0.1.1")


@unittest.skipUnless(GIT_CLIFF or os.environ.get("PERCH_REQUIRE_GIT_CLIFF"), "git-cliff not on PATH")
class ReleaseBump(unittest.TestCase):
    """scripts/release-bump.sh, as release-pr runs it for every contract."""

    SCOPE = ["--include-path", "crates/contract/**"]

    def setUp(self):
        self.repo = Repo()
        shutil.copy(os.path.join(REPO, "cliff.toml"), os.path.join(self.repo.dir, "cliff.toml"))
        run(["git", "branch", "-M", "main"], self.repo.dir)
        self.repo.write("crates/contract/src/lib.rs", "// 1\n")
        self.repo.commit("feat(contract): first release")
        run(["git", "tag", "contract-v0.1.0"], self.repo.dir)
        # The 0.2.0 release, tagged (as detect-releases tags the merge it
        # runs on) on a merge commit whose own change is outside the scope.
        self.repo.write("crates/contract/src/lib.rs", "// 2\n")
        self.repo.commit("feat(contract)!: a breaking change")
        run(["git", "checkout", "-q", "-b", "docs"], self.repo.dir)
        self.repo.write("docs/notes.md", "notes\n")
        self.repo.commit("docs: notes")
        run(["git", "checkout", "-q", "main"], self.repo.dir)
        run(["git", "merge", "-q", "--no-ff", "-m", "Merge pull request #1 from docs", "docs"], self.repo.dir)
        run(["git", "tag", "contract-v0.2.0"], self.repo.dir)
        self.changelog = os.path.join(self.repo.dir, "crates", "contract", "CHANGELOG.md")
        run([GIT_CLIFF or "git-cliff", "--config", "cliff.toml", "--tag-pattern", "contract-v.*", "-o", self.changelog], self.repo.dir)
        self.repo.commit("chore: changelog")

    def tearDown(self):
        self.repo.cleanup()

    def bump(self, cur, *extra):
        return run([RELEASE_BUMP, "contract", cur, self.changelog, *self.SCOPE, *extra], self.repo.dir)

    def test_a_tag_on_a_merge_commit_outside_the_scope_is_counted_from(self):
        self.repo.write("crates/contract/src/lib.rs", "// 3\n")
        self.repo.commit("feat(contract)!: another breaking change")
        # git-cliff left to find the tag itself never registers 0.2.0 (its
        # commit is filtered out), so it counts from 0.1.0 and proposes the
        # version already released.
        cliff = [GIT_CLIFF or "git-cliff", "--config", "cliff.toml", "--tag-pattern", "contract-v.*", *self.SCOPE]
        self.assertEqual(run([*cliff, "--bumped-version"], self.repo.dir).stdout.strip(), "contract-v0.2.0")
        self.assertEqual(self.bump("0.2.0").stdout.strip(), "0.3.0")

    def test_the_changelog_gains_one_section_and_keeps_the_rest(self):
        with open(self.changelog) as f:
            before = f.read()
        self.assertIn("## [0.2.0]", before)
        self.repo.write("crates/contract/src/lib.rs", "// 3\n")
        self.repo.commit("fix(contract): a fix")
        self.assertEqual(self.bump("0.2.0").stdout.strip(), "0.2.1")
        with open(self.changelog) as f:
            after = f.read()
        head, rest = before.split("## [0.2.0]", 1)
        self.assertTrue(after.startswith(head + "## [0.2.1]"), after)
        self.assertTrue(after.endswith("## [0.2.0]" + rest), after)
        section = after[len(head):-len("## [0.2.0]" + rest)]
        self.assertIn("A fix", section)
        self.assertNotIn("breaking change", section)
        for line in ("A breaking change", "First release"):
            self.assertEqual(after.count(line), 1, line)

    def test_nothing_in_the_scope_is_no_bump(self):
        self.repo.write("docs/more.md", "more\n")
        self.repo.commit("feat: elsewhere")
        out = self.bump("0.2.0")
        self.assertEqual(out.stdout, "")
        self.assertEqual(run(["git", "status", "--porcelain"], self.repo.dir).stdout, "")

    def test_a_git_cliff_failure_is_no_silent_no_bump(self):
        self.repo.write("crates/contract/src/lib.rs", "// 3\n")
        self.repo.commit("fix(contract): a fix")
        out = run([RELEASE_BUMP, "contract", "0.2.0", self.changelog, "--no-such-option"], self.repo.dir, check=False)
        self.assertNotEqual(out.returncode, 0)
        self.assertEqual(out.stdout, "")
        self.assertIn("--no-such-option", out.stderr)


def release_yml():
    with open(RELEASE_YML) as f:
        return f.read()


def paths_for(contract):
    """release.yml's `paths_for()` for `contract`, as repository paths."""
    yml = release_yml()
    fn = re.search(r"^ *(paths_for\(\) \{ case .*?esac; \})", yml, re.S | re.M).group(1)
    out = run(["bash", "-c", f'{fn}\npaths_for "$1"', "_", contract], REPO).stdout.split()
    return {d if "/" in d else f"crates/{d}" for d in out}


def contract_lists():
    return re.findall(r'^ *CONTRACTS="([^"]*)"', release_yml(), re.M)


class BuildInputs(unittest.TestCase):
    """release-deps.py inputs: what changed between two commits in what one
    package builds from."""

    def setUp(self):
        self.repo = Repo()
        workspace(self.repo)
        self.repo.write("rust-toolchain.toml", '[toolchain]\nchannel = "stable"\n')
        self.repo.write("crates/contract/src/lib.rs", "pub fn f() {}\n")
        self.repo.commit("feat(contract): first release")

    def tearDown(self):
        self.repo.cleanup()

    def changed(self, extra=None, **over):
        workspace(self.repo, **over)
        if extra:
            extra(self.repo)
        self.repo.commit("change")
        return self.repo.deps("inputs", "contract", "HEAD~1", "HEAD")

    def test_nothing_changed_is_no_input(self):
        self.assertEqual(self.changed(), [])

    def test_an_unlinked_crates_version_bump_is_no_input(self):
        self.assertEqual(self.changed(tool_version="0.2.0"), [])

    def test_a_lock_change_outside_the_closure_is_no_input(self):
        self.assertEqual(self.changed(toolonly="1.5.0"), [])
        self.assertEqual(self.changed(toolonly="1.5.0", devonly="2.0.0"), [])

    def test_unrelated_files_are_no_input(self):
        self.assertEqual(self.changed(extra=lambda r: r.write("crates/tool/src/main.rs", "fn main() {}\n")), [])
        self.assertEqual(self.changed(extra=lambda r: r.write("docs/a.md", "a\n")), [])

    def test_a_change_in_the_crate_is_an_input(self):
        self.assertEqual(self.changed(extra=lambda r: r.write("crates/contract/src/lib.rs", "pub fn g() {}\n")),
                         ["crates/contract/ changed"])

    def test_a_change_in_a_path_dependency_is_an_input(self):
        self.assertEqual(self.changed(extra=lambda r: r.write("crates/lib/src/lib.rs", "pub fn g() {}\n")),
                         ["crates/lib/ changed"])
        self.assertEqual(self.changed(extra=lambda r: r.write("vendor/v/src/lib.rs", "pub fn g() {}\n")),
                         ["vendor/v/ changed"])

    def test_a_linked_crates_version_bump_is_an_input(self):
        changes = self.changed(member_version="0.2.0")
        self.assertIn("crates/contract/ changed", changes)
        self.assertIn("crates/lib/ changed", changes)
        self.assertIn("Cargo.lock lib changed", changes)

    def test_a_lock_change_in_the_closure_is_an_input(self):
        self.assertEqual(self.changed(field="3.1.0"), [
            "Cargo.lock field 3.0.0 registry+https://github.com/rust-lang/crates.io-index removed",
            "Cargo.lock field 3.1.0 registry+https://github.com/rust-lang/crates.io-index added"])
        changes = self.changed(field="3.1.0", oz_rev="bbbbbbbbbbbbbbbb")
        self.assertIn("Cargo.toml [workspace.dependencies] oz changed", changes)
        self.assertTrue(any(c.startswith("Cargo.lock oz-accounts 0.7.1 git+") and c.endswith(" added") for c in changes), changes)

    def test_a_checksum_change_is_an_input(self):
        def checksum(r):
            with open(os.path.join(r.dir, "Cargo.lock")) as f:
                text = f.read()
            text = text.replace('name = "field"\nversion = "3.0.0"\n',
                                'name = "field"\nversion = "3.0.0"\nchecksum = "' + "c" * 64 + '"\n')
            with open(os.path.join(r.dir, "Cargo.lock"), "w") as f:
                f.write(text)
        self.assertEqual(self.changed(extra=checksum),
                         ["Cargo.lock field 3.0.0 registry+https://github.com/rust-lang/crates.io-index changed"])

    def test_the_build_settings_are_inputs(self):
        self.assertEqual(self.changed(opt_level="s"), ["Cargo.toml [profile] changed"])
        self.assertEqual(self.changed(opt_level="s", sdk_features='"alloc"'), ["Cargo.toml [workspace.dependencies] sdk changed"])
        settled = dict(opt_level="s", sdk_features='"alloc"')
        self.assertEqual(self.changed(extra=lambda r: r.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.90"\n'), **settled),
                         ["rust-toolchain.toml changed"])
        self.assertEqual(self.changed(extra=lambda r: r.write(".cargo/config.toml", "[build]\n"), **settled),
                         [".cargo/config.toml changed"])

    def test_a_file_included_from_outside_the_closure_is_an_input(self):
        self.repo.write("crates/contract/src/lib.rs", 'const K: &[u8] = include_bytes!("../../../circuits/k.bin");\n')
        self.repo.write("circuits/k.bin", "one\n")
        self.repo.commit("include")
        self.assertEqual(self.changed(extra=lambda r: r.write("circuits/k.bin", "two\n")), ["circuits/k.bin changed"])
        self.assertEqual(self.changed(extra=lambda r: r.write("circuits/other.bin", "x\n")), [])


class ReleaseScope(unittest.TestCase):
    """The workflow's scopes against this repository's own workspace."""

    def test_both_contract_lists_agree(self):
        lists = contract_lists()
        self.assertEqual(len(lists), 2)
        self.assertEqual(lists[0].split(), lists[1].split())

    def test_every_crate_a_contract_links_is_in_its_scope(self):
        for contract in contract_lists()[0].split():
            linked = set(run(["python3", RELEASE_DEPS, "scope", contract], REPO).stdout.split())
            missing = linked - paths_for(contract)
            self.assertFalse(missing, f"{contract} links {sorted(missing)}, outside its paths_for() scope")

    def test_every_contract_links_the_sdk(self):
        # The lockfile walk reaches the real dependency graph.
        for contract in contract_lists()[0].split():
            tree = run(["python3", "-c", f"""
import importlib.util, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("rd", {RELEASE_DEPS!r})
rd = importlib.util.module_from_spec(spec); spec.loader.exec_module(rd)
_, ext, _ = rd.Tree("HEAD").closure({contract!r})
print(" ".join(sorted({{n for n, _, _ in ext}})))
"""], REPO).stdout.split()
            self.assertIn("soroban-sdk", tree, contract)


class DeploymentState(unittest.TestCase):
    """Deployed bytes become stale when any contract's release scope changes."""

    def setUp(self):
        self.repo = Repo()
        with open(DEPLOYMENT_STATE) as f:
            self.repo.write("scripts/deployment-state.sh", f.read())
        self.repo.commit("source")
        self.manifest = os.path.join(self.repo.dir, "deployment.json")

    def tearDown(self):
        self.repo.cleanup()

    def record_deployment(self):
        commit = run(["git", "rev-parse", "HEAD"], self.repo.dir).stdout.strip()
        self.repo.write("deployment.json", json.dumps({"source": {"commit": commit}}))

    def state(self, *args):
        return run(["bash", "scripts/deployment-state.sh", *args, self.manifest], self.repo.dir).stdout.strip()

    def test_each_contract_release_scope_invalidates_deployed_bytes(self):
        scopes = set().union(*(paths_for(c) for c in contract_lists()[0].split()))
        for scope in sorted(scopes):
            with self.subTest(scope=scope):
                self.record_deployment()
                self.repo.write(f"{scope}/src/lib.rs", "// contract source changed\n")
                self.repo.commit(f"change {scope}")
                self.assertEqual(self.state(), "stale")
                self.assertEqual(self.state("--changed"), scope)

    def test_unrelated_documentation_keeps_deployed_bytes_current(self):
        self.record_deployment()
        self.repo.write("docs/example.md", "Documentation only.\n")
        self.repo.commit("docs")
        self.assertEqual(self.state(), "current")
        self.assertEqual(self.state("--changed"), "")


def npm_lists():
    return re.findall(r'^ *NPM_PACKAGES="([^"]*)"', release_yml(), re.M)


def npm_paths_for(pkg, cwd=REPO):
    """scripts/npm-release.sh's scope for `pkg`, as the git-cliff
    --include-path arguments its `bump` builds from it in `cwd`."""
    paths = run([NPM_RELEASE, "paths", pkg], cwd).stdout.split()
    return paths, [a for d in paths for a in ("--include-path", f"{d}/**" if os.path.isdir(os.path.join(cwd, d)) else d)]


class NpmScope(unittest.TestCase):
    """The workflow's npm package lists against packages/."""

    def test_every_list_names_every_package(self):
        # detect-releases, release-pr, and npm-recovery-plan.
        lists = npm_lists()
        self.assertEqual(len(lists), 3)
        on_disk = sorted(os.listdir(os.path.join(REPO, "packages")))
        for listed in lists:
            self.assertEqual(sorted(listed.split()), on_disk)

    def test_every_package_installs_from_the_registry(self):
        for pkg in npm_lists()[0].split():
            with open(os.path.join(REPO, "packages", pkg, "package.json")) as f:
                manifest = json.load(f)
            self.assertTrue(manifest["name"].startswith("@stellar-registry/"), pkg)
            self.assertEqual(manifest.get("publishConfig", {}).get("access"), "public", pkg)
            self.assertEqual(manifest["repository"]["url"], "https://github.com/stellar-registry/perch", pkg)
            self.assertEqual(manifest["repository"]["directory"], f"packages/{pkg}", pkg)
            for field in ("dependencies", "peerDependencies", "optionalDependencies"):
                for dep, spec in manifest.get(field, {}).items():
                    self.assertFalse(
                        re.match(r"(file|link|workspace|git\+?\w*):|\.{0,2}/", spec),
                        f"{pkg} {field} {dep}@{spec} does not resolve from the registry",
                    )


    def test_every_package_is_scoped_to_what_it_ships(self):
        # A package that copies repository files at build time
        # (packages/<pkg>/sources.json) re-releases when one of them changes.
        for pkg in npm_lists()[0].split():
            want = {f"packages/{pkg}"}
            sources = os.path.join(REPO, "packages", pkg, "sources.json")
            if os.path.exists(sources):
                with open(sources) as f:
                    want |= set(json.load(f).values())
            paths, _ = npm_paths_for(pkg)
            self.assertEqual(sorted(paths), sorted(want), pkg)
            for d in paths:
                self.assertTrue(os.path.exists(os.path.join(REPO, d)), f"{pkg} scope names missing {d}")

    @unittest.skipUnless(GIT_CLIFF or os.environ.get("PERCH_REQUIRE_GIT_CLIFF"), "git-cliff not on PATH")
    def test_git_cliff_bumps_a_package_when_a_file_it_ships_changes(self):
        repo = Repo()
        self.addCleanup(repo.cleanup)
        shutil.copy(os.path.join(REPO, "cliff.toml"), os.path.join(repo.dir, ".git", "cliff.toml"))
        repo.write("packages/perch-artifacts/package.json", "{}")
        repo.write("deployments/testnet.json", "{}")
        repo.write("testdata/rule-hashes.json", "{}")
        repo.write("testdata/other.json", "{}")
        repo.commit("feat: initial")
        run(["git", "tag", "perch-artifacts-v0.1.0"], repo.dir)
        _, inc = npm_paths_for("perch-artifacts", repo.dir)
        cliff = [GIT_CLIFF or "git-cliff", "--config", ".git/cliff.toml", "--tag-pattern", "perch-artifacts-v.*", *inc, "--bumped-version"]
        repo.write("testdata/other.json", '{"a": 1}')
        repo.commit("fix: a vector the package does not ship")
        self.assertEqual(run(cliff, repo.dir).stdout.strip(), "perch-artifacts-v0.1.0")
        repo.write("testdata/rule-hashes.json", '{"a": 1}')
        repo.commit("fix: a shipped vector")
        self.assertEqual(run(cliff, repo.dir).stdout.strip(), "perch-artifacts-v0.1.1")
        repo.write("deployments/testnet.json", '{"a": 1}')
        repo.commit("feat: redeploy")
        self.assertEqual(run(cliff, repo.dir).stdout.strip(), "perch-artifacts-v0.2.0")


def workflow_jobs(text):
    """A workflow's jobs, as {name: the job's YAML text}."""
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([A-Za-z0-9_-]+):\n", body, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def release_jobs():
    """release.yml's jobs, as {name: the job's YAML text}."""
    return workflow_jobs(release_yml())


def release_mainnet_yml():
    with open(RELEASE_MAINNET_YML) as f:
        return f.read()


def signing_jobs():
    """Every job of both release workflows, keyed "<file>:<job>"."""
    jobs = {f"release.yml:{n}": j for n, j in release_jobs().items()}
    jobs.update({f"release-mainnet.yml:{n}": j for n, j in workflow_jobs(release_mainnet_yml()).items()})
    return jobs


SEED = "secrets.CI_PUBLISH_SECRET_KEY"
MAINNET_SEED = "secrets.CI_PUBLISH_MAINNET_SECRET_KEY"
SEEDS = (SEED, MAINNET_SEED)
# What compiles or runs a dependency's code: a job holding a signing
# credential must do none of it.
BUILDS = ("cargo ", "rust-toolchain", "npm ci", "npm install", "npm test", "npm run",
          "--build-only", 'scaffold: "true"', "verify-deployment.sh", "bindings-contracts.sh")


def holds_seed(job):
    return any(seed in job for seed in SEEDS)


class ReleaseKeys(unittest.TestCase):
    """Where release.yml's signing credentials can be read."""

    def test_no_job_reads_an_npm_token(self):
        for text in (release_yml(), release_mainnet_yml()):
            self.assertNotIn("NPM_TOKEN", text)
            self.assertNotIn("NODE_AUTH_TOKEN", text)

    def test_every_job_holding_the_seed_is_in_an_environment(self):
        holders = {n: j for n, j in signing_jobs().items() if holds_seed(j)}
        self.assertTrue(holders)
        for name, job in holders.items():
            with self.subTest(job=name):
                # A job's own `environment:`, or the reusable publish's input.
                self.assertRegex(job, r"(?m)^ {4,6}environment: \S")

    def test_no_job_holding_the_seed_builds(self):
        for name, job in signing_jobs().items():
            if not holds_seed(job):
                continue
            for marker in BUILDS:
                with self.subTest(job=name, marker=marker):
                    self.assertNotIn(marker, job)

    def test_the_seed_never_reaches_argv(self):
        for name, job in signing_jobs().items():
            for line in job.splitlines():
                for seed in SEEDS:
                    if seed in line:
                        with self.subTest(job=name, line=line.strip()):
                            # Only as a step env value or a reusable-workflow secret.
                            self.assertRegex(line.strip(), r"^(STELLAR_ACCOUNT|STELLAR_SIGN_WITH_KEY|signing_key): \$\{\{ " + re.escape(seed) + r" \}\}$")

    def test_no_credentialed_job_unpacks_an_artifact_over_tracked_files(self):
        # An artifact from a job that compiled can carry any path a build
        # script wrote, so a job holding a secret or a write token downloads
        # it outside the checkout and copies only the files it expects.
        tracked = run(["git", "ls-files"], REPO).stdout.splitlines()
        checked = 0
        for name, job in signing_jobs().items():
            if "secrets." not in job and not re.search(r"(?m)^ +(id-token|contents): write", job):
                continue
            # Without a checkout the workspace holds no tracked file.
            if "actions/checkout" not in job:
                continue
            for step in re.findall(r"(?m)^ +- uses: actions/download-artifact@.*\n((?: {8,}\S.*\n)*)", job):
                checked += 1
                m = re.search(r"(?m)^ +path: (.*)$", step)
                path = m.group(1).strip() if m else "."
                with self.subTest(job=name, path=path):
                    if path.startswith("${{ runner.temp }}"):
                        continue
                    path = os.path.normpath(path)
                    self.assertFalse(path == "." or any(f == path or f.startswith(path + "/") for f in tracked))
        self.assertGreaterEqual(checked, 3)

    def test_no_job_minting_a_token_runs_repository_code(self):
        # An OIDC token signs npm provenance and the stack's attestations,
        # which mainnet trusts: the job that can request one runs nothing
        # from the repository or its dependencies.
        minting = {n: j for n, j in signing_jobs().items()
                   if "id-token: write" in j and not re.search(r"(?m)^    uses: ", j)}
        self.assertEqual(set(minting), {"release.yml:npm-publish", "release.yml:deploy-stack-attest"})
        for name, job in minting.items():
            for marker in ("actions/checkout", "uses: ./", "scripts/", *BUILDS):
                with self.subTest(job=name, marker=marker):
                    self.assertNotIn(marker, job)
        jobs = release_jobs()
        self.assertIn("actions/attest-build-provenance", jobs["deploy-stack-attest"])
        self.assertNotIn("id-token", jobs["deploy-stack-record"])
        self.assertNotIn("attestations", jobs["deploy-stack-record"])
        self.assertIn("deploy-stack-attest", re.search(r"(?m)^    needs: (.*)$", jobs["deploy-stack-record"]).group(1))

    def test_npm_publish_only_publishes_a_packed_tarball(self):
        jobs = release_jobs()
        minting = {n: j for n, j in jobs.items() if "id-token: write" in j and "npm publish" in j}
        self.assertEqual(list(minting), ["npm-publish"])
        job = minting["npm-publish"]
        self.assertRegex(job, r"(?m)^    environment: npm$")
        self.assertIn("--ignore-scripts", job)
        self.assertNotIn("actions/checkout", job)
        for marker in BUILDS:
            with self.subTest(marker=marker):
                self.assertNotIn(marker, job)
        self.assertNotIn("id-token", jobs["npm-pack"])
        # A tarball publish records no gitHead of its own, and the Nido
        # dispatch plan requires one naming the release commit.
        self.assertIn('npm pkg set gitHead="$(git rev-parse HEAD)"', jobs["npm-pack"])


NPM = shutil.which("npm")


def deploy_pr_add_paths():
    """The paths release.yml's deploy-stack commits into its deploy PR."""
    block = re.search(r"^ *- name: Open the deploy\(testnet\) manifest PR\n(.*?)^ *body:", release_yml(), re.S | re.M).group(1)
    return re.search(r"add-paths: \|\n((?: +\S+\n)+)", block).group(1).split()


def mainnet_deploy_pr_add_paths():
    """The paths release-mainnet.yml commits into its deploy(mainnet) PR."""
    block = re.search(r"^ *- name: Open the deploy\(mainnet\) manifest PR\n(.*?)^ *body:", release_mainnet_yml(), re.S | re.M).group(1)
    return re.search(r"add-paths: \|\n((?: +\S+\n)+)", block).group(1).split()


@unittest.skipUnless(GIT_CLIFF or os.environ.get("PERCH_REQUIRE_GIT_CLIFF"), "git-cliff not on PATH")
@unittest.skipUnless(NPM or os.environ.get("PERCH_REQUIRE_GIT_CLIFF"), "npm not on PATH")
class NpmBump(unittest.TestCase):
    """scripts/npm-release.sh bump, as release-pr runs it for every package
    and deploy-stack runs it for perch-artifacts over its deploy commit."""

    def setUp(self):
        self.repo = Repo()
        shutil.copy(os.path.join(REPO, "cliff.toml"), os.path.join(self.repo.dir, "cliff.toml"))
        self.repo.write("packages/perch-artifacts/package.json", json.dumps(
            {"name": "@stellar-registry/perch-artifacts", "version": "0.1.0"}, indent=2) + "\n")
        self.repo.write("packages/perch-artifacts/package-lock.json", json.dumps({
            "name": "@stellar-registry/perch-artifacts", "version": "0.1.0", "lockfileVersion": 3,
            "packages": {"": {"name": "@stellar-registry/perch-artifacts", "version": "0.1.0"}},
        }, indent=2) + "\n")
        self.repo.write("deployments/testnet.json", '{"a": 1}\n')
        self.repo.write("crates/perch-account/wasm/dep.sha256", "aa\n")
        self.repo.commit("feat(perch-artifacts): first release")

    def tearDown(self):
        self.repo.cleanup()

    def bump(self):
        return run([NPM_RELEASE, "bump", "perch-artifacts"], self.repo.dir).stdout.strip()

    def version(self, name):
        with open(os.path.join(self.repo.dir, "packages", "perch-artifacts", name)) as f:
            return json.load(f)["version"]

    def test_an_untagged_package_is_not_bumped(self):
        self.assertEqual(self.bump(), "")

    def test_a_deploy_commit_bumps_perch_artifacts(self):
        # deploy-stack's step: commit the new record, bump, uncommit.
        run(["git", "tag", "perch-artifacts-v0.1.0"], self.repo.dir)
        self.assertEqual(self.bump(), "")
        self.repo.write("deployments/testnet.json", '{"a": 2}\n')
        self.repo.commit("deploy(testnet): recovery stack @ " + "ab" * 20)
        self.assertEqual(self.bump(), "0.1.0 0.1.1")
        self.assertEqual(self.version("package.json"), "0.1.1")
        self.assertEqual(self.version("package-lock.json"), "0.1.1")
        with open(os.path.join(self.repo.dir, "packages", "perch-artifacts", "CHANGELOG.md")) as f:
            changelog = f.read()
        self.assertIn("## [0.1.1]", changelog)
        self.assertIn("*(testnet)* Recovery stack @ " + "ab" * 20, changelog)
        # Every file the bump writes rides in the deploy PR's one commit.
        changed = run(["git", "status", "--porcelain", "--untracked-files=all"], self.repo.dir).stdout.split()[1::2]
        for path in changed:
            self.assertTrue(any(path == p or path.startswith(p + "/") for p in deploy_pr_add_paths()), path)
        # The bumped version is current: no further bump until a later change.
        self.repo.commit("chore: take the bump")
        self.assertEqual(self.bump(), "")

    def test_a_mainnet_deploy_record_bumps_perch_artifacts(self):
        # release-mainnet.yml's record step: the same bump, through
        # scripts/deploy-record-bump.sh, leaving only uncommitted files the
        # deploy(mainnet) PR commits.
        run(["git", "tag", "perch-artifacts-v0.1.0"], self.repo.dir)
        head = run(["git", "rev-parse", "HEAD"], self.repo.dir).stdout.strip()
        bump = [DEPLOY_RECORD_BUMP, "deployments/mainnet.json", "deploy(mainnet): recovery stack @ " + "cd" * 20]
        self.repo.write("deployments/mainnet.json", '{"network": "mainnet"}\n')
        self.assertEqual(run(bump, self.repo.dir).stdout.strip(), "0.1.0 0.1.1")
        self.assertEqual(run(["git", "rev-parse", "HEAD"], self.repo.dir).stdout.strip(), head)
        self.assertEqual(self.version("package.json"), "0.1.1")
        with open(os.path.join(self.repo.dir, "packages", "perch-artifacts", "CHANGELOG.md")) as f:
            self.assertIn("*(mainnet)* Recovery stack @ " + "cd" * 20, f.read())
        changed = run(["git", "status", "--porcelain", "--untracked-files=all"], self.repo.dir).stdout.split()[1::2]
        for path in changed:
            self.assertTrue(any(path == p or path.startswith(p + "/") for p in mainnet_deploy_pr_add_paths()), path)
        # An unchanged record releases nothing.
        self.repo.commit("deploy(mainnet): recovery stack")
        self.assertEqual(run(bump, self.repo.dir).stdout.strip(), "")

    def test_a_pin_only_change_is_no_release(self):
        run(["git", "tag", "perch-artifacts-v0.1.0"], self.repo.dir)
        self.repo.write("crates/perch-account/wasm/dep.sha256", "bb\n")
        self.repo.commit("deploy(testnet): recovery stack")
        self.assertEqual(self.bump(), "")

    def test_a_version_already_tagged_is_not_proposed_again(self):
        # detect-releases tagged the merged bump before release-pr ran.
        run(["git", "tag", "perch-artifacts-v0.1.0"], self.repo.dir)
        self.repo.write("deployments/testnet.json", '{"a": 2}\n')
        self.repo.commit("deploy(testnet): recovery stack")
        self.assertEqual(self.bump(), "0.1.0 0.1.1")
        self.repo.commit("chore: take the bump")
        run(["git", "tag", "perch-artifacts-v0.1.1"], self.repo.dir)
        self.assertEqual(self.bump(), "")


class Registry:
    """A local npm registry serving perch-artifacts version documents and
    tarballs, for scripts/nido-dispatch-plan.sh."""

    def __init__(self):
        self.files = {}
        files = self.files

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = files.get(self.path)
                self.send_response(200 if body is not None else 404)
                self.end_headers()
                if body is not None:
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def publish(self, version, git_head, files, provenance=True, integrity=None):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for path, data in files.items():
                info = tarfile.TarInfo(f"package/{path}")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        tgz = buf.getvalue()
        tarball = f"/@stellar-registry/perch-artifacts/-/perch-artifacts-{version}.tgz"
        dist = {
            "tarball": self.url + tarball,
            "integrity": integrity or "sha512-" + base64.b64encode(hashlib.sha512(tgz).digest()).decode(),
        }
        if provenance:
            dist["attestations"] = {"provenance": {"predicateType": "https://slsa.dev/provenance/v1"}}
        self.files[tarball] = tgz
        self.files[f"/@stellar-registry%2fperch-artifacts/{version}"] = json.dumps(
            {"version": version, "gitHead": git_head, "dist": dist}).encode()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def manifest(network, n, schema=1):
    return (json.dumps({"schema": schema, "network": network, "n": n, "source": {"commit": "cd" * 20}}, indent=2) + "\n").encode()


class NidoDispatchPlan(unittest.TestCase):
    """scripts/nido-dispatch-plan.sh: which manifests a perch-artifacts
    release announces to Nido, and the package it must find first."""

    def setUp(self):
        self.repo = Repo()
        self.registry = Registry()
        self.repo.write("deployments/testnet.json", manifest("testnet", 1).decode())
        self.repo.commit("feat: first deployment")
        self.tag("0.1.0")

    def tearDown(self):
        self.registry.close()
        self.repo.cleanup()

    def tag(self, version):
        run(["git", "tag", f"perch-artifacts-v{version}"], self.repo.dir)
        return self.head()

    def head(self):
        return run(["git", "rev-parse", "HEAD"], self.repo.dir).stdout.strip()

    def publish(self, version, **over):
        files = {}
        for path in ("deployments/testnet.json", "deployments/mainnet.json"):
            full = os.path.join(self.repo.dir, path)
            if os.path.exists(full):
                with open(full, "rb") as f:
                    files[path] = f.read()
        args = {"git_head": self.head(), "files": files, **over}
        self.registry.publish(version, **args)

    def plan(self, *args, check=True):
        env = {**os.environ, "REPOSITORY": "stellar-registry/perch", "RUN_URL": "https://example.com/run/1",
               "NPM_REGISTRY": self.registry.url, "REGISTRY_TRIES": "1"}
        out = subprocess.run([NIDO_PLAN, *args], cwd=self.repo.dir, capture_output=True, text=True, env=env)
        if check:
            self.assertEqual(out.returncode, 0, out.stderr)
            return json.loads(out.stdout)
        self.assertNotEqual(out.returncode, 0, out.stdout)
        return out.stderr

    def redeploy(self, n, version):
        self.repo.write("deployments/testnet.json", manifest("testnet", n).decode())
        self.repo.commit("deploy(testnet): recovery stack")
        return self.tag(version)

    def test_a_release_with_a_new_manifest_dispatches_its_version(self):
        sha = self.redeploy(2, "0.1.1")
        self.publish("0.1.1")
        [target] = self.plan("release", "perch-artifacts-v0.1.1")
        self.assertEqual(target["network"], "testnet")
        self.assertEqual(target["payload"], {
            "schema": 1,
            "repository": "stellar-registry/perch",
            "network": "testnet",
            "perch_sha": sha,
            "manifest_path": "deployments/testnet.json",
            "manifest_sha256": hashlib.sha256(manifest("testnet", 2)).hexdigest(),
            "source_commit": "cd" * 20,
            "run_url": "https://example.com/run/1",
            "artifacts_package": "@stellar-registry/perch-artifacts",
            "artifacts_version": "0.1.1",
        })

    def test_a_release_with_no_manifest_change_dispatches_nothing(self):
        # Without asking the registry: nothing is announced.
        self.repo.write("circuits/x.nr", "fn main() {}\n")
        self.repo.commit("fix: a circuit")
        self.tag("0.1.1")
        self.assertEqual(self.plan("release", "perch-artifacts-v0.1.1"), [])

    def test_the_first_release_dispatches_every_manifest(self):
        self.publish("0.1.0")
        self.assertEqual([t["network"] for t in self.plan("release", "perch-artifacts-v0.1.0")], ["testnet"])

    def test_only_the_networks_whose_manifest_changed(self):
        self.repo.write("deployments/mainnet.json", manifest("mainnet", 1).decode())
        self.repo.commit("deploy(mainnet): recovery stack")
        self.tag("0.2.0")
        self.publish("0.2.0")
        self.assertEqual([t["network"] for t in self.plan("release", "perch-artifacts-v0.2.0")], ["mainnet"])

    def test_resend_names_the_latest_release(self):
        self.redeploy(2, "0.1.1")
        self.publish("0.1.1")
        sha = self.redeploy(3, "0.1.2")
        self.publish("0.1.2")
        [target] = self.plan("resend", "testnet")
        self.assertEqual((target["payload"]["artifacts_version"], target["payload"]["perch_sha"]), ("0.1.2", sha))

    def test_an_unpublished_version_is_refused(self):
        self.redeploy(2, "0.1.1")
        self.assertIn("not on the registry", self.plan("release", "perch-artifacts-v0.1.1", check=False))

    def test_a_package_from_another_commit_is_refused(self):
        self.redeploy(2, "0.1.1")
        self.publish("0.1.1", git_head="ef" * 20)
        self.assertIn("was published from", self.plan("release", "perch-artifacts-v0.1.1", check=False))

    def test_a_package_without_provenance_is_refused(self):
        self.redeploy(2, "0.1.1")
        self.publish("0.1.1", provenance=False)
        self.assertIn("no provenance", self.plan("release", "perch-artifacts-v0.1.1", check=False))

    def test_a_tarball_not_matching_its_integrity_is_refused(self):
        self.redeploy(2, "0.1.1")
        self.publish("0.1.1", integrity="sha512-AAAA")
        self.assertIn("integrity", self.plan("release", "perch-artifacts-v0.1.1", check=False))

    def test_a_package_shipping_other_manifest_bytes_is_refused(self):
        self.redeploy(2, "0.1.1")
        self.publish("0.1.1", files={"deployments/testnet.json": manifest("testnet", 1)})
        self.assertIn("does not ship deployments/testnet.json", self.plan("release", "perch-artifacts-v0.1.1", check=False))

    def test_a_file_that_is_not_the_networks_manifest_is_refused(self):
        self.repo.write("deployments/testnet.json", manifest("mainnet", 2).decode())
        self.repo.commit("deploy(testnet): wrong network")
        self.tag("0.1.1")
        self.publish("0.1.1")
        self.assertIn("is not a schema-1 or schema-2 testnet manifest", self.plan("release", "perch-artifacts-v0.1.1", check=False))

    def test_a_schema_2_manifest_is_announced_and_an_unknown_schema_refused(self):
        # A lockfile keeps `network` and `source.commit` where schema 1 has
        # them; the payload's own schema is a separate version.
        self.repo.write("deployments/testnet.json", manifest("testnet", 2, schema=2).decode())
        self.repo.commit("deploy(testnet): a lockfile")
        self.tag("0.1.1")
        self.publish("0.1.1")
        [target] = self.plan("release", "perch-artifacts-v0.1.1")
        self.assertEqual((target["payload"]["schema"], target["payload"]["source_commit"]), (1, "cd" * 20))
        self.repo.write("deployments/testnet.json", manifest("testnet", 3, schema=3).decode())
        self.repo.commit("deploy(testnet): a schema nothing reads")
        self.tag("0.1.2")
        self.publish("0.1.2")
        self.assertIn("is not a schema-1 or schema-2 testnet manifest", self.plan("release", "perch-artifacts-v0.1.2", check=False))

    def test_a_network_with_a_pending_registry_migration_is_not_announced(self):
        # Its manifest records a registry the tagged source no longer
        # derives; the deploy record that completes the migration is announced.
        self.repo.write("deployments/pending-registry.json", json.dumps({"testnet": {"recorded": "C" + "O" * 55}}))
        self.repo.write("deployments/mainnet.json", manifest("mainnet", 1).decode())
        self.redeploy(2, "0.1.1")
        self.publish("0.1.1")
        self.assertEqual([t["network"] for t in self.plan("release", "perch-artifacts-v0.1.1")], ["mainnet"])
        self.assertEqual(self.plan("resend", "testnet"), [])
        self.repo.write("deployments/pending-registry.json", "{}")
        self.redeploy(3, "0.1.2")
        self.publish("0.1.2")
        self.assertEqual([t["network"] for t in self.plan("release", "perch-artifacts-v0.1.2")], ["testnet"])

    def test_only_a_perch_artifacts_tag(self):
        run(["git", "tag", "perch-contracts-v0.1.0"], self.repo.dir)
        self.assertIn("is not a perch-artifacts-v<semver> tag", self.plan("release", "perch-contracts-v0.1.0", check=False))
        self.assertIn("unknown network", self.plan("resend", "devnet", check=False))


class SourceDirty(unittest.TestCase):
    INPUTS = [
        "crates/a/src/lib.rs",
        "vendor/ultrahonk-soroban-verifier/src/lib.rs",
        "circuits/recovery/src/main.nr",
        "scripts/build.sh",
        ".cargo/config.toml",
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
    ]

    def setUp(self):
        self.repo = Repo()
        for path in self.INPUTS + ["docs/notes.md"]:
            self.repo.write(path, "original\n")
        self.repo.write(".gitignore", "target/\ncrates/a/wasm/\n")
        self.repo.commit("base")

    def tearDown(self):
        self.repo.cleanup()

    def dirty(self):
        return run([SOURCE_DIRTY, self.repo.dir], self.repo.dir).stdout.strip()

    def test_a_clean_checkout_is_clean(self):
        self.assertEqual(self.dirty(), "false")

    def test_an_edit_to_any_build_input_is_dirty(self):
        for path in self.INPUTS:
            self.repo.write(path, "edited\n")
            self.assertEqual(self.dirty(), "true", path)
            run(["git", "checkout", "--", path], self.repo.dir)
            self.assertEqual(self.dirty(), "false", path)

    def test_an_untracked_file_in_a_build_input_is_dirty(self):
        self.repo.write("vendor/ultrahonk-soroban-verifier/src/extra.rs", "new\n")
        self.assertEqual(self.dirty(), "true")

    def test_docs_and_ignored_files_are_not(self):
        self.repo.write("docs/notes.md", "edited\n")
        self.repo.write("target/stack/build.json", "{}\n")
        self.repo.write("crates/a/wasm/pin.wasm", "bytes\n")
        self.assertEqual(self.dirty(), "false")

    def test_the_committed_hash_pins_are_not(self):
        # build-stack.sh rewrites them for the build it records.
        self.repo.write("crates/b/wasm/dep.sha256", "aa\n")
        self.repo.commit("pins")
        self.repo.write("crates/b/wasm/dep.sha256", "bb\n")
        self.repo.write("crates/b/wasm/new.sha256", "cc\n")
        self.assertEqual(self.dirty(), "false")
        self.repo.write("crates/b/wasm/README.md", "edited\n")
        self.assertEqual(self.dirty(), "true")

    def test_the_registry_path_is_source(self):
        # Compiled in, and no build rewrites it.
        self.repo.write("crates/b/wasm/registry.path", "root-deployer G\nroot-salt s\npath a\n")
        self.repo.commit("path")
        self.repo.write("crates/b/wasm/registry.path", "root-deployer G\nroot-salt s\npath b\n")
        self.assertEqual(self.dirty(), "true")


class CheckPins(unittest.TestCase):
    TESTNET = "Test SDF Network ; September 2015"
    MANIFEST = {
        "network": "testnet",
        "network_passphrase": TESTNET,
        "registry": {"id": "CREG"},
        "contracts": {"dep": {"sha256": "aa"}, "acct": {"sha256": "bb"}},
    }
    PATH = "root-deployer GROOT\nroot-salt s\npath perch/constructorless\n"

    def setUp(self):
        self.repo = Repo()
        self.repo.write("deployments/testnet.json", json.dumps(self.MANIFEST))
        self.repo.write("crates/a/wasm/registry.path", self.PATH)
        self.repo.write("crates/a/wasm/dep.sha256", "aa\n")
        self.repo.write("crates/b/wasm/registry.path", self.PATH)
        self.repo.write("crates/b/wasm/acct.sha256", "bb\n")
        os.makedirs(os.path.join(self.repo.dir, "scripts"))
        for script in (CHECK_PINS, MANIFEST_REGISTRY):
            shutil.copy(script, os.path.join(self.repo.dir, "scripts"))
        # Stands in for `perch-derive-id registry <passphrase>`, the account's
        # own derivation: prints the registry in `derived` for the testnet
        # passphrase, a different one for any other.
        self.repo.write("derive-id", textwrap.dedent(f"""\
            #!/bin/sh
            [ "$1" = registry ] || exit 2
            if [ "$2" = "{self.TESTNET}" ]; then cat "$(dirname "$0")/derived"; else echo COTHERNET; fi
            """))
        os.chmod(os.path.join(self.repo.dir, "derive-id"), 0o755)
        self.derives("CREG")

    def tearDown(self):
        self.repo.cleanup()

    def derives(self, registry):
        self.repo.write("derived", registry + "\n")

    def pending(self, recorded, derived):
        self.repo.write("deployments/pending-registry.json", json.dumps(
            {"testnet": {"recorded": recorded, "derived": derived, "reason": "r"}}))

    def check(self):
        env = dict(os.environ, PERCH_DERIVE_ID=os.path.join(self.repo.dir, "derive-id"))
        env.pop("GITHUB_ACTIONS", None)
        return subprocess.run(["scripts/check-pins.sh"], cwd=self.repo.dir, env=env,
                              capture_output=True, text=True)

    def test_pins_matching_the_manifest_pass(self):
        out = self.check()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("3 pins match testnet.json", out.stderr)
        self.assertNotIn("pending", out.stderr)

    def test_a_drifted_hash_fails(self):
        self.repo.write("crates/b/wasm/acct.sha256", "cc\n")
        out = self.check()
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("crates/b/wasm/acct.sha256 is 'cc'", out.stderr)

    def test_a_registry_the_path_does_not_derive_fails(self):
        self.derives("CNEW")
        out = self.check()
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("records registry CREG, this source derives CNEW", out.stderr)

    def test_a_declared_migration_passes_and_says_so(self):
        self.derives("CNEW")
        self.pending("CREG", "CNEW")
        out = self.check()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("pending registry migration: testnet.json records CREG, the registry path derives CNEW",
                      out.stderr)
        # The hashes are still checked.
        self.repo.write("crates/b/wasm/acct.sha256", "cc\n")
        self.assertNotEqual(self.check().returncode, 0)

    def test_a_declaration_for_another_pair_fails(self):
        self.derives("CNEW")
        for recorded, derived in (("COLD", "CNEW"), ("CREG", "COTHER")):
            self.pending(recorded, derived)
            self.assertNotEqual(self.check().returncode, 0, (recorded, derived))

    def test_a_declaration_the_manifest_caught_up_with_fails(self):
        self.pending("COLD", "CREG")
        out = self.check()
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("delete the testnet entry from deployments/pending-registry.json", out.stderr)

    def test_a_deploy_into_the_derived_registry_settles_the_migration(self):
        # The deploy record's step: the manifest now records the derived
        # registry, so --settle deletes the entry instead of failing.
        self.pending("COLD", "CREG")
        env = dict(os.environ, PERCH_DERIVE_ID=os.path.join(self.repo.dir, "derive-id"))
        out = subprocess.run(["scripts/manifest-registry.sh", "--settle"], cwd=self.repo.dir, env=env,
                             capture_output=True, text=True)
        self.assertEqual((out.returncode, out.stdout), (0, "current CREG\n"), out.stderr)
        with open(os.path.join(self.repo.dir, "deployments", "pending-registry.json")) as f:
            self.assertEqual(json.load(f), {})
        self.assertEqual(self.check().returncode, 0)

    def test_settling_never_accepts_an_undeclared_mismatch(self):
        self.derives("CNEW")
        env = dict(os.environ, PERCH_DERIVE_ID=os.path.join(self.repo.dir, "derive-id"))
        out = subprocess.run(["scripts/manifest-registry.sh", "--settle"], cwd=self.repo.dir, env=env,
                             capture_output=True, text=True)
        self.assertNotEqual(out.returncode, 0)

    def test_differing_registry_paths_fail(self):
        self.repo.write("crates/b/wasm/registry.path", self.PATH.replace("perch/", "other/"))
        out = self.check()
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("registry.path differs", out.stderr)

    def test_a_pin_the_manifest_lacks_fails(self):
        self.repo.write("crates/a/wasm/gone.sha256", "dd\n")
        out = self.check()
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("<not in the manifest>", out.stderr)

    def test_no_pins_fails(self):
        for d in ("a", "b"):
            shutil.rmtree(os.path.join(self.repo.dir, "crates", d))
        self.assertNotEqual(self.check().returncode, 0)



MAINNET_PLAN = os.path.join(REPO, "scripts", "mainnet-plan.sh")
PUBLISH_WASM = os.path.join(REPO, "scripts", "publish-wasm.sh")
PUBLISH_FIRST_RELEASE = os.path.join(REPO, "scripts", "publish-first-release.sh")


def mainnet_jobs():
    return workflow_jobs(release_mainnet_yml())


def code(job):
    """A job's YAML without its comment lines."""
    return "\n".join(l for l in job.splitlines() if not l.lstrip().startswith("#"))


def job_needs(job):
    m = re.search(r"(?m)^    needs: (.*)$", job)
    return re.findall(r"[A-Za-z0-9_-]+", m.group(1)) if m else []


def job_if(job):
    m = re.search(r"(?m)^    if: (?:>-\n((?:      .*\n)+)|(.*)\n)", job)
    return (m.group(1) or m.group(2)) if m else ""


def steps(job):
    return re.split(r"(?m)^      - ", job)[1:]


def env_words(job, name):
    return re.findall(r'(?m)^ *' + name + r': "([^"]*)"$', job)


class MainnetJobs(unittest.TestCase):
    """release-mainnet.yml: dispatched by hand, bound to the mainnet
    environment, and apart from release.yml's testnet and npm jobs."""

    def test_mainnet_jobs_exist(self):
        self.assertEqual(set(mainnet_jobs()), {
            "mainnet-plan", "mainnet-publish", "mainnet-publish-record",
            "mainnet-deploy-stack", "mainnet-deploy-stack-record"})

    def test_mainnet_runs_only_by_dispatch(self):
        on = re.search(r"(?ms)^on:\n(.*?)^\S", release_mainnet_yml()).group(1)
        self.assertEqual(re.findall(r"(?m)^  ([a-z_]+):", on), ["workflow_dispatch"])
        for name, job in mainnet_jobs().items():
            with self.subTest(job=name):
                self.assertIn("github.event_name == 'workflow_dispatch'", job_if(job))

    def test_release_yml_never_touches_mainnet(self):
        for name, job in release_jobs().items():
            with self.subTest(job=name):
                self.assertNotIn("mainnet", code(job).lower())
        self.assertNotIn("mainnet", release_yml().split("\njobs:\n", 1)[0].split("\non:\n", 1)[1].lower())

    def test_mainnet_jobs_never_read_a_testnet_setting(self):
        for name, job in mainnet_jobs().items():
            with self.subTest(job=name):
                body = code(job)
                self.assertNotIn(SEED, body)
                for testnet in ("environment: testnet", "network: testnet", "STELLAR_NETWORK: testnet",
                                "soroban-testnet", "Test SDF Network"):
                    self.assertNotIn(testnet, body)
                for var in re.findall(r"vars\.([A-Za-z0-9_]+)", body):
                    self.assertTrue(var.startswith("PERCH_MAINNET_"), var)

    def test_every_mainnet_setting_is_read_in_the_mainnet_environment(self):
        for name, job in mainnet_jobs().items():
            if MAINNET_SEED in job or "vars." in code(job):
                with self.subTest(job=name):
                    self.assertRegex(job, r"(?m)^    environment: mainnet$")
        for name, job in mainnet_jobs().items():
            if re.search(r"(?m)^    environment: mainnet$", job):
                with self.subTest(job=name):
                    for marker in BUILDS:
                        self.assertNotIn(marker, job)

    def test_a_dry_run_is_the_default_and_never_signs(self):
        self.assertRegex(release_mainnet_yml(), r"(?m)^      dry_run:\n(?:        .*\n)*?        default: true\n")
        signing = 0
        for name, job in mainnet_jobs().items():
            for step in steps(job):
                if "STELLAR_SIGN_WITH_KEY:" in step:
                    signing += 1
                    with self.subTest(job=name, step=step.splitlines()[0]):
                        self.assertIn("if: ${{ !inputs.dry_run }}", step)
                elif MAINNET_SEED in step:
                    with self.subTest(job=name, step=step.splitlines()[0]):
                        self.assertIn("if: inputs.dry_run", step)
                        self.assertIn("--plan", step)
        self.assertEqual(signing, 2)

    def test_the_mainnet_stack_is_never_rebuilt(self):
        # One account and factory build serves every network, so mainnet runs
        # the testnet deployment's attested bytes and compiles nothing at all:
        # the registry and every address are derived in Python.
        text = release_mainnet_yml()
        for marker in ("--build-only", "build-stack.sh", 'scaffold: "true"', "wasm32", "stellar contract build",
                       "cargo ", "rust-toolchain", "perch-derive-id"):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, code(text))
        stack = mainnet_jobs()["mainnet-deploy-stack"]
        self.assertIn("scripts/fetch-infra-wasm.sh --manifest", stack)
        self.assertIn('--source-digest "$STACK_COMMIT"', stack)

    def test_the_mainnet_key_jobs_take_no_artifact(self):
        # The stack job fetches its bytes from testnet itself and checks them,
        # so nothing another job wrote reaches the mainnet delegate.
        for name, job in mainnet_jobs().items():
            if MAINNET_SEED in job:
                with self.subTest(job=name):
                    self.assertNotIn("actions/download-artifact", job)
        self.assertEqual(job_needs(mainnet_jobs()["mainnet-deploy-stack"]), ["mainnet-plan", "mainnet-publish"])

    def test_the_mainnet_lists_are_the_testnet_ones(self):
        jobs, mainnet = release_jobs(), mainnet_jobs()
        allow = json.loads(re.search(r"ALLOW='(\[[^']*\])'", jobs["publish-plan"]).group(1))
        self.assertEqual(env_words(mainnet["mainnet-plan"], "MAINNET_ALLOW")[0].split(), allow)
        deploy_set = re.search(r'DEPLOY_SET="([^"]*)"', jobs["deploy-plan"]).group(1).split()
        self.assertEqual(env_words(mainnet["mainnet-plan"], "MAINNET_STACK")[0].split(), deploy_set)
        reuse = {r for job in [*jobs.values(), *mainnet.values()] for r in env_words(job, "REUSE")}
        self.assertEqual(len(reuse), 1, reuse)

    def test_the_testnet_stack_carries_the_released_tier_0_as_their_release_built_them(self):
        # build-stack.sh --released puts each into the testnet stack, so its
        # deployment records it, also in perch/verifiers, and mainnet fetches
        # it from there by hash. release.yml never attests those bytes as its
        # own build; mainnet checks each against its own release's
        # attestation.
        jobs, mainnet = release_jobs(), mainnet_jobs()
        released = {r for job in jobs.values() for r in env_words(job, "RELEASED")}
        self.assertEqual(len(released), 1, released)
        released = set(released.pop().split())
        allow = json.loads(re.search(r"ALLOW='(\[[^']*\])'", jobs["publish-plan"]).group(1))
        reuse = set(env_words(jobs["deploy-stack-build"], "REUSE")[0].split())
        self.assertTrue(released and released <= set(allow) - reuse, released)
        self.assertTrue(released <= set(env_words(mainnet["mainnet-deploy-stack"], "RELEASED")[0].split()))
        self.assertIn('scripts/build-stack.sh --reuse "$REUSE" --released "$RELEASED"', jobs["deploy-stack-build"])
        self.assertIn('case " $REUSE $RELEASED " in *" $pkg "*) continue ;; esac', jobs["deploy-stack-attest"])


def step_script(job, name):
    """The `run:` script of a job's step called `name`, dedented."""
    step = next(st for st in steps(job) if st.startswith("name: " + name))
    return textwrap.dedent(step.split("run: |\n", 1)[1])


def npm_package_arg():
    """npm's own spec parser (npm-package-arg, bundled with npm), as a node
    script printing the type npm gives its argument, or None without one."""
    if not (NPM and shutil.which("node")):
        return None
    root = run([NPM, "root", "-g"], REPO, check=False).stdout.strip()
    npa = os.path.join(root, "npm", "node_modules", "npm-package-arg")
    return npa if os.path.isdir(npa) else None


@unittest.skipUnless(shutil.which("jq"), "jq not on PATH")
class NpmPublish(unittest.TestCase):
    """release.yml's npm publish: the tarball reaches npm as a file, and the
    npm_publish_tag dispatch re-packs an existing tag from its commit through
    the same npm-pack/npm-publish jobs, never tagging."""

    FAKE_NPM = r"""#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
if args == ["--version"]:
    print("11.6.0")
elif args[:1] == ["publish"]:
    with open(os.environ["NPM_ARGS"], "w") as f:
        f.write("\n".join(args[1:]))
else:
    sys.exit("unexpected npm " + " ".join(args))
"""

    def publish(self, version="0.4.1", head="a" * 40):
        """Runs the publish step against a packed tarball, returning the
        arguments it passed to `npm publish`."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.makedirs(os.path.join(d, "pack"))
        os.makedirs(os.path.join(d, ".bin"))
        manifest = json.dumps({"name": "@stellar-registry/perch", "version": version, "gitHead": head}).encode()
        with tarfile.open(os.path.join(d, "pack", f"stellar-registry-perch-{version}.tgz"), "w:gz") as t:
            info = tarfile.TarInfo("package/package.json")
            info.size = len(manifest)
            t.addfile(info, io.BytesIO(manifest))
        with open(os.path.join(d, ".bin", "npm"), "w") as f:
            f.write(self.FAKE_NPM)
        os.chmod(os.path.join(d, ".bin", "npm"), 0o755)
        args = os.path.join(d, ".args")
        env = {**os.environ, "PATH": os.path.join(d, ".bin") + os.pathsep + os.environ["PATH"],
               "PACKAGE": "perch-js", "VERSION": "0.4.1", "HEAD_SHA": "a" * 40, "NPM_ARGS": args}
        script = step_script(release_jobs()["npm-publish"], "Publish the packed tarball")
        r = subprocess.run(["bash", "-c", script], cwd=d, env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(args) as f:
            return f.read().split("\n")

    def test_the_tarball_is_published_as_a_file(self):
        # npm reads `pack/<name>.tgz` as the GitHub shorthand pack/<name>
        # and tries `git ls-remote ssh://git@github.com/pack/...`: the
        # perch-js 0.4.1 release failed that way before reaching the registry.
        args = self.publish()
        self.assertEqual(args[1:], ["--provenance", "--ignore-scripts"])
        spec = args[0]
        self.assertTrue(spec.endswith("pack/stellar-registry-perch-0.4.1.tgz"), spec)
        # npm-package-arg's file-spec test.
        self.assertRegex(spec, r"^(\.{1,2}/|/|~/)")
        npa = npm_package_arg()
        if npa:
            types = run(["node", "-e", "const n = require(process.argv[1]); for (const s of process.argv.slice(2)) console.log(n(s).type)",
                         npa, spec, "pack/stellar-registry-perch-0.4.1.tgz"], REPO).stdout.split()
            self.assertEqual(types, ["file", "git"])

    def test_the_publish_still_checks_the_tarball(self):
        with self.assertRaises(AssertionError):
            self.publish(version="0.4.0")
        with self.assertRaises(AssertionError):
            self.publish(head="b" * 40)

    def test_the_dispatch_feeds_the_same_jobs(self):
        jobs = release_jobs()
        self.assertEqual(job_if(jobs["npm-recovery-plan"]).strip(),
                         "github.event_name == 'workflow_dispatch' && inputs.npm_publish_tag != ''")
        self.assertNotIn("id-token", jobs["npm-recovery-plan"])
        self.assertNotRegex(jobs["npm-recovery-plan"], r"(?m)^ +contents: write")
        for name in ("npm-pack", "npm-publish", "notify-nido"):
            with self.subTest(job=name):
                self.assertIn("npm-recovery-plan", job_needs(jobs[name]))
        for name in ("npm-pack", "npm-publish"):
            with self.subTest(job=name):
                self.assertIn("fromJSON(needs.detect-releases.outputs.npm_releases || needs.npm-recovery-plan.outputs.npm_releases)", jobs[name])
                self.assertIn("github.event.workflow_run.head_sha || needs.npm-recovery-plan.outputs.head_sha", jobs[name])
        self.assertIn("needs.detect-releases.outputs.artifacts_tag || needs.npm-recovery-plan.outputs.artifacts_tag", jobs["notify-nido"])
        # The called workflow sees the caller's event, so a dispatched release
        # must still plan from its tag rather than as a manual re-send.
        with open(os.path.join(REPO, ".github", "workflows", "nido-dispatch.yml")) as f:
            self.assertIn('if [ -z "$TAG" ]; then', f.read())

    def setUp(self):
        self.repo = Repo()
        self.addCleanup(self.repo.cleanup)
        for p, v in (("perch-js", "0.4.1"), ("perch-artifacts", "0.2.0")):
            self.repo.write(f"packages/{p}/package.json", json.dumps({"version": v}))
        self.repo.write("crates/perch-interpreter/Cargo.toml", '[package]\nversion = "0.1.5"\n')
        self.repo.commit("chore: release")
        self.script = step_script(release_jobs()["npm-recovery-plan"], "Which tag to publish")

    def tag(self, *tags):
        for t in tags:
            run(["git", "tag", t], self.repo.dir)

    def plan(self, tag, ref="refs/heads/main"):
        out = os.path.join(self.repo.dir, ".out")
        open(out, "w").close()
        sha = run(["git", "rev-parse", "HEAD"], self.repo.dir).stdout.strip()
        env = {**os.environ, "TAG": tag, "GITHUB_REF": ref, "GITHUB_SHA": sha,
               "GITHUB_OUTPUT": out, "GITHUB_STEP_SUMMARY": os.devnull}
        r = subprocess.run(["bash", "-c", self.script], cwd=self.repo.dir, env=env, capture_output=True, text=True)
        with open(out) as f:
            outputs = dict(l.split("=", 1) for l in f.read().splitlines())
        return r, outputs

    def test_an_existing_tag_on_main(self):
        self.tag("perch-js-v0.4.1")
        at = run(["git", "rev-parse", "HEAD"], self.repo.dir).stdout.strip()
        self.repo.write("docs/a.md", "a\n")
        self.repo.commit("docs: later")
        r, out = self.plan("perch-js-v0.4.1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(out["npm_releases"]), [{"package": "perch-js", "tag": "perch-js-v0.4.1", "version": "0.4.1"}])
        self.assertEqual(out["head_sha"], at)
        self.assertNotIn("artifacts_tag", out)

    def test_a_perch_artifacts_tag_notifies_nido(self):
        self.tag("perch-artifacts-v0.2.0")
        r, out = self.plan("perch-artifacts-v0.2.0")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(out["artifacts_tag"], "perch-artifacts-v0.2.0")

    def test_only_from_main(self):
        self.tag("perch-js-v0.4.1")
        r, out = self.plan("perch-js-v0.4.1", ref="refs/heads/feature")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("dispatch npm_publish_tag from main", r.stdout)
        self.assertEqual(out, {})

    def test_never_tags(self):
        r, out = self.plan("perch-js-v0.4.1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("perch-js-v0.4.1 is not tagged", r.stdout)
        self.assertEqual(out, {})
        self.assertEqual(run(["git", "tag", "-l"], self.repo.dir).stdout, "")

    def test_only_an_npm_package_tag(self):
        self.tag("perch-interpreter-v0.1.5")
        for tag in ("perch-interpreter-v0.1.5", "perch-js-v0.4.1;x", "perch-js-v0.4", "../perch-js-v0.4.1"):
            with self.subTest(tag=tag):
                r, out = self.plan(tag)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("is not <pkg>-v<semver>", r.stdout)
                self.assertEqual(out, {})

    def test_a_tag_off_main_is_refused(self):
        run(["git", "checkout", "-q", "-b", "side"], self.repo.dir)
        self.repo.write("docs/b.md", "b\n")
        self.repo.commit("docs: side")
        self.tag("perch-js-v0.4.1")
        run(["git", "checkout", "-q", "-"], self.repo.dir)
        r, out = self.plan("perch-js-v0.4.1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("which is not on main", r.stdout)

    def test_a_tag_whose_manifest_is_another_version_is_refused(self):
        self.tag("perch-js-v0.4.2")
        r, out = self.plan("perch-js-v0.4.2")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is version '0.4.1', not 0.4.2", r.stdout)


@unittest.skipUnless(shutil.which("jq"), "jq not on PATH")
class MainnetPlan(unittest.TestCase):
    """scripts/mainnet-plan.sh: which released commits a mainnet dispatch
    may publish."""

    SETS = ["--allow", "perch-interpreter", "--stack-set", "perch-account", "--reuse", "perch-doc-compiler"]

    def setUp(self):
        self.repo = Repo()
        for c in ("perch-interpreter", "perch-account", "perch-doc-compiler"):
            self.version(c, "0.1.0")
        self.path_files()
        self.repo.commit("feat: first release")
        self.released = self.head()
        for c in ("perch-interpreter", "perch-account", "perch-doc-compiler"):
            self.tag(f"{c}-v0.1.0")
        self.deployed = self.deploy_testnet(self.released)

    def tearDown(self):
        self.repo.cleanup()

    def version(self, crate, v):
        self.repo.write(f"crates/{crate}/Cargo.toml", f'[package]\nname = "{crate}"\nversion = "{v}"\n')

    def path_files(self, registry="perch/constructorless", verifiers="perch/verifiers", factory_verifiers=None):
        """The wasm/*.path files the account and the factory compile in: the
        account derives the registry and perch/verifiers, the factory only
        perch/verifiers (it has had no registry.path since perch#68)."""
        for crate, name, path in (("perch-smart-account", "registry.path", registry),
                                  ("perch-smart-account", "verifiers.path", verifiers),
                                  ("perch-account-factory", "verifiers.path", factory_verifiers or verifiers)):
            self.repo.write(f"crates/{crate}/wasm/{name}", f"root-deployer G{'A' * 55}\nroot-salt s\npath {path}\n")

    def release_stack(self, change):
        """A new account release that `change`s the tree, deployed to testnet."""
        self.version("perch-account", "0.2.0")
        change()
        self.repo.commit("feat: new account")
        self.tag("perch-account-v0.2.0")
        self.deploy_testnet(self.head())

    def tag(self, tag):
        run(["git", "tag", tag], self.repo.dir)

    def head(self):
        return run(["git", "rev-parse", "HEAD"], self.repo.dir).stdout.strip()

    def deploy_testnet(self, commit):
        self.repo.write("deployments/testnet.json", json.dumps({
            "network": "testnet", "source": {"commit": commit, "dirty": False},
            "toolchain": {"rustc": "rustc 1.99.0 (b940084d7 2026-09-28)"}}) + "\n")
        self.repo.commit("deploy(testnet): recovery stack")
        return self.head()

    def plan(self, *args, check=True):
        out = run([MAINNET_PLAN, "--main", "HEAD", *self.SETS, *args], self.repo.dir, check=False)
        if check:
            self.assertEqual(out.returncode, 0, out.stderr)
            return json.loads(out.stdout)
        self.assertNotEqual(out.returncode, 0, out.stdout)
        return out.stderr

    def test_a_released_tag_resolves_to_its_commit(self):
        self.assertEqual(self.plan("--publish", "perch-interpreter-v0.1.0"), {
            "publish": [{"package": "perch-interpreter", "tag": "perch-interpreter-v0.1.0",
                         "version": "0.1.0", "commit": self.released}],
            "stack": None})

    def test_a_tag_off_main_is_refused(self):
        run(["git", "checkout", "-q", "-b", "side"], self.repo.dir)
        self.version("perch-interpreter", "0.2.0")
        self.repo.commit("feat: unreleased")
        self.tag("perch-interpreter-v0.2.0")
        run(["git", "checkout", "-q", "-"], self.repo.dir)
        self.assertIn("is not on main", self.plan("--publish", "perch-interpreter-v0.2.0", check=False))

    def test_a_tag_not_naming_its_manifest_version_is_refused(self):
        self.tag("perch-interpreter-v0.3.0")
        self.assertIn("not 0.3.0", self.plan("--publish", "perch-interpreter-v0.3.0", check=False))

    def test_a_contract_outside_the_set_is_refused(self):
        self.assertIn("not one of", self.plan("--publish", "perch-account-v0.1.0", check=False))
        self.assertIn("not one of", self.plan("--stack", "perch-interpreter-v0.1.0", check=False))
        self.assertIn("release tag", self.plan("--publish", "perch-interpreter-v0.1", check=False))

    def test_one_version_per_contract(self):
        self.version("perch-interpreter", "0.1.1")
        self.repo.commit("fix: second release")
        self.tag("perch-interpreter-v0.1.1")
        err = self.plan("--publish", "perch-interpreter-v0.1.0,perch-interpreter-v0.1.1", check=False)
        self.assertIn("one version per run", err)

    def test_the_stack_is_its_testnet_deployment(self):
        self.assertEqual(self.plan("--stack", "perch-account-v0.1.0")["stack"], {
            "tag": "perch-account-v0.1.0", "commit": self.released,
            "testnet_manifest_commit": self.deployed})

    def test_a_stack_never_deployed_to_testnet_is_refused(self):
        self.version("perch-account", "0.2.0")
        self.repo.commit("feat: new account")
        self.tag("perch-account-v0.2.0")
        self.assertIn("deploy that stack to testnet first", self.plan("--stack", "perch-account-v0.2.0", check=False))

    def test_a_stack_with_an_unreleased_member_is_refused(self):
        self.version("perch-account", "0.2.0")
        self.version("perch-doc-compiler", "0.2.0")
        self.repo.commit("feat: new account")
        self.tag("perch-account-v0.2.0")
        self.deploy_testnet(self.head())
        self.assertIn("perch-doc-compiler 0.2.0", self.plan("--stack", "perch-account-v0.2.0", check=False))

    def test_a_factory_with_no_registry_path_is_planned(self):
        # perch#68 replaced the factory's registry.path with verifiers.path:
        # a stack released since has none, and main has none either.
        self.release_stack(lambda: None)
        self.assertFalse(os.path.exists(os.path.join(
            self.repo.dir, "crates", "perch-account-factory", "wasm", "registry.path")))
        self.assertEqual(self.plan("--stack", "perch-account-v0.2.0")["stack"]["tag"], "perch-account-v0.2.0")

    def test_a_stack_from_before_one_build_for_every_network_is_refused(self):
        self.release_stack(lambda: os.remove(os.path.join(
            self.repo.dir, "crates", "perch-smart-account", "wasm", "registry.path")))
        self.path_files()
        self.repo.commit("feat: derive the registry")
        err = self.plan("--stack", "perch-account-v0.2.0", check=False)
        self.assertIn("has no crates/perch-smart-account/wasm/registry.path", err)
        self.assertIn("not main's one build for every network", err)

    def test_a_stack_deriving_another_registry_than_main_is_refused(self):
        self.release_stack(lambda: self.path_files(registry="unverified/perch/constructorless"))
        self.path_files()
        self.repo.commit("feat: move the registry")
        self.assertIn("crates/perch-smart-account/wasm/registry.path at", self.plan("--stack", "perch-account-v0.2.0", check=False))

    def test_a_factory_pinning_another_perch_verifiers_than_main_is_refused(self):
        self.release_stack(lambda: self.path_files(factory_verifiers="other/verifiers"))
        self.path_files()
        self.repo.commit("feat: move perch/verifiers")
        err = self.plan("--stack", "perch-account-v0.2.0", check=False)
        self.assertIn("crates/perch-account-factory/wasm/verifiers.path at", err)
        self.assertIn("differs from main's", err)

    def test_a_path_file_main_no_longer_compiles_in_is_refused(self):
        # The factory's registry.path from before perch#68.
        self.release_stack(lambda: self.repo.write("crates/perch-account-factory/wasm/registry.path",
                                                   f"root-deployer G{'A' * 55}\nroot-salt s\npath perch/constructorless\n"))
        os.remove(os.path.join(self.repo.dir, "crates", "perch-account-factory", "wasm", "registry.path"))
        self.repo.commit("feat: the factory derives only perch/verifiers")
        self.assertIn("compiles in crates/perch-account-factory/wasm/registry.path, which main's build does not",
                      self.plan("--stack", "perch-account-v0.2.0", check=False))



@unittest.skipUnless(shutil.which("jq"), "jq not on PATH")
class MainnetStackAttestations(unittest.TestCase):
    """release-mainnet.yml's mainnet-deploy-stack: every wasm it deploys but
    the reused tier-0 must carry the attestation of the build that made it.
    The stack the testnet deployment built carries release.yml's, for the
    stack commit; the wasm that deployment records from their own release
    (RELEASED) carry contract-release.yml's, for their tag's source on main."""

    CONTRACT_RELEASE = "stellar-registry/actions/.github/workflows/contract-release.yml"
    RELEASE_YML = "stellar-registry/perch/.github/workflows/release.yml"
    # `gh attestation verify`, from the attestations the test records: each
    # {sha256, signer, digest, repo, ref}. It verifies a wasm when one matches
    # the signer workflow, the source ref, and the source digest if given.
    FAKE_GH = r"""#!/usr/bin/env python3
import hashlib, json, os, sys
args = sys.argv[1:]
with open(os.environ["GH_CALLS"], "a") as f:
    f.write(json.dumps(args) + "\n")
if args[:2] != ["attestation", "verify"]:
    sys.exit("unexpected gh " + " ".join(args))
wasm = args[2]
opt = {args[i]: args[i + 1] for i in range(3, len(args) - 1) if args[i].startswith("--")}
with open(wasm, "rb") as f:
    digest = hashlib.sha256(f.read()).hexdigest()
with open(os.environ["GH_ATTESTATIONS"]) as f:
    found = [a for a in json.load(f)
             if a["sha256"] == digest and a["signer"] == opt["--signer-workflow"]
             and "https://github.com/" + opt["--repo"] == a["repo"] and a["ref"] == opt["--source-ref"]
             and opt.get("--source-digest", a["digest"]) == a["digest"]]
if not found:
    sys.exit('Error: verifying with issuer "sigstore.dev"')
if opt.get("--format") == "json":
    print(json.dumps([{"verificationResult": {"signature": {"certificate": {
        "sourceRepositoryURI": a["repo"], "sourceRepositoryRef": a["ref"],
        "sourceRepositoryDigest": a["digest"]}}}} for a in found]))
"""
    FAKE_STELLAR = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if args[:3] != ["contract", "info", "meta"] or args[3] != "--wasm":
    sys.exit("unexpected stellar " + " ".join(args))
with open(os.environ["STELLAR_BINVER"]) as f:
    binver = json.load(f).get(os.path.basename(args[4]))
print("Contract meta:")
if binver:
    print(" • binver: " + binver)
"""

    def setUp(self):
        self.repo = Repo()
        self.addCleanup(self.repo.cleanup)
        d = self.repo.dir
        with open(os.path.join(d, ".git", "info", "exclude"), "w") as f:
            f.write("/target/\n/.bin/\n/.GH_*\n/.STELLAR_*\n/.gh-calls\n")
        # The release scripts the step runs, and a workspace whose `contract`
        # stands for a RELEASED package (scripts/release-deps.py inputs).
        os.makedirs(os.path.join(d, "scripts"))
        shutil.copy(RELEASE_DEPS, os.path.join(d, "scripts", "release-deps.py"))
        workspace(self.repo)
        self.repo.write("crates/contract/src/lib.rs", "pub fn f() {}\n")
        self.repo.write("crates/stack/Cargo.toml", '[package]\nname = "stack"\nversion = "0.1.0"\n')
        self.repo.commit("feat(contract): first release")
        self.released = self.head()
        run(["git", "tag", "contract-v0.1.0"], d)
        self.repo.write("docs/a.md", "a\n")
        self.repo.commit("docs: later, building nothing new")
        self.same_inputs = self.head()
        self.repo.write("crates/contract/src/lib.rs", "pub fn g() {}\n")
        self.repo.commit("feat(contract): unreleased")
        self.changed_inputs = self.head()
        self.stack_commit = self.head()
        self.bin = os.path.join(d, ".bin")
        os.makedirs(self.bin)
        for name, text in (("gh", self.FAKE_GH), ("stellar", self.FAKE_STELLAR)):
            with open(os.path.join(self.bin, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.attestations, self.binver, self.artifacts = [], {}, []
        self.artifact("stack", "0.1.0", 1)
        self.attest("stack", self.RELEASE_YML, self.stack_commit)
        self.artifact("reused", "0.3.0", 0)
        self.artifact("contract", "0.1.0", 0, binver="0.1.0")

    def head(self):
        return run(["git", "rev-parse", "HEAD"], self.repo.dir).stdout.strip()

    def artifact(self, pkg, version, tier, binver=None):
        os.makedirs(os.path.join(self.repo.dir, "target", "stack"), exist_ok=True)
        with open(os.path.join(self.repo.dir, "target", "stack", f"{pkg}.wasm"), "w") as f:
            f.write(f"wasm of {pkg}\n")
        self.artifacts.append({"package": pkg, "version": version, "tier": tier})
        if binver:
            self.binver[f"{pkg}.wasm"] = binver

    def attest(self, pkg, signer, digest, repo="https://github.com/stellar-registry/perch"):
        with open(os.path.join(self.repo.dir, "target", "stack", f"{pkg}.wasm"), "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        self.attestations.append({"sha256": sha, "signer": signer, "digest": digest,
                                  "repo": repo, "ref": "refs/heads/main"})

    def check(self, ok=True, released="contract"):
        d = self.repo.dir
        with open(os.path.join(d, "target", "stack", "build.json"), "w") as f:
            json.dump({"artifacts": self.artifacts}, f)
        state = {}
        for name, value in (("GH_ATTESTATIONS", self.attestations), ("STELLAR_BINVER", self.binver)):
            state[name] = os.path.join(d, f".{name}")
            with open(state[name], "w") as f:
                json.dump(value, f)
        calls = os.path.join(d, ".gh-calls")
        open(calls, "w").close()
        env = {**os.environ, **state, "GH_CALLS": calls,
               "PATH": self.bin + os.pathsep + os.environ["PATH"],
               "GITHUB_REPOSITORY": "stellar-registry/perch", "GITHUB_SHA": self.head(),
               "STACK_COMMIT": self.stack_commit, "REUSE": "reused", "RELEASED": released}
        script = step_script(mainnet_jobs()["mainnet-deploy-stack"], "Check each wasm carries the testnet release's attestation")
        r = subprocess.run(["bash", "-c", script], cwd=d, env=env, capture_output=True, text=True)
        (self.assertEqual if ok else self.assertNotEqual)(r.returncode, 0, r.stdout + r.stderr)
        with open(calls) as f:
            self.gh_calls = [json.loads(l) for l in f]
        return r.stdout + r.stderr

    def test_released_are_the_wasm_the_stack_did_not_build(self):
        self.assertEqual(env_words(mainnet_jobs()["mainnet-deploy-stack"], "RELEASED"),
                         ["perch-mldsa-verifier perch-constructorless-registry"])

    def test_each_wasm_is_checked_against_the_build_that_made_it(self):
        self.attest("contract", self.CONTRACT_RELEASE, self.released)
        # Checked as the stack's own build, as before RELEASED, it is refused.
        self.check(ok=False, released="")
        out = self.check()
        self.assertIn(f"contract 0.1.0: contract-v0.1.0, built at {self.released}", out)
        signers = {c[2]: c[c.index("--signer-workflow") + 1] for c in self.gh_calls}
        self.assertEqual(signers, {"target/stack/stack.wasm": self.RELEASE_YML,
                                   "target/stack/contract.wasm": self.CONTRACT_RELEASE})
        stack = next(c for c in self.gh_calls if c[2] == "target/stack/stack.wasm")
        self.assertEqual(stack[stack.index("--source-digest") + 1], self.stack_commit)

    def test_a_stack_wasm_attested_only_by_contract_release_is_refused(self):
        self.attestations = []
        self.attest("stack", self.CONTRACT_RELEASE, self.stack_commit)
        self.attest("contract", self.CONTRACT_RELEASE, self.released)
        self.check(ok=False)

    def test_a_stack_wasm_attested_for_another_commit_is_refused(self):
        self.attestations = []
        self.attest("stack", self.RELEASE_YML, self.released)
        self.attest("contract", self.CONTRACT_RELEASE, self.released)
        self.check(ok=False)

    def test_a_released_wasm_attested_only_by_release_yml_is_refused(self):
        self.attest("contract", self.RELEASE_YML, self.stack_commit)
        self.assertIn("contract: no contract-release attestation of a build of main", self.check(ok=False))

    def test_a_released_wasm_built_later_from_the_same_inputs_passes(self):
        # perch-constructorless-registry v0.1.0's only attestation is of a
        # build from a later main commit that changed none of its inputs.
        self.attest("contract", self.CONTRACT_RELEASE, self.same_inputs)
        self.assertIn(f"built at {self.same_inputs}", self.check())

    def test_a_released_wasm_built_from_other_inputs_is_refused(self):
        self.attest("contract", self.CONTRACT_RELEASE, self.changed_inputs)
        self.assertIn("no contract-release attestation", self.check(ok=False))

    def test_a_released_wasm_built_off_main_is_refused(self):
        run(["git", "checkout", "-q", "-b", "side", self.released], self.repo.dir)
        self.repo.commit("chore: off main")
        side = self.head()
        run(["git", "checkout", "-q", "-"], self.repo.dir)
        self.attest("contract", self.CONTRACT_RELEASE, side)
        self.check(ok=False)

    def test_a_released_wasm_from_another_repository_is_refused(self):
        self.attest("contract", self.CONTRACT_RELEASE, self.released, repo="https://github.com/other/perch")
        self.check(ok=False)

    def test_the_registry_code_is_released_at_its_binver(self):
        self.artifacts[-1]["version"] = None
        self.attest("contract", self.CONTRACT_RELEASE, self.released)
        self.assertIn("contract 0.1.0: contract-v0.1.0", self.check())

    def test_a_binver_that_is_not_the_recorded_version_is_refused(self):
        self.binver["contract.wasm"] = "0.2.0"
        self.attest("contract", self.CONTRACT_RELEASE, self.released)
        self.assertIn("carries binver '0.2.0', build.json records 0.1.0", self.check(ok=False))

    def test_a_released_version_with_no_tag_is_refused(self):
        self.artifacts[-1]["version"] = None
        self.binver["contract.wasm"] = "0.2.0"
        self.attest("contract", self.CONTRACT_RELEASE, self.released)
        self.assertIn("has no release tag contract-v0.2.0", self.check(ok=False))

    def test_a_reused_tier0_is_not_checked_here(self):
        self.attest("contract", self.CONTRACT_RELEASE, self.released)
        self.check()
        self.assertNotIn("target/stack/reused.wasm", [c[2] for c in self.gh_calls])


MAINNET_SETTINGS = os.path.join(REPO, "scripts", "mainnet-settings.sh")


class MainnetSettings(unittest.TestCase):
    """scripts/mainnet-settings.sh's offline checks: what it refuses before
    it reads the chain. The registry, its path, and its root are derived,
    never configured; the author is the one setting."""

    def setUp(self):
        # A `stellar` that has an identity but no chain.
        self.bin = tempfile.mkdtemp()
        with open(os.path.join(self.bin, "stellar"), "w") as f:
            f.write('#!/bin/sh\n[ "$1" = keys ]\n')
        os.chmod(os.path.join(self.bin, "stellar"), 0o755)

    def tearDown(self):
        shutil.rmtree(self.bin)

    def settings(self, script=MAINNET_SETTINGS, **over):
        env = {**os.environ, "STELLAR_RPC_URL": "http://127.0.0.1:9",
               "PATH": self.bin + os.pathsep + os.environ["PATH"],
               "STELLAR_NETWORK_PASSPHRASE": PASSPHRASES["mainnet"], "AUTHOR": "C" + "U" * 55, **over}
        out = subprocess.run([script], capture_output=True, text=True, env=env)
        self.assertNotEqual(out.returncode, 0, out.stdout)
        return out.stderr

    def test_an_unset_author_is_refused(self):
        self.assertIn("AUTHOR is empty", self.settings(AUTHOR=""))

    def test_a_testnet_passphrase_is_refused(self):
        self.assertIn("not mainnet's", self.settings(STELLAR_NETWORK_PASSPHRASE=PASSPHRASES["testnet"]))

    def test_the_registry_is_not_an_author(self):
        registry = run(["python3", DERIVE_ID, "registry", PASSPHRASES["mainnet"]], REPO).stdout.strip()
        self.assertIn("is the registry or its root", self.settings(AUTHOR=registry))

    def test_a_pending_mainnet_migration_is_refused(self):
        repo = Repo()
        self.addCleanup(repo.cleanup)
        os.makedirs(os.path.join(repo.dir, "scripts"))
        for script in (MAINNET_SETTINGS, DERIVE_ID):
            shutil.copy(script, os.path.join(repo.dir, "scripts"))
        for crate in ("perch-smart-account", "perch-account-factory"):
            repo.write(f"crates/{crate}/wasm/registry.path", REGISTRY_PATH_TEXT)
        repo.write("deployments/pending-registry.json", json.dumps({"mainnet": {"recorded": "C" + "O" * 55}}))
        err = self.settings(script=os.path.join(repo.dir, "scripts", "mainnet-settings.sh"))
        self.assertIn("declares a mainnet migration", err)

    def test_the_offline_checks_pass_before_the_chain_is_read(self):
        # The fake `stellar` reads no chain: getting that far means every
        # offline check passed.
        self.assertIn("is not a contract on mainnet", self.settings())


# A `stellar` that keeps a registry and a ledger in a JSON file and logs every
# call, for scripts/publish-wasm.sh, scripts/deploy-stack.sh and
# scripts/fetch-infra-wasm.sh. Any call that would send a transaction changes
# the state; --build-only, --send=no, and `tx` calls never do. fetch_hash,
# publish_hash and deploy_stateless use state["registries"][<id>] for a
# registry listed there, else state["published"]; a publish_hash into a
# registry in state["refuse"] fails, as an author's missing authorization
# would. get_context_rules_count and get_context_rule answer from
# state["rules"][<account>].
# deploy_stateless answers ADDR, or with FAKE_DERIVE (scripts/derive-id.py)
# the real content address. A fetch writes FAKE_CODE/<hash>.wasm when there
# is one, else an empty file.
FAKE_STELLAR = r"""#!/usr/bin/env python3
import hashlib, importlib.util, json, os, shutil, sys
args = sys.argv[1:]
state_file, log_file = os.environ["FAKE_STATE"], os.environ["FAKE_LOG"]
with open(state_file) as f:
    state = json.load(f)
with open(log_file, "a") as f:
    f.write(json.dumps(args) + "\n")
if "FAKE_NO_SIGN_KEY" in os.environ and "STELLAR_SIGN_WITH_KEY" in os.environ:
    sys.exit("a delegate key reached the stellar CLI")
def opt(name):
    return args[args.index(name) + 1]
def save():
    with open(state_file, "w") as f:
        json.dump(state, f)
def address(wasm_hash):
    if "FAKE_DERIVE" not in os.environ:
        return "C" + "A" * 55
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("derive_id", os.environ["FAKE_DERIVE"])
    derive_id = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(derive_id)
    return derive_id.deployed(opt("--id"), bytes.fromhex(wasm_hash), os.environ["STELLAR_NETWORK_PASSPHRASE"])
if args == ["--version"]:
    print("stellar 28.0.0-aha.0")
elif args[:2] == ["keys", "address"]:
    if args[2] not in state.get("keys", {}):
        sys.exit("no identity " + args[2])
    print(state["keys"][args[2]])
elif args[:3] == ["contract", "info", "meta"]:
    print(" • binver: " + state["binver"])
elif args[:2] == ["tx", "simulate"]:
    sys.stdin.read(); print("SIMULATED")
elif args[:2] == ["tx", "decode"]:
    sys.stdin.read(); print(json.dumps({"tx": {"tx": {"fee": 1234}}}))
elif args[:2] == ["contract", "fetch"]:
    h = state["deployed"].get(opt("--id")) if "--id" in args else opt("--wasm-hash")
    if h not in state["installed"]:
        sys.exit("Contract Code not found")
    code = os.path.join(os.environ.get("FAKE_CODE", ""), str(h) + ".wasm")
    if "FAKE_CODE" in os.environ and os.path.exists(code):
        shutil.copyfile(code, opt("--out-file"))
    else:
        open(opt("--out-file"), "w").close()
elif args[:3] == ["contract", "info", "hash"]:
    if opt("--id") not in state["deployed"]:
        sys.exit("no contract")
    print(state["deployed"][opt("--id")])
elif args[:2] == ["contract", "upload"]:
    if "--build-only" in args:
        print("UNSIGNED")
    else:
        h = hashlib.sha256(open(opt("--wasm"), "rb").read()).hexdigest()
        state["installed"].append(h); save(); print(h)
elif args[:2] == ["contract", "invoke"]:
    fn, fargs = args[args.index("--") + 1], args[args.index("--") + 2:]
    a = dict(zip(fargs[::2], fargs[1::2]))
    key = a.get("--wasm_name", "") + "@" + a.get("--version", "").strip('"')
    if fn in ("admin", "manager") and "--send=no" in args:
        print('"' + state[fn] + '"')
    elif "--build-only" in args:
        print("UNSIGNED")
    elif fn == "get_context_rules_count":
        print(len(state.get("rules", {}).get(opt("--id"), [])))
    elif fn == "get_context_rule":
        rules = state.get("rules", {}).get(opt("--id"), [])
        if int(a["--context_rule_id"]) >= len(rules):
            sys.exit("HostError: Error(Contract, #3000)")
        print(json.dumps(rules[int(a["--context_rule_id"])]))
    elif fn == "current_version":
        published = state.get("registries", {}).get(opt("--id"), state["published"])
        versions = [k.split("@")[1] for k in published if k.split("@")[0] == a["--wasm_name"]]
        if not versions:
            sys.exit("HostError: Error(Contract, #1)")
        print('"' + max(versions, key=lambda v: tuple(map(int, v.split(".")))) + '"')
    elif fn == "fetch_hash":
        published = state.get("registries", {}).get(opt("--id"), state["published"])
        if key not in published:
            sys.exit("HostError: Error(Contract, #2)")
        print('"' + published[key] + '"')
    elif fn == "deploy_stateless":
        published = state.get("registries", {}).get(opt("--id"), state["published"])
        addr = address(published[key])
        if "--send=no" not in args:
            state["deployed"][addr] = published[key]; save()
        print('"' + addr + '"')
    elif fn == "publish_hash" and "--send=no" not in args:
        if opt("--id") in state.get("refuse", []):
            sys.exit("HostError: Error(Auth, InvalidAction)")
        state.get("registries", {}).get(opt("--id"), state["published"])[key] = a["--wasm_hash"]; save()
    else:
        sys.exit("unexpected invoke " + fn)
else:
    sys.exit("unexpected call " + " ".join(args))
"""


def old_bash():
    """macOS's /bin/bash 3.2, or any bash before 4.4: there, under set -u,
    "${a[@]}" of an empty array is an unbound variable."""
    if not os.path.exists("/bin/bash"):
        return None
    out = run(["/bin/bash", "-c", 'echo "${BASH_VERSINFO[0]} ${BASH_VERSINFO[1]}"'], REPO, check=False)
    major, minor = map(int, out.stdout.split())
    return "/bin/bash" if (major, minor) < (4, 4) else None


OLD_BASH = old_bash()


@unittest.skipUnless(shutil.which("jq"), "jq not on PATH")
class PublishWasm(unittest.TestCase):
    """scripts/publish-wasm.sh, against a fake `stellar`: what a mainnet
    publish sends, in what order, and that a plan sends nothing."""

    REGISTRY = "C" + "R" * 55
    AUTHOR = "C" + "U" * 55
    ADDR = "C" + "A" * 55

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        bin_dir = os.path.join(self.dir, "bin")
        os.makedirs(bin_dir)
        stellar = os.path.join(bin_dir, "stellar")
        with open(stellar, "w") as f:
            f.write(FAKE_STELLAR)
        os.chmod(stellar, 0o755)
        self.wasm = os.path.join(self.dir, "c.wasm")
        with open(self.wasm, "wb") as f:
            f.write(b"\0asm\1\0\0\0perch")
        self.hash = hashlib.sha256(open(self.wasm, "rb").read()).hexdigest()
        self.state_file = os.path.join(self.dir, "state.json")
        self.log_file = os.path.join(self.dir, "log")
        self.set_state()
        self.env = {**os.environ, "PATH": bin_dir + os.pathsep + os.environ["PATH"],
                    "FAKE_STATE": self.state_file, "FAKE_LOG": self.log_file, "STELLAR_ACCOUNT": "S-delegate"}

    def tearDown(self):
        shutil.rmtree(self.dir)

    def set_state(self, published=None, installed=(), deployed=None):
        with open(self.state_file, "w") as f:
            json.dump({"published": published or {}, "installed": list(installed), "deployed": deployed or {}}, f)

    def state(self):
        with open(self.state_file) as f:
            return json.load(f)

    def calls(self):
        if not os.path.exists(self.log_file):
            return []
        with open(self.log_file) as f:
            return [json.loads(l) for l in f]

    def sent(self):
        """What the calls sent: upload, or the invoked function."""
        out = []
        for c in self.calls():
            if "--build-only" in c or "--send=no" in c:
                continue
            if c[:2] == ["contract", "upload"]:
                out.append("upload")
            elif c[:2] == ["contract", "invoke"]:
                out.append(c[c.index("--") + 1])
        return out

    def publish(self, *extra, check=True, bash=None):
        out = subprocess.run([*([bash] if bash else []), PUBLISH_WASM, "--registry", self.REGISTRY, "--author", self.AUTHOR,
                              "--name", "perch-x", "--version", "1.0.0", "--wasm", self.wasm, *extra],
                             capture_output=True, text=True, env=self.env)
        if check:
            self.assertEqual(out.returncode, 0, out.stderr)
            return json.loads(out.stdout)
        self.assertNotEqual(out.returncode, 0, out.stdout)
        return out.stderr

    def test_a_plan_sends_nothing_and_prices_each_transaction(self):
        before = self.state()
        out = self.publish("--plan")
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.state(), before)
        self.assertEqual(out["status"], "would publish")
        self.assertEqual(out["txs"], [{"op": "upload perch-x", "fee_stroops": 1234},
                                      {"op": "publish_hash perch-x 1.0.0", "fee_stroops": 1234},
                                      {"op": "deploy_stateless perch-x 1.0.0", "fee_stroops": None}])

    def test_a_plan_of_a_deployed_version_has_nothing_to_send(self):
        self.set_state({"perch-x@1.0.0": self.hash}, [self.hash], {self.ADDR: self.hash})
        out = self.publish("--plan")
        self.assertEqual((out["status"], out["txs"], out["address"]), ("already deployed", [], self.ADDR))

    def test_a_run_uploads_publishes_then_deploys(self):
        out = self.publish()
        self.assertEqual(self.sent(), ["upload", "publish_hash", "deploy_stateless"])
        self.assertEqual(self.state()["published"], {"perch-x@1.0.0": self.hash})
        self.assertEqual((out["status"], out["address"]), ("published", self.ADDR))
        publish = next(c for c in self.calls() if "publish_hash" in c)
        self.assertIn(self.AUTHOR, publish)

    @unittest.skipUnless(OLD_BASH, "no bash before 4.4 (macOS's /bin/bash 3.2)")
    def test_a_run_under_macos_bash_sends_every_transaction(self):
        out = self.publish(bash=OLD_BASH)
        self.assertEqual(self.sent(), ["upload", "publish_hash", "deploy_stateless"])
        self.assertEqual((out["status"], out["address"]), ("published", self.ADDR))

    def test_every_send_survives_an_empty_build_array(self):
        # A real run's build=() is empty: a bare "${build[@]}" aborts a bash
        # before 4.4 under set -u, which the test above runs where it can.
        with open(PUBLISH_WASM) as f:
            lines = [l for l in f if not l.lstrip().startswith("#")]
        uses = [l for l in lines if "build[@]" in l]
        self.assertGreaterEqual(len(uses), 2)
        for l in uses:
            with self.subTest(line=l.strip()):
                self.assertNotIn("build[@]", l.replace('${build[@]+"${build[@]}"}', ""))

    def test_a_different_hash_under_the_version_is_refused_before_anything_is_sent(self):
        self.set_state({"perch-x@1.0.0": "ab" * 32})
        self.assertIn("already published with hash", self.publish(check=False))
        self.assertEqual(self.sent(), [])

    def test_a_published_version_is_deployed_not_republished(self):
        self.set_state({"perch-x@1.0.0": self.hash}, [self.hash])
        out = self.publish()
        self.assertEqual(self.sent(), ["deploy_stateless"])
        self.assertEqual(out["status"], "already published")

    def test_install_only_uploads_and_publishes_nothing(self):
        out = self.publish("--install-only")
        self.assertEqual(self.sent(), ["upload"])
        self.assertEqual(self.state()["published"], {})
        self.assertEqual(out["status"], "installed")

    def test_the_summary_totals_a_plan(self):
        self.publish("--plan")
        receipts = os.path.join(self.dir, "receipts.jsonl")
        with open(receipts, "w") as f:
            f.write(subprocess.run([PUBLISH_WASM, "--registry", self.REGISTRY, "--author", self.AUTHOR,
                                    "--name", "perch-x", "--version", "1.0.0", "--wasm", self.wasm, "--plan"],
                                   capture_output=True, text=True, env=self.env, check=True).stdout)
        table = run([PUBLISH_WASM, "--summary", receipts], self.dir).stdout
        self.assertIn("| perch-x | 1.0.0 |", table)
        self.assertIn("Total simulated fee: 0.0002468 XLM", table)


# A `gh` for scripts/publish-first-release.sh: the tags, release assets,
# attestations, variables ("<name>" or "<name>@<environment>"), and
# release.yml pins FAKE_GH_STATE holds. An attestation verifies only a hash it lists, and only for its own
# signer digest, source commit, ref and workflow.
FAKE_GH = r"""#!/usr/bin/env python3
import hashlib, json, os, shutil, sys
args = sys.argv[1:]
with open(os.environ["FAKE_GH_STATE"]) as f:
    state = json.load(f)
with open(os.environ["FAKE_GH_LOG"], "a") as f:
    f.write(json.dumps(args) + "\n")
def opt(name):
    return args[args.index(name) + 1]
if args[:2] == ["variable", "get"]:
    key = args[2] + ("@" + opt("--env") if "--env" in args else "")
    if key not in state["vars"]:
        sys.exit("HTTP 403")
    print(state["vars"][key])
elif args[0] == "api" and "/contents/.github/workflows/release.yml?ref=" in args[-1]:
    ref = args[-1].split("?ref=")[1]
    print("uses: stellar-registry/actions/.github/workflows/contract-release.yml@" + state["pins"][ref] + " # v2")
elif args[0] == "api" and "/commits/" in args[1]:
    tag = args[1].split("/commits/")[1]
    if tag not in state["tags"]:
        sys.exit("HTTP 422: No commit found for SHA: " + tag)
    print(state["tags"][tag])
elif args[:2] == ["release", "download"]:
    src = os.path.join(state["assets"], args[2], opt("-p"))
    if not os.path.isfile(src):
        sys.exit("release not found")
    shutil.copy(src, opt("-D"))
elif args[:2] == ["attestation", "verify"]:
    h = hashlib.sha256(open(args[2], "rb").read()).hexdigest()
    want = state["attested"].get(h)
    if want is None or any(opt(k) != v for k, v in want.items()):
        sys.exit("verification failed")
else:
    sys.exit("unexpected gh " + " ".join(args))
"""


@unittest.skipUnless(shutil.which("jq"), "jq not on PATH")
class PublishFirstRelease(unittest.TestCase):
    """scripts/publish-first-release.sh, in a copy of the release scripts,
    against a fake `stellar` and a fake `gh`: the manager's first publish of
    an attested release, into the registry publish-plan computes, and that a
    dry run sends nothing."""

    NAME = "perch-x"
    TAG = "perch-x-v1.2.0"
    ASSET = "perch-x_v1.2.0.wasm"
    COMMIT = "c" * 40
    PIN = "d" * 40
    MANAGER = "G" + "M" * 55
    OTHER = "G" + "O" * 55
    AUTHOR = "C" + "U" * 55
    MAINNET_AUTHOR = "C" + "V" * 55
    MAINNET = ("--network", "mainnet", "--i-mean-mainnet")

    def setUp(self):
        self.repo = Repo()
        os.makedirs(os.path.join(self.repo.dir, "scripts"))
        for script in (PUBLISH_FIRST_RELEASE, PUBLISH_WASM, REGISTRY_TARGET, DERIVE_ID):
            shutil.copy(script, os.path.join(self.repo.dir, "scripts"))
        self.repo.write("crates/perch-smart-account/wasm/registry.path", REGISTRY_PATH_TEXT)
        self.repo.write(f"crates/{self.NAME}/Cargo.toml", f'[package]\nname = "{self.NAME}"\nversion = "1.2.0"\n')
        for network in ("testnet", "mainnet"):
            self.repo.write(f"deployments/{network}.json", json.dumps({"rpc_url": "http://rpc.invalid"}))
        self.repo.write(".github/workflows/release-mainnet.yml",
                        f'      MAINNET_ALLOW: "perch-a {self.NAME} perch-b"\n')
        self.repo.write(".github/workflows/release.yml", f"""\
            ALLOW='["{self.NAME}"]'
            uses: stellar-registry/actions/.github/workflows/contract-release.yml@{"e" * 40}
            """)
        self.registry = run(["python3", DERIVE_ID, "registry", PASSPHRASES["testnet"]], REPO).stdout.strip()
        self.mainnet_registry = run(["python3", DERIVE_ID, "registry", PASSPHRASES["mainnet"]], REPO).stdout.strip()
        # A pending migration's recorded registry: any other contract id.
        self.old = run(["python3", DERIVE_ID, "content", self.registry, "00" * 32, PASSPHRASES["testnet"]],
                       REPO).stdout.strip()
        self.dir = tempfile.mkdtemp()
        bin_dir = os.path.join(self.dir, "bin")
        os.makedirs(bin_dir)
        for name, text in (("stellar", FAKE_STELLAR), ("gh", FAKE_GH)):
            path = os.path.join(bin_dir, name)
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o755)
        assets = os.path.join(self.dir, "assets", self.TAG)
        os.makedirs(assets)
        with open(os.path.join(assets, self.ASSET), "wb") as f:
            f.write(b"\0asm\1\0\0\0perch-x 1.2.0")
        with open(os.path.join(assets, self.ASSET), "rb") as f:
            self.hash = hashlib.sha256(f.read()).hexdigest()
        self.address = run(["python3", DERIVE_ID, "content", self.registry, self.hash, PASSPHRASES["testnet"]],
                           REPO).stdout.strip()
        self.state_file = os.path.join(self.dir, "state.json")
        self.log_file = os.path.join(self.dir, "log")
        self.gh_state_file = os.path.join(self.dir, "gh.json")
        self.gh_log = os.path.join(self.dir, "gh.log")
        self.set_state()
        self.set_gh(attested={self.hash: self.attestation()})
        self.env = {**os.environ, "PATH": bin_dir + os.pathsep + os.environ["PATH"],
                    "FAKE_STATE": self.state_file, "FAKE_LOG": self.log_file, "FAKE_DERIVE": DERIVE_ID,
                    "FAKE_GH_STATE": self.gh_state_file, "FAKE_GH_LOG": self.gh_log,
                    "FAKE_NO_SIGN_KEY": "1", "STELLAR_SIGN_WITH_KEY": "S-delegate"}

    def tearDown(self):
        self.repo.cleanup()
        shutil.rmtree(self.dir)

    def attestation(self, **over):
        return {"--signer-workflow": "stellar-registry/actions/.github/workflows/contract-release.yml",
                "--signer-digest": self.PIN, "--source-ref": "refs/heads/main",
                "--source-digest": self.COMMIT, "-R": "stellar-registry/perch", **over}

    def set_state(self, published=None, installed=(), deployed=None, binver="1.2.0", registries=None):
        state = {"published": published or {}, "installed": list(installed), "deployed": deployed or {},
                 "manager": self.MANAGER, "binver": binver,
                 "keys": {"manager": self.MANAGER, "someone": self.OTHER}}
        if registries is not None:
            state["registries"] = registries
        with open(self.state_file, "w") as f:
            json.dump(state, f)

    def set_gh(self, attested, author=AUTHOR, mainnet_author=MAINNET_AUTHOR, tags=None):
        state = {"assets": os.path.join(self.dir, "assets"), "attested": attested,
                 "tags": {self.TAG: self.COMMIT} if tags is None else tags, "pins": {self.COMMIT: self.PIN},
                 "vars": {}}
        if author:
            state["vars"]["PERCH_AUTHOR_ADDRESS"] = author
        if mainnet_author:
            state["vars"]["PERCH_MAINNET_AUTHOR_ADDRESS@mainnet"] = mainnet_author
        with open(self.gh_state_file, "w") as f:
            json.dump(state, f)

    def state(self):
        with open(self.state_file) as f:
            return json.load(f)

    def calls(self, log=None):
        log = log or self.log_file
        if not os.path.exists(log):
            return []
        with open(log) as f:
            return [json.loads(l) for l in f]

    def sent(self):
        """What reached the chain: uploads and invoked functions, not
        simulations or built envelopes."""
        out = []
        for c in self.calls():
            if "--build-only" in c or "--send=no" in c:
                continue
            if c[:2] == ["contract", "upload"]:
                out.append("upload")
            elif c[:2] == ["contract", "invoke"]:
                out.append(c[c.index("--") + 1])
        return out

    def publish(self, *extra, source="manager", check=True):
        out = subprocess.run([os.path.join(self.repo.dir, "scripts", "publish-first-release.sh"), self.NAME,
                              "--source-account", source, *extra],
                             capture_output=True, text=True, env=self.env)
        if check:
            self.assertEqual(out.returncode, 0, out.stderr)
            return json.loads(out.stdout), out.stderr
        self.assertNotEqual(out.returncode, 0, out.stdout)
        return out.stderr

    def test_a_dry_run_verifies_the_release_and_sends_nothing(self):
        before = self.state()
        receipt, err = self.publish()
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.state(), before)
        self.assertEqual((receipt["status"], receipt["registry"], receipt["author"], receipt["sha256"]),
                         ("would publish", self.registry, self.AUTHOR, self.hash))
        self.assertEqual([t["op"] for t in receipt["txs"]],
                         ["upload perch-x", "publish_hash perch-x 1.2.0", "deploy_stateless perch-x 1.2.0"])
        self.assertIn(f"registry {self.registry}: derived from crates/*/wasm/registry.path", err)
        self.assertIn("PERMANENT", err)
        self.assertIn(self.address, err)
        self.assertIn("Total simulated fee", err)
        self.assertIn("--send", err)
        verify = next(c for c in self.calls(self.gh_log) if c[:2] == ["attestation", "verify"])
        for flag, value in self.attestation().items():
            self.assertEqual(verify[verify.index(flag) + 1], value, flag)

    def test_send_as_the_manager_publishes_at_the_content_address(self):
        receipt, err = self.publish("--send")
        self.assertEqual(self.sent(), ["upload", "publish_hash", "deploy_stateless"])
        self.assertEqual(self.state()["published"], {"perch-x@1.2.0": self.hash})
        self.assertEqual(self.state()["deployed"], {self.address: self.hash})
        self.assertEqual((receipt["status"], receipt["address"]), ("published", self.address))
        publish = next(c for c in self.calls() if "publish_hash" in c and "--build-only" not in c)
        self.assertEqual(publish[publish.index("--author") + 1], self.AUTHOR)
        self.assertEqual(publish[publish.index("--id") + 1], self.registry)
        self.assertIn(f"publish_tag={self.TAG}", err)

    def test_only_the_identity_address_is_read(self):
        self.publish("--send")
        keys = [c for c in self.calls() if c[0] == "keys"]
        self.assertEqual(keys, [["keys", "address", "manager"]])

    def test_an_unattested_release_is_refused_before_the_chain_is_read(self):
        for attested in ({}, {self.hash: self.attestation(**{"--signer-digest": "f" * 40})},
                         {self.hash: self.attestation(**{"--source-digest": "f" * 40})}):
            with self.subTest(attested=attested):
                self.set_gh(attested=attested)
                self.assertIn("refusing to publish it", self.publish("--send", check=False))
                self.assertEqual(self.calls(), [])

    def test_a_missing_tag_or_asset_is_refused(self):
        self.set_gh(attested={self.hash: self.attestation()}, tags={})
        self.assertIn(f"no tag {self.TAG}", self.publish(check=False))
        self.set_gh(attested={self.hash: self.attestation()}, tags={"perch-x-v1.3.0": self.COMMIT})
        self.assertIn("has no perch-x_v1.3.0.wasm", self.publish("--tag", "perch-x-v1.3.0", check=False))

    def test_a_tag_of_another_name_is_refused(self):
        self.assertIn("is not perch-x-v<x.y.z>", self.publish("--tag", "perch-y-v1.2.0", check=False))

    def test_the_wasm_must_carry_the_tag_version(self):
        self.set_state(binver="1.1.0")
        self.assertIn("carries binver '1.1.0'", self.publish(check=False))

    def test_a_name_the_registry_publishes_is_refused(self):
        self.set_state(published={"perch-x@0.9.0": "ab" * 32})
        self.assertIn("already published", self.publish("--send", check=False))
        self.assertEqual(self.sent(), [])

    def test_a_rerun_finishes_a_publish_that_landed(self):
        self.set_state(published={"perch-x@1.2.0": self.hash}, installed=[self.hash])
        receipt, _ = self.publish("--send")
        self.assertEqual(self.sent(), ["deploy_stateless"])
        self.assertEqual((receipt["status"], receipt["address"]), ("already published", self.address))

    def test_only_the_manager_may_send(self):
        self.assertIn("only the manager signs", self.publish("--send", source="someone", check=False))
        self.assertEqual(self.sent(), [])
        _, err = self.publish(source="someone")
        self.assertIn("--send would be refused", err)

    def test_the_author_is_the_repository_variable(self):
        self.set_gh(attested={self.hash: self.attestation()}, author=None)
        self.assertIn("PERCH_AUTHOR_ADDRESS", self.publish(check=False))

    def test_a_pending_migration_publishes_to_the_recorded_registry(self):
        self.repo.write("deployments/pending-registry.json",
                        json.dumps({"testnet": {"recorded": self.old, "derived": self.registry}}))
        self.set_state(registries={self.old: {}, self.registry: {}})
        receipt, err = self.publish("--send")
        self.assertEqual(receipt["registry"], self.old)
        self.assertIn("pending-registry.json declares a testnet migration", err)
        self.assertEqual(self.state()["registries"], {self.old: {"perch-x@1.2.0": self.hash}, self.registry: {}})
        self.assertEqual(receipt["address"],
                         run(["python3", DERIVE_ID, "content", self.old, self.hash, PASSPHRASES["testnet"]],
                             REPO).stdout.strip())

    def test_an_author_other_than_the_variable_is_refused(self):
        self.assertIn("is not stellar-registry/perch's variable PERCH_AUTHOR_ADDRESS",
                      self.publish("--author", self.MAINNET_AUTHOR, check=False))

    def test_mainnet_needs_its_confirmation(self):
        self.assertIn("also needs --i-mean-mainnet", self.publish("--network", "mainnet", check=False))
        self.assertIn("is for --network mainnet", self.publish("--i-mean-mainnet", check=False))
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.calls(self.gh_log), [])

    def test_a_mainnet_dry_run_publishes_into_the_derived_registry_as_the_mainnet_author(self):
        before = self.state()
        receipt, err = self.publish(*self.MAINNET)
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.state(), before)
        self.assertEqual((receipt["status"], receipt["registry"], receipt["author"], receipt["sha256"]),
                         ("would publish", self.mainnet_registry, self.MAINNET_AUTHOR, self.hash))
        self.assertIn("as release-mainnet.yml's mainnet-plan does", err)
        self.assertIn("STELLAR_INCLUSION_FEE=10000", err)
        self.assertIn(run(["python3", DERIVE_ID, "content", self.mainnet_registry, self.hash,
                           PASSPHRASES["mainnet"]], REPO).stdout.strip(), err)
        invoked = {c[c.index("--id") + 1] for c in self.calls() if c[:2] == ["contract", "invoke"]}
        self.assertEqual(invoked, {self.mainnet_registry})
        self.assertIn(["variable", "get", "PERCH_MAINNET_AUTHOR_ADDRESS", "-R", "stellar-registry/perch",
                       "--env", "mainnet"], self.calls(self.gh_log))
        verify = next(c for c in self.calls(self.gh_log) if c[:2] == ["attestation", "verify"])
        for flag, value in self.attestation().items():
            self.assertEqual(verify[verify.index(flag) + 1], value, flag)

    def test_mainnet_takes_only_a_contract_release_mainnet_yml_publishes(self):
        self.repo.write(".github/workflows/release-mainnet.yml", '      MAINNET_ALLOW: "perch-a perch-b"\n')
        self.assertIn("is not in release-mainnet.yml's MAINNET_ALLOW", self.publish(*self.MAINNET, check=False))
        self.assertEqual(self.calls(self.gh_log), [])

    def test_mainnet_refuses_a_pending_migration(self):
        self.repo.write("deployments/pending-registry.json",
                        json.dumps({"mainnet": {"recorded": self.registry, "derived": self.mainnet_registry}}))
        self.assertIn("declares a mainnet migration", self.publish(*self.MAINNET, check=False))
        self.assertEqual(self.sent(), [])

    def test_the_mainnet_author_is_an_argument_when_its_variable_is_unreadable(self):
        self.set_gh(attested={self.hash: self.attestation()}, mainnet_author=None)
        self.assertIn("pass its value as --author", self.publish(*self.MAINNET, check=False))
        receipt, err = self.publish(*self.MAINNET, "--author", self.MAINNET_AUTHOR)
        self.assertEqual(receipt["author"], self.MAINNET_AUTHOR)
        self.assertIn("could not read stellar-registry/perch's mainnet environment variable", err)
        self.set_gh(attested={self.hash: self.attestation()})
        self.assertIn("is not stellar-registry/perch's mainnet environment variable",
                      self.publish(*self.MAINNET, "--author", self.AUTHOR, check=False))

    def test_a_mainnet_name_already_published_is_refused(self):
        self.set_state(published={"perch-x@0.9.0": "ab" * 32})
        self.assertIn("through mainnet's release workflow", self.publish(*self.MAINNET, check=False))
        self.assertEqual(self.sent(), [])

    def test_a_mainnet_dry_run_from_another_account_warns(self):
        _, err = self.publish(*self.MAINNET, source="someone")
        self.assertIn("--send would be refused", err)
        self.assertEqual(self.sent(), [])

    def test_release_mainnet_yml_lists_mainnet_allow_on_one_line(self):
        # The script reads MAINNET_ALLOW from that line.
        with open(RELEASE_MAINNET_YML) as f:
            lines = re.findall(r'(?m)^ *MAINNET_ALLOW: *"(.*)"$', f.read())
        self.assertEqual(len(lines), 1)
        self.assertIn("perch-mldsa-verifier", lines[0].split())

    def test_release_yml_pins_the_signer_once(self):
        # The pin at a tag's commit is the attestation's signer digest.
        self.assertEqual(len(set(re.findall(r"actions/\.github/workflows/contract-release\.yml@([0-9a-f]{40})",
                                            release_yml()))), 1)


RUST_DERIVE_ID = os.environ.get("PERCH_RUST_DERIVE_ID")


def committed_manifests():
    """Every deployment manifest under deployments/, as {file name: manifest}."""
    out = {}
    for name in sorted(os.listdir(os.path.join(REPO, "deployments"))):
        with open(os.path.join(REPO, "deployments", name)) as f:
            doc = json.load(f)
        if "contracts" in doc:
            out[name] = doc
    return out


def manifests():
    """Every deployment manifest under deployments/, as {network: manifest}: a
    schema-1 one as recorded, a schema-2 one as its view, so a schema bump
    cannot quietly empty the checks that iterate them. Any other schema fails."""
    out = {}
    for name, doc in committed_manifests().items():
        if doc.get("schema") not in (1, 2):
            raise AssertionError(f"deployments/{name}: schema {doc.get('schema')!r}, which nothing reads")
        out[doc["network"]] = doc if doc["schema"] == 1 else manifest_view.view(doc)
    return out


def rederive(m):
    """m with every derived field recomputed from its hashes, as a deploy
    would record it: its schema-2 form, read back as a view."""
    lock = dict(m, schema=2, contracts={
        n: {**{k: v for k, v in c.items() if k not in ("address", "wasm")},
            **({} if "address" in c else {"deploy": "install"})}
        for n, c in m["contracts"].items()})
    if "verifiers" in m:
        lock["verifiers"] = {k: v for k, v in m["verifiers"].items() if k != "contracts"}
    return manifest_view.view(lock)


class ManifestView(unittest.TestCase):
    """scripts/manifest-view.py: the view every address reader reads (every
    address derived from its hash, perch/verifiers' entries from contracts),
    the schema-2 form it round-trips through, and the record comparison
    deploy-stack.sh refuses a silent drop with."""

    def cli(self, *args, check=True):
        out = run(["python3", MANIFEST_VIEW, *args], REPO, check=False)
        if check:
            self.assertEqual(out.returncode, 0, out.stderr)
            return out.stdout
        self.assertNotEqual(out.returncode, 0, out.stdout)
        return out.stderr

    def written(self, doc):
        fd, path = tempfile.mkstemp(suffix=".json")
        self.addCleanup(os.remove, path)
        with os.fdopen(fd, "w") as f:
            json.dump(doc, f)
        return path

    def testnet(self):
        return committed_manifests()["testnet.json"]

    def test_each_committed_manifest_is_its_view_and_round_trips_through_schema_2(self):
        committed = committed_manifests()
        self.assertGreaterEqual(len(committed), 2)
        for name, m in committed.items():
            with self.subTest(manifest=name):
                # A record that leaves out, or misstates, an entry its
                # derivation gives is not its own view.
                self.assertEqual(manifest_view.view(m), m)
                lock = manifest_view.lock(m)
                self.assertEqual(lock["schema"], 2)
                self.assertNotIn('"address"', json.dumps(lock))
                self.assertNotIn("contracts", lock.get("verifiers", {}))
                self.assertEqual(manifest_view.view(lock), m)

    def test_the_cli_prints_the_view_of_either_schema(self):
        path = os.path.join(REPO, "deployments", "testnet.json")
        self.assertEqual(json.loads(self.cli(path)), self.testnet())
        lock = manifest_view.lock(self.testnet())
        self.assertEqual(json.loads(self.cli(self.written(lock))), self.testnet())
        self.assertIn("usage", self.cli(check=False))
        self.assertIn("usage", self.cli("--lock", path, check=False))

    def test_an_installed_only_contract_has_no_address(self):
        lock = manifest_view.lock(self.testnet())
        self.assertEqual(lock["contracts"]["perch-account"]["deploy"], "install")
        self.assertNotIn("deploy", lock["contracts"]["perch-account-factory"])
        view = manifest_view.view(lock)
        self.assertNotIn("address", view["contracts"]["perch-account"])
        self.assertIn("address", view["contracts"]["perch-account-factory"])

    def test_perch_verifiers_serves_every_tier_0_verifier_the_record_carries(self):
        # A record that leaves one out (the mainnet record before its hand
        # fix) gets it in the view, so verify-deployment.sh checks it.
        m = self.testnet()
        gap = copy_doc(m)
        del gap["verifiers"]["contracts"]["perch-mldsa-verifier"]
        self.assertEqual(manifest_view.view(gap), m)
        # A verifier that is not tier 0, or a contract that is not a
        # perch-<scheme>-verifier, is not one perch/verifiers serves.
        lock = manifest_view.lock(m)
        lock["contracts"]["perch-mldsa-verifier"]["tier"] = 1
        self.assertNotIn("perch-mldsa-verifier", manifest_view.view(lock)["verifiers"]["contracts"])
        self.assertEqual(set(manifest_view.view(lock)["verifiers"]["contracts"]),
                         {"perch-ed25519-verifier", "perch-webauthn-verifier"})
        # A record from before perch/verifiers has none.
        lock.pop("verifiers")
        self.assertNotIn("verifiers", manifest_view.view(lock))

    def test_a_record_its_derivation_does_not_give_is_refused(self):
        m = self.testnet()
        other = m["registry"]["id"]

        def changed(change):
            doc = copy_doc(m)
            change(doc)
            return doc

        def lock_with(change):
            doc = manifest_view.lock(m)
            change(doc)
            return doc

        webauthn = lambda d: d["verifiers"]["contracts"]["perch-webauthn-verifier"]
        for why, doc in {
            "contracts.perch-doc-compiler.address is": changed(lambda d: d["contracts"]["perch-doc-compiler"].update(address=other)),
            "perch-webauthn-verifier.address is": changed(lambda d: webauthn(d).update(address=other)),
            "perch-webauthn-verifier.name is": changed(lambda d: webauthn(d).update(name="perch-webauthn-verifier@9.9.9")),
            "perch-webauthn-verifier.sha256 is": changed(lambda d: webauthn(d).update(sha256="ab" * 32)),
            "carries no tier-0 perch-other-verifier": changed(
                lambda d: d["verifiers"]["contracts"].update({"perch-other-verifier": webauthn(d)})),
            "only schema 1 and 2": changed(lambda d: d.update(schema=3)),
            "not a 32-byte lowercase hex hash": changed(lambda d: d["contracts"]["perch-doc-compiler"].update(sha256="AB" * 32)),
            "must not record it": lock_with(lambda d: d["verifiers"].update(contracts={})),
            "contracts.perch-account.deploy is 'deployed'": lock_with(
                lambda d: d["contracts"]["perch-account"].update(deploy="deployed")),
            "contracts.perch-account-factory.deploy is 'stateless'": lock_with(
                lambda d: d["contracts"]["perch-account-factory"].update(deploy="stateless")),
            "contracts.perch-account-factory.deploy is None": lock_with(
                lambda d: d["contracts"]["perch-account-factory"].update(deploy=None)),
            "contracts.perch-account.address: a schema-2 manifest derives it": lock_with(
                lambda d: d["contracts"]["perch-account"].update(address=other)),
            "contracts.perch-doc-compiler.address: a schema-2 manifest derives it": lock_with(
                lambda d: d["contracts"]["perch-doc-compiler"].update(address=m["contracts"]["perch-doc-compiler"]["address"])),
            "contracts.perch-doc-compiler.wasm: a schema-2 manifest derives it": lock_with(
                lambda d: d["contracts"]["perch-doc-compiler"].update(wasm="evil.wasm")),
        }.items():
            with self.subTest(why=why):
                self.assertIn(why, self.cli(self.written(doc), check=False))
                self.assertRaises(manifest_view.ManifestError, manifest_view.view, doc)

    def test_dropped_names_each_entry_the_next_record_lacks(self):
        m = self.testnet()
        without = copy_doc(m)
        del without["contracts"]["perch-mldsa-verifier"]
        del without["verifiers"]["contracts"]["perch-mldsa-verifier"]
        both = ["contracts.perch-mldsa-verifier", "verifiers.contracts.perch-mldsa-verifier"]
        self.assertEqual(manifest_view.dropped(m, without), both)
        self.assertEqual(self.cli("--dropped", self.written(m), self.written(without)).split(), both)
        self.assertEqual(manifest_view.dropped(without, m), [])
        # Across schemas: the next record compared by its view.
        self.assertEqual(manifest_view.dropped(m, manifest_view.lock(m)), [])
        self.assertEqual(manifest_view.dropped(m, manifest_view.lock(without)), both)


def copy_doc(doc):
    return json.loads(json.dumps(doc))


class DeriveId(unittest.TestCase):
    """scripts/derive-id.py, the contract-id derivation every release script
    shares: against what the deployments record, the chains the integration
    tests derive hop by hop, the account's own registry.path parser, and,
    when PERCH_RUST_DERIVE_ID names a build of crates/perch-derive-id, the
    account's own derivation on every network."""

    # The live roots and perch/constructorless under them
    # (crates/integration-tests/tests/registry_path.rs).
    CHAINS = {
        "testnet": ("CAAXJETKPYAATU4HVVQUTE2FFBULNFGZNEOC3MS635U5K3GZLAY2HI4M",
                    "CDZGU4AIND6QRCGAN72I7DCS2EKRZ76JSKYY7KKJR4CG5IR2AMFIBZTM"),
        "mainnet": ("CDU4M3LDIOUJJ5F3YXKJ4EJEP5VPRPG6N2LJ5HOQIMN7MNGL3NS3EGUY",
                    "CC236AK2RX7MUO7BV7JYDDW5KHZ3X7YYJOJKCVDC543BQBNNSUCZB7NN"),
        "futurenet": (None, "CBPWEPHLO2QDXWMWMHLOWCLRKQT24EFH7GYW6G3UOFY45RYOHS32A5JP"),
    }

    def py(self, *args, check=True):
        out = run(["python3", DERIVE_ID, *args], REPO, check=False)
        if check:
            self.assertEqual(out.returncode, 0, out.stderr)
            return out.stdout.strip()
        self.assertNotEqual(out.returncode, 0, out.stdout)
        return out.stderr

    def path_file(self, text):
        fd, path = tempfile.mkstemp()
        self.addCleanup(os.remove, path)
        with os.fdopen(fd, "w") as f:
            f.write(textwrap.dedent(text))
        return path

    def test_every_recorded_address_is_its_content_address(self):
        n = 0
        for network, m in manifests().items():
            for name, c in m["contracts"].items():
                if "address" in c:
                    n += 1
                    with self.subTest(network=network, contract=name):
                        self.assertEqual(self.py("content", m["registry"]["id"], c["sha256"], m["network_passphrase"]),
                                         c["address"])
        self.assertGreater(n, 0)

    def test_a_declared_migration_names_the_registry_the_path_derives(self):
        with open(os.path.join(REPO, "deployments", "pending-registry.json")) as f:
            pending = json.load(f)
        for network, entry in pending.items():
            with self.subTest(network=network):
                self.assertEqual(self.py("registry", manifests()[network]["network_passphrase"]), entry["derived"])

    def test_each_network_derives_its_own_chain(self):
        for network, (root, registry) in self.CHAINS.items():
            with self.subTest(network=network):
                self.assertEqual(self.py("registry", PASSPHRASES[network]), registry)
                if root:
                    self.assertEqual(self.py("root", PASSPHRASES[network]), root)
                    self.assertEqual(self.py("name", self.py("name", root, "perch", PASSPHRASES[network]),
                                             "constructorless", PASSPHRASES[network]), registry)

    def test_the_chain_lists_every_hop(self):
        for network, (root, registry) in self.CHAINS.items():
            if root:
                with self.subTest(network=network):
                    perch = self.py("name", root, "perch", PASSPHRASES[network])
                    self.assertEqual(self.py("chain", PASSPHRASES[network]).split("\n"), [root, perch, registry])

    def test_key_is_the_account_strkeys_ed25519_key(self):
        deployer = REGISTRY_PATH_TEXT.split()[1]
        key = self.py("key", deployer)
        self.assertRegex(key, "^[0-9a-f]{64}$")
        self.assertEqual(base64.b32decode(deployer)[1:33].hex(), key)
        self.assertIn("not an account strkey", self.py("key", self.CHAINS["testnet"][0], check=False))

    def test_path_names_normalize_as_the_account_does(self):
        # Lowercased, `_` read as `-`; `path /` names the root itself.
        t = PASSPHRASES["testnet"]
        root, _ = self.CHAINS["testnet"]
        base = REGISTRY_PATH_TEXT.replace("path perch/constructorless", "path {}")
        self.assertEqual(self.py("registry", t, self.path_file(base.format("/Perch/Constructor_Less/"))),
                         self.py("name", self.py("name", root, "perch", t), "constructor-less", t))
        self.assertEqual(self.py("registry", t, self.path_file(base.format("/"))), root)

    def test_a_bad_registry_path_is_refused(self):
        good = REGISTRY_PATH_TEXT
        deployer = good.split()[1]
        for why, text in {
            "unknown key `root`": good + "root x\n",
            "given twice": good + "path a\n",
            "missing `path`": "\n".join(l for l in good.splitlines() if not l.startswith("path")),
            "not a canonical": good.replace(deployer, deployer.lower()),
            "not a canonical ": good.replace(deployer, deployer[:-1] + ("A" if deployer[-1] != "A" else "B")),
            "is not a registry name": good.replace("perch/constructorless", "perch//constructorless"),
            "is not a registry name ": good.replace("perch/constructorless", "perch/con.structorless"),
        }.items():
            with self.subTest(why=why):
                self.assertIn(why.strip(), self.py("registry", PASSPHRASES["testnet"], self.path_file(text), check=False))
        self.assertIn("32-byte hex", self.py("content", self.CHAINS["testnet"][1], "ab" * 31, "x", check=False))

    @unittest.skipUnless(RUST_DERIVE_ID, "PERCH_RUST_DERIVE_ID does not name a perch-derive-id build")
    def test_the_account_derives_the_same(self):
        def rust(*args):
            return run([RUST_DERIVE_ID, *args], REPO).stdout.strip()
        deployer, salt = (l.split(None, 1)[1].strip() for l in REGISTRY_PATH_TEXT.splitlines()[:2])
        for network, passphrase in PASSPHRASES.items():
            with self.subTest(network=network):
                self.assertEqual(self.py("registry", passphrase), rust("registry", passphrase))
                verifiers_path = os.path.join(REPO, "crates", "perch-smart-account", "wasm", "verifiers.path")
                self.assertEqual(self.py("registry", passphrase, verifiers_path), rust("verifiers", passphrase))
                root = rust("name", deployer, salt, passphrase)
                self.assertEqual(self.py("root", passphrase), root)
                for name in ("perch", "constructorless", "unverified"):
                    self.assertEqual(self.py("name", root, name, passphrase), rust("name", root, name, passphrase))
                self.assertEqual(self.py("content", root, "0x" + "5a" * 32, passphrase),
                                 rust("content", root, "0x" + "5a" * 32, passphrase))
        for network, m in manifests().items():
            for name, c in m["contracts"].items():
                if "address" in c:
                    with self.subTest(network=network, contract=name):
                        self.assertEqual(rust("content", m["registry"]["id"], c["sha256"], m["network_passphrase"]),
                                         self.py("content", m["registry"]["id"], c["sha256"], m["network_passphrase"]))


class RegistryTarget(unittest.TestCase):
    """scripts/registry-target.sh: the registry a network's publishes go to,
    and whether the stack deploys, from registry.path and
    deployments/pending-registry.json."""

    OLD = "C" + "O" * 55

    def setUp(self):
        self.repo = Repo()
        os.makedirs(os.path.join(self.repo.dir, "scripts"))
        for script in (DERIVE_ID, REGISTRY_TARGET):
            shutil.copy(script, os.path.join(self.repo.dir, "scripts"))
        for crate in ("perch-smart-account", "perch-account-factory"):
            self.repo.write(f"crates/{crate}/wasm/registry.path", REGISTRY_PATH_TEXT)
        self.derived = run(["python3", DERIVE_ID, "registry", PASSPHRASES["testnet"]], REPO).stdout.strip()

    def tearDown(self):
        self.repo.cleanup()

    def pending(self, **entry):
        self.repo.write("deployments/pending-registry.json", json.dumps({"testnet": entry}))

    def target(self, check=True):
        out = run(["scripts/registry-target.sh", "testnet", PASSPHRASES["testnet"]], self.repo.dir, check=False)
        if check:
            self.assertEqual(out.returncode, 0, out.stderr)
            return dict(l.split("=", 1) for l in out.stdout.splitlines())
        self.assertNotEqual(out.returncode, 0, out.stdout)
        return out.stderr

    def test_with_no_migration_the_derived_registry(self):
        self.assertEqual(self.target(), {"registry": self.derived, "derived": self.derived, "stack": "true"})
        self.repo.write("deployments/pending-registry.json", json.dumps({"mainnet": {"recorded": self.OLD}}))
        self.assertEqual(self.target()["registry"], self.derived)

    def test_a_pending_migration_publishes_to_the_recorded_registry_and_holds_the_stack(self):
        self.pending(recorded=self.OLD, derived=self.derived, reason="r")
        self.assertEqual(self.target(), {"registry": self.OLD, "derived": self.derived, "stack": "false"})
        self.pending(recorded=self.OLD, derived=self.derived, publish_to="recorded")
        self.assertEqual(self.target()["registry"], self.OLD)

    def test_a_switched_migration_publishes_to_the_derived_registry(self):
        self.pending(recorded=self.OLD, derived=self.derived, publish_to="derived")
        self.assertEqual(self.target(), {"registry": self.derived, "derived": self.derived, "stack": "true"})

    def test_a_declaration_that_does_not_fit_this_source_is_refused(self):
        self.pending(recorded=self.OLD, derived="C" + "X" * 55)
        self.assertIn("but registry.path derives", self.target(check=False))
        self.pending(recorded="unverified/perch/constructorless", derived=self.derived)
        self.assertIn("is not a contract id", self.target(check=False))
        self.pending(recorded=self.OLD, derived=self.derived, publish_to="both")
        self.assertIn("publish_to", self.target(check=False))
        self.repo.write("deployments/pending-registry.json", "{")
        self.target(check=False)

    def test_differing_registry_paths_are_refused(self):
        self.repo.write("crates/perch-account-factory/wasm/registry.path", REGISTRY_PATH_TEXT.replace("perch/", "other/"))
        self.assertIn("registry.path differ", self.target(check=False))


class ComputedRegistries(unittest.TestCase):
    """Both release workflows compute every registry id from the
    repository. What stays configured is authority: the author accounts, the
    delegate seeds and their environments, and the stack-deploy gate."""

    def test_only_authority_is_configured(self):
        self.assertEqual(set(re.findall(r"vars\.([A-Za-z0-9_]+)", code(release_yml()))),
                         {"PERCH_AUTHOR_ADDRESS", "PERCH_DEPLOY_STACK"})
        self.assertEqual(set(re.findall(r"vars\.([A-Za-z0-9_]+)", code(release_mainnet_yml()))),
                         {"PERCH_MAINNET_AUTHOR_ADDRESS"})

    def test_testnet_publishes_go_where_registry_target_says(self):
        jobs = release_jobs()
        self.assertIn('scripts/registry-target.sh testnet "Test SDF Network ; September 2015"', jobs["publish-plan"])
        self.assertRegex(jobs["constructorless-publish"],
                         r"(?m)^      registry: \$\{\{ needs\.publish-plan\.outputs\.registry \}\}$")
        # The stack skips, not fails, while a migration is pending.
        self.assertIn('scripts/registry-target.sh testnet "Test SDF Network ; September 2015"', jobs["deploy-plan"])

    def test_the_build_hands_on_only_the_stack_bytes(self):
        # The key job computes every address itself, and the record job pins
        # from the manifest: the build's artifact is its wasm and build.json.
        jobs = release_jobs()
        upload = re.search(r"(?m)^ +- uses: actions/upload-artifact@.*\n((?: {8,}\S.*\n)*)",
                           jobs["deploy-stack-build"]).group(1)
        self.assertEqual(re.search(r"path: \|\n((?: +\S+\n)+)", upload).group(1).split(),
                         ["target/stack/*.wasm", "target/stack/build.json"])
        self.assertNotIn("deploy-stack-build", jobs["deploy-stack-record"])
        for text in (release_yml(), release_mainnet_yml()):
            self.assertNotIn("addresses.json", text)
            self.assertNotIn("perch-derive-id", code(text))

    def test_a_completed_migration_is_recorded_with_its_deployment(self):
        job = release_jobs()["deploy-stack-record"]
        self.assertIn("scripts/manifest-registry.sh --manifest deployments/testnet.json --settle", job)
        self.assertIn("deployments/pending-registry.json", deploy_pr_add_paths())
        self.assertNotIn("rust-toolchain", job)


# A `stellar` for scripts/build-stack.sh: `contract build` writes the
# package's name as its wasm, and the registry FAKE_REGISTRY serves the hashes
# FAKE_STATE publishes ("published", "<name>@<version>") and the code it holds
# ("code", hex by hash).
FAKE_BUILD = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_STATE"]) as f:
    state = json.load(f)
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(args) + "\n")
def opt(name):
    return args[args.index(name) + 1]
if args == ["--version"]:
    print("stellar 28.0.0-aha.0")
elif args[:2] == ["keys", "address"]:
    print("G" + "R" * 55)
elif args[:2] == ["contract", "build"]:
    pkg = opt("--package")
    with open(os.path.join(opt("--out-dir"), pkg.replace("-", "_") + ".wasm"), "wb") as f:
        f.write(b"\0asm\1\0\0\0built:" + pkg.encode())
elif args[:2] == ["contract", "invoke"] and "--send=no" in args:
    call = args[args.index("--") + 1:]
    a = dict(zip(call[1::2], call[2::2]))
    key = a.get("--wasm_name", "") + "@" + a.get("--version", "").strip('"')
    if call[0] != "fetch_hash" or opt("--id") != os.environ["FAKE_REGISTRY"] or key not in state["published"]:
        sys.exit("HostError: Error(Contract, #2)")
    print('"' + state["published"][key] + '"')
elif args[:2] == ["contract", "fetch"]:
    if opt("--wasm-hash") not in state["code"]:
        sys.exit("Contract Code not found")
    with open(opt("--out-file"), "wb") as f:
        f.write(bytes.fromhex(state["code"][opt("--wasm-hash")]))
else:
    sys.exit("unexpected call " + " ".join(args))
"""


@unittest.skipUnless(shutil.which("jq"), "jq not on PATH")
class BuildStack(unittest.TestCase):
    """scripts/build-stack.sh in a scratch checkout, against a fake `stellar`
    that builds each package as its name: a --released name is in the stack
    at tier 0 as the bytes its registry serves, and is never built."""

    TIER0 = ("perch-doc-compiler", "perch-interpreter", "perch-spending-limit", "perch-ed25519-verifier",
             "perch-webauthn-verifier", "perch-zk-pool", "perch-zk-adapter", "perch-recovery")

    def setUp(self):
        self.repo = Repo()
        self.addCleanup(self.repo.cleanup)
        for script in ("build-stack.sh", "derive-id.py", "source-dirty.sh"):
            os.makedirs(os.path.join(self.repo.dir, "scripts"), exist_ok=True)
            shutil.copy2(os.path.join(REPO, "scripts", script), os.path.join(self.repo.dir, "scripts", script))
        for crate, path in (("perch-smart-account", "registry.path"), ("perch-smart-account", "verifiers.path"),
                            ("perch-account-factory", "verifiers.path")):
            with open(os.path.join(REPO, "crates", crate, "wasm", path)) as f:
                self.repo.write(f"crates/{crate}/wasm/{path}", f.read())
        for crate in (*self.TIER0, "perch-constructorless-registry", "perch-account", "perch-account-factory"):
            self.repo.write(f"crates/{crate}/Cargo.toml", f'[package]\nname = "{crate}"\nversion = "0.1.0"\n')
        self.repo.write("crates/perch-mldsa-verifier/Cargo.toml",
                        '[package]\nname = "perch-mldsa-verifier"\nversion = "0.2.0"\n')
        self.repo.commit("source")
        self.bin = os.path.join(self.repo.dir, ".bin")
        os.makedirs(self.bin)
        for name, text in (("stellar", FAKE_BUILD), ("rustc", "#!/bin/sh\necho 'rustc 1.99.1'\n")):
            with open(os.path.join(self.bin, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(self.bin, name), 0o755)
        # The registry serves the released compiler and the released ML-DSA
        # verifier, each as its own release built it.
        self.code = {p: b"\0asm\1\0\0\0released:" + p.encode() for p in ("perch-doc-compiler", "perch-mldsa-verifier")}
        self.hash = {p: hashlib.sha256(c).hexdigest() for p, c in self.code.items()}
        self.state = {"published": {"perch-doc-compiler@0.1.0": self.hash["perch-doc-compiler"],
                                    "perch-mldsa-verifier@0.2.0": self.hash["perch-mldsa-verifier"]},
                      "code": {self.hash[p]: c.hex() for p, c in self.code.items()}}
        self.out = os.path.join(self.repo.dir, "target", "stack")
        self.log = os.path.join(self.repo.dir, "log")

    def build(self, *args, check=True):
        state = os.path.join(self.repo.dir, "state.json")
        with open(state, "w") as f:
            json.dump(self.state, f)
        t = PASSPHRASES["testnet"]
        env = {**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"], "FAKE_STATE": state,
               "FAKE_LOG": self.log, "FAKE_REGISTRY": run(["python3", DERIVE_ID, "registry", t], REPO).stdout.strip(),
               "STELLAR_RPC_URL": "http://127.0.0.1:9", "STELLAR_NETWORK_PASSPHRASE": t}
        out = subprocess.run([os.path.join(self.repo.dir, "scripts", "build-stack.sh"), "--builder", "contract",
                              "--out", self.out, *args], capture_output=True, text=True, env=env)
        (self.assertEqual if check else self.assertNotEqual)(out.returncode, 0, out.stderr)
        return out.stderr

    def artifacts(self):
        with open(os.path.join(self.out, "build.json")) as f:
            return {a["package"]: a for a in json.load(f)["artifacts"]}

    def built(self):
        with open(self.log) as f:
            return [c[c.index("--package") + 1] for c in map(json.loads, f) if c[:2] == ["contract", "build"]]

    def test_a_released_name_is_the_registrys_bytes_at_tier_0_and_never_built(self):
        self.build("--reuse", "perch-doc-compiler", "--released", "perch-mldsa-verifier")
        artifacts = self.artifacts()
        mldsa = artifacts["perch-mldsa-verifier"]
        self.assertEqual((mldsa["version"], mldsa["sha256"], mldsa["tier"], mldsa["pins"]),
                         ("0.2.0", self.hash["perch-mldsa-verifier"], 0, {}))
        with open(os.path.join(self.out, "perch_mldsa_verifier.wasm"), "rb") as f:
            self.assertEqual(f.read(), self.code["perch-mldsa-verifier"])
        self.assertNotIn("perch-mldsa-verifier", self.built())
        self.assertNotIn("perch-doc-compiler", self.built())
        # After the stack's own tier-0, and pinned by nothing.
        self.assertEqual([p for p, a in artifacts.items() if a["tier"] == 0], [*self.TIER0, "perch-mldsa-verifier"])
        for consumer in ("perch-account", "perch-account-factory"):
            self.assertNotIn("perch-mldsa-verifier", artifacts[consumer]["pins"])

    def test_without_released_the_stack_leaves_it_out(self):
        self.build("--reuse", "perch-doc-compiler")
        self.assertNotIn("perch-mldsa-verifier", self.artifacts())
        self.assertNotIn("perch-mldsa-verifier", self.built())

    def test_a_released_name_must_be_a_crate_not_built_here_and_published(self):
        cases = {
            "perch-account": "--released perch-account is built here",
            "perch-doc-compiler": "--released perch-doc-compiler is built here",
            "perch-nothing": "--released perch-nothing is not a crate under crates/",
        }
        for name, why in cases.items():
            with self.subTest(name=name):
                self.assertIn(why, self.build("--released", name, check=False))
        del self.state["published"]["perch-mldsa-verifier@0.2.0"]
        self.assertIn("perch-mldsa-verifier 0.2.0 is not published on",
                      self.build("--released", "perch-mldsa-verifier", check=False))
        self.assertFalse(os.path.exists(os.path.join(self.out, "build.json")))


@unittest.skipUnless(shutil.which("jq") and shutil.which("curl"), "jq or curl not on PATH")
class DeployStack(unittest.TestCase):
    """scripts/deploy-stack.sh against a fake `stellar`: what it publishes,
    in what order, under which addresses, what its manifest records, and
    that a plan sends nothing. perch/verifiers serves the stack's WebAuthn
    verifier, and the author holds an unexpired rule on perch/verifiers (the
    perch author's ci-publish-verifiers), unless a test says otherwise."""

    AUTHOR = "C" + "U" * 55
    ADMIN = "G" + "M" * 55

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        bin_dir = os.path.join(self.dir, "bin")
        os.makedirs(bin_dir)
        for name, text in (("stellar", FAKE_STELLAR),
                           ("curl", '#!/bin/sh\necho \'{"result": {"sequence": 4242}}\'\n')):
            with open(os.path.join(bin_dir, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(bin_dir, name), 0o755)
        self.stack = os.path.join(self.dir, "stack")
        os.makedirs(self.stack)
        self.hash = {}
        artifacts = []
        for pkg, tier, pins in (("perch-doc-compiler", 0, []), ("perch-webauthn-verifier", 0, []),
                                ("perch-account", 1, ["perch-doc-compiler"]),
                                ("perch-account-factory", 2, ["perch-account", "perch-webauthn-verifier"])):
            data = b"\0asm\1\0\0\0" + pkg.encode()
            with open(os.path.join(self.stack, pkg.replace("-", "_") + ".wasm"), "wb") as f:
                f.write(data)
            self.hash[pkg] = hashlib.sha256(data).hexdigest()
            artifacts.append({"package": pkg, "version": "0.1.0", "wasm": pkg.replace("-", "_") + ".wasm",
                              "sha256": self.hash[pkg], "bytes": len(data), "tier": tier,
                              "pins": {p: self.hash[p] for p in pins}})
        with open(os.path.join(self.stack, "build.json"), "w") as f:
            json.dump({"registry": "C" + "B" * 55, "source": {"commit": "ab" * 20, "dirty": False},
                       "toolchain": {"builder": "scaffold"}, "artifacts": artifacts}, f)
        t = PASSPHRASES["testnet"]
        self.registry = run(["python3", DERIVE_ID, "registry", t], REPO).stdout.strip()
        self.root = run(["python3", DERIVE_ID, "root", t], REPO).stdout.strip()
        self.content = {p: run(["python3", DERIVE_ID, "content", self.registry, h, t], REPO).stdout.strip()
                        for p, h in self.hash.items()}
        self.verifiers = run(["python3", DERIVE_ID, "registry", t, VERIFIERS_PATH], REPO).stdout.strip()
        self.verifiers_root = run(["python3", DERIVE_ID, "root", t, VERIFIERS_PATH], REPO).stdout.strip()
        self.in_verifiers = run(["python3", DERIVE_ID, "content", self.verifiers, self.hash["perch-webauthn-verifier"], t],
                                REPO).stdout.strip()
        self.state_file = os.path.join(self.dir, "state.json")
        self.log_file = os.path.join(self.dir, "log")
        self.manifest = os.path.join(self.dir, "testnet.json")
        # The registry exists and already serves the reused compiler.
        compiler = self.hash["perch-doc-compiler"]
        self.initial = ({"perch-doc-compiler@0.1.0": compiler}, [compiler],
                        {self.registry: "e" * 64, self.content["perch-doc-compiler"]: compiler})
        self.set_state(*self.initial)
        self.env = {**os.environ, "PATH": bin_dir + os.pathsep + os.environ["PATH"],
                    "FAKE_STATE": self.state_file, "FAKE_LOG": self.log_file, "FAKE_DERIVE": DERIVE_ID,
                    "STELLAR_ACCOUNT": "S-delegate", "STELLAR_NETWORK": "testnet",
                    "STELLAR_RPC_URL": "http://127.0.0.1:9", "STELLAR_NETWORK_PASSPHRASE": t}
        self.env.pop("STELLAR_SIGN_WITH_KEY", None)

    def rule(self, registry, valid_until=9999):
        """One of the author's context rules, as get_context_rule reads it."""
        return {"name": "ci-publish-verifiers", "context_type": {"CallContract": registry},
                "signers": [{"Delegated": "G" + "D" * 55}], "valid_until": valid_until}

    def set_state(self, published, installed, deployed):
        # perch/verifiers, created and seeded with the stack's WebAuthn verifier.
        webauthn = self.hash["perch-webauthn-verifier"]
        with open(self.state_file, "w") as f:
            json.dump({"published": published, "installed": list(installed),
                       "deployed": {**deployed, self.verifiers: "f" * 64, self.in_verifiers: webauthn},
                       "registries": {self.verifiers: {"perch-webauthn-verifier@0.1.0": webauthn}},
                       "rules": {self.AUTHOR: [self.rule(self.verifiers)]},
                       "admin": self.ADMIN, "manager": self.ADMIN}, f)

    def unserved(self, state):
        """perch/verifiers without the stack's WebAuthn verifier: the release's
        new version, which only its author can publish there."""
        state["registries"][self.verifiers].clear()
        state["deployed"].pop(self.in_verifiers)

    def edit_state(self, change):
        state = self.state()
        change(state)
        with open(self.state_file, "w") as f:
            json.dump(state, f)

    def state(self):
        with open(self.state_file) as f:
            return json.load(f)

    def sent(self, into=None):
        """Each transaction the calls sent, as "<op> <name>"; with into, only
        the invocations of that contract."""
        out = []
        with open(self.log_file) as f:
            for c in map(json.loads, f):
                if "--build-only" in c or "--send=no" in c:
                    continue
                if c[:2] == ["contract", "upload"] and into is None:
                    out.append("upload " + os.path.basename(c[c.index("--wasm") + 1]))
                elif c[:2] == ["contract", "invoke"] and into in (None, c[c.index("--id") + 1]):
                    out.append(c[c.index("--") + 1] + " " + c[c.index("--wasm_name") + 1])
        return out

    def deploy(self, *extra, check=True, reuse="perch-doc-compiler perch-interpreter"):
        out = subprocess.run([DEPLOY_STACK, "--author", self.AUTHOR, "--stack", self.stack, "--manifest", self.manifest,
                              "--reuse", reuse, *extra],
                             capture_output=True, text=True, env=self.env)
        if check:
            self.assertEqual(out.returncode, 0, out.stderr)
        else:
            self.assertNotEqual(out.returncode, 0, out.stderr)
        return out.stderr

    def receipts(self):
        with open(os.path.join(self.stack, "receipts.jsonl")) as f:
            return [json.loads(l) for l in f]

    def test_a_deploy_publishes_in_pin_order_and_records_the_manifest(self):
        self.deploy()
        self.assertEqual(self.sent(), [
            "upload perch_webauthn_verifier.wasm", "publish_hash perch-webauthn-verifier",
            "deploy_stateless perch-webauthn-verifier", "upload perch_account.wasm",
            "upload perch_account_factory.wasm", "publish_hash perch-account-factory",
            "deploy_stateless perch-account-factory"])
        with open(self.manifest) as f:
            m = json.load(f)
        self.assertEqual(m["registry"], {"id": self.registry, "wasm_hash": "e" * 64, "admin": self.ADMIN,
                                         "manager": self.ADMIN, "root": self.root})
        self.assertEqual((m["network"], m["deployed_ledger"], m["source"]["commit"]), ("testnet", 4242, "ab" * 20))
        for pkg, c in m["contracts"].items():
            with self.subTest(contract=pkg):
                self.assertEqual(c["sha256"], self.hash[pkg])
                self.assertEqual(c.get("address"), None if pkg == "perch-account" else self.content[pkg])
                self.assertNotIn("package", c)
        self.assertEqual(m["contracts"]["perch-account-factory"]["pins"]["perch-account"], self.hash["perch-account"])
        self.assertEqual([r["status"] for r in self.receipts()], ["reused", "published", "installed", "published"])
        # Idempotent: a second run sends nothing new.
        before = len(self.sent())
        self.deploy()
        self.assertEqual(len(self.sent()), before)

    def test_the_manifest_records_the_verifiers_perch_verifiers_serves(self):
        self.deploy()
        with open(self.manifest) as f:
            m = json.load(f)
        webauthn = m["contracts"]["perch-webauthn-verifier"]
        self.assertEqual(m["verifiers"], {
            "id": self.verifiers, "wasm_hash": "f" * 64, "admin": self.ADMIN, "manager": self.ADMIN,
            "root": self.verifiers_root,
            "contracts": {"perch-webauthn-verifier": {
                "version": "0.1.0", "sha256": webauthn["sha256"], "bytes": webauthn["bytes"],
                "name": "perch-webauthn-verifier@0.1.0", "address": self.in_verifiers}}})
        # The stack registry's copy is another contract, which no account
        # admits as an admin verifier.
        self.assertEqual(webauthn["address"], self.content["perch-webauthn-verifier"])
        self.assertNotEqual(webauthn["address"], self.in_verifiers)

    def add_verifier(self, pkg, version, at=0):
        """Another tier-0 verifier in the stack, at position `at` of
        build.json: its hash, and its content address in perch/verifiers."""
        data = b"\0asm\1\0\0\0" + pkg.encode()
        h = hashlib.sha256(data).hexdigest()
        with open(os.path.join(self.stack, pkg.replace("-", "_") + ".wasm"), "wb") as f:
            f.write(data)
        with open(os.path.join(self.stack, "build.json")) as f:
            build = json.load(f)
        build["artifacts"].insert(at, {"package": pkg, "version": version,
                                       "sha256": h, "bytes": len(data), "tier": 0, "pins": {}})
        with open(os.path.join(self.stack, "build.json"), "w") as f:
            json.dump(build, f)
        self.hash[pkg] = h
        return h, run(["python3", DERIVE_ID, "content", self.verifiers, h, PASSPHRASES["testnet"]],
                      REPO).stdout.strip()

    def add_ed25519(self):
        """The stack's ed25519 verifier, 10.0.2, first in build.json."""
        return self.add_verifier("perch-ed25519-verifier", "10.0.2")

    def add_mldsa(self):
        """The ML-DSA verifier 0.2.0, after the stack's own tier-0, as
        build-stack.sh --released (or a deployment fetched by hash) carries
        it: already published into the stack registry by its own release, and
        deployed there."""
        h, at = self.add_verifier("perch-mldsa-verifier", "0.2.0", at=2)
        in_registry = run(["python3", DERIVE_ID, "content", self.registry, h, PASSPHRASES["testnet"]],
                          REPO).stdout.strip()

        def released(state):
            state["published"]["perch-mldsa-verifier@0.2.0"] = h
            state["installed"].append(h)
            state["deployed"][in_registry] = h
        self.edit_state(released)
        return h, at

    def test_an_ed25519_verifier_is_published_into_perch_verifiers_and_recorded(self):
        ed25519, at = self.add_ed25519()
        self.deploy()
        self.assertEqual(self.sent(into=self.verifiers),
                         ["publish_hash perch-ed25519-verifier", "deploy_stateless perch-ed25519-verifier"])
        with open(self.manifest) as f:
            self.assertEqual(json.load(f)["verifiers"]["contracts"]["perch-ed25519-verifier"],
                             {"version": "10.0.2", "sha256": ed25519, "bytes": len(b"\0asm\1\0\0\0perch-ed25519-verifier"),
                              "name": "perch-ed25519-verifier@10.0.2", "address": at})

    def drop_from_build(self, pkg):
        build_file = os.path.join(self.stack, "build.json")
        with open(build_file) as f:
            build = json.load(f)
        build["artifacts"] = [a for a in build["artifacts"] if a["package"] != pkg]
        with open(build_file, "w") as f:
            json.dump(build, f)

    def test_a_stack_that_drops_a_recorded_contract_is_refused_before_anything_is_sent(self):
        # The record has the ed25519 verifier, in the stack registry and in
        # perch/verifiers; the next stack does not carry it.
        self.add_ed25519()
        self.deploy()
        with open(self.manifest) as f:
            before = f.read()
        self.assertEqual(manifest_view.view(json.loads(before)), json.loads(before))
        sent = len(self.sent())
        self.drop_from_build("perch-ed25519-verifier")
        dropped = "contracts.perch-ed25519-verifier verifiers.contracts.perch-ed25519-verifier"
        self.assertIn(f"would drop {dropped} from", self.deploy(check=False))
        self.assertEqual(len(self.sent()), sent)
        with open(self.manifest) as f:
            self.assertEqual(f.read(), before)
        # A plan reports it and goes on.
        self.assertIn(f"would drop {dropped} from", self.deploy("--plan"))
        # Declared, the record drops it.
        self.assertIn(f"dropping from the record (--drop): {dropped}", self.deploy("--drop", "perch-ed25519-verifier"))
        with open(self.manifest) as f:
            m = json.load(f)
        self.assertNotIn("perch-ed25519-verifier", m["contracts"])
        self.assertNotIn("perch-ed25519-verifier", m["verifiers"]["contracts"])

    def test_drop_names_only_what_the_record_drops(self):
        self.assertIn("there is no previous record", self.deploy("--drop", "perch-doc-compiler", check=False))
        self.deploy()
        sent = len(self.sent())
        self.assertIn("--drop perch-doc-compiler: ", self.deploy("--drop", "perch-doc-compiler", check=False))
        self.assertEqual(len(self.sent()), sent)

    def test_an_ed25519_verifier_the_author_cannot_publish_there_is_refused_before_anything_is_sent(self):
        # A document names it only in perch/verifiers, so a record without it
        # there would leave every consumer without its address.
        ed25519, at = self.add_ed25519()
        self.edit_state(lambda s: s["rules"].clear())
        err = self.deploy(check=False)
        self.assertIn("perch/verifiers does not serve perch-ed25519-verifier 10.0.2, and the author " + self.AUTHOR
                      + " holds no unexpired rule on perch/verifiers", err)
        self.assertIn("a document names perch-ed25519-verifier by verifier-name only there", err)
        self.assertEqual(self.sent(), [])
        self.assertFalse(os.path.exists(self.manifest))
        # A plan reports it and goes on.
        self.assertIn("perch-ed25519-verifier 10.0.2, and the author", self.deploy("--plan"))

        def seed(state):
            state["registries"][self.verifiers]["perch-ed25519-verifier@10.0.2"] = ed25519
            state["deployed"][at] = ed25519
        self.edit_state(seed)
        self.deploy()
        with open(self.manifest) as f:
            self.assertEqual(json.load(f)["verifiers"]["contracts"]["perch-ed25519-verifier"]["address"], at)

    def test_every_verifier_the_stack_carries_is_recorded_in_perch_verifiers(self):
        # perch/verifiers already serves the released ML-DSA verifier (its
        # manager published it): the record carries it beside the stack's
        # own, and nothing is sent for it.
        mldsa, at = self.add_mldsa()

        def seeded(state):
            state["registries"][self.verifiers]["perch-mldsa-verifier@0.2.0"] = mldsa
            state["deployed"][at] = mldsa
        self.edit_state(seeded)
        self.deploy()
        self.assertNotIn("publish_hash perch-mldsa-verifier", self.sent())
        self.assertNotIn("deploy_stateless perch-mldsa-verifier", self.sent())
        with open(self.manifest) as f:
            m = json.load(f)
        self.assertEqual(list(m["verifiers"]["contracts"]), ["perch-webauthn-verifier", "perch-mldsa-verifier"])
        self.assertEqual(m["verifiers"]["contracts"]["perch-mldsa-verifier"],
                         {"version": "0.2.0", "sha256": mldsa, "bytes": len(b"\0asm\1\0\0\0perch-mldsa-verifier"),
                          "name": "perch-mldsa-verifier@0.2.0", "address": at})
        # Its stack registry copy, which its own release published.
        self.assertEqual(m["contracts"]["perch-mldsa-verifier"]["address"],
                         run(["python3", DERIVE_ID, "content", self.registry, mldsa, PASSPHRASES["testnet"]],
                             REPO).stdout.strip())

    def test_a_released_verifier_perch_verifiers_does_not_serve_is_published_there_as_the_author(self):
        # A new ML-DSA version: the release published it into the stack
        # registry, and the stack deploy publishes it into perch/verifiers
        # under the author's ci-publish-verifiers, publish_hash only, then
        # deploys it at its content address there.
        mldsa, at = self.add_mldsa()
        self.deploy()
        self.assertEqual(self.sent(into=self.verifiers),
                         ["publish_hash perch-mldsa-verifier", "deploy_stateless perch-mldsa-verifier"])
        with open(self.log_file) as f:
            publish = next(c for c in map(json.loads, f) if "publish_hash" in c and self.verifiers in c)
        self.assertEqual(publish[publish.index("--author") + 1], self.AUTHOR)
        self.assertEqual(self.state()["registries"][self.verifiers]["perch-mldsa-verifier@0.2.0"], mldsa)
        self.assertEqual(self.state()["deployed"][at], mldsa)
        with open(self.manifest) as f:
            self.assertEqual(json.load(f)["verifiers"]["contracts"]["perch-mldsa-verifier"]["address"], at)
        # Its copy in the stack registry was already there.
        self.assertEqual([r["status"] for r in self.receipts() if r["name"] == "perch-mldsa-verifier"],
                         ["published", "already published"])

    def test_a_reused_verifier_goes_into_perch_verifiers_only_as_the_registrys_bytes(self):
        ed25519, at = self.add_ed25519()
        reuse = "perch-doc-compiler perch-interpreter perch-ed25519-verifier"
        # The registry serves other bytes for it: nothing goes into
        # perch/verifiers, and the reuse check refuses the deploy.
        self.edit_state(lambda s: s["published"].update({"perch-ed25519-verifier@10.0.2": "ab" * 32}))
        err = self.deploy(check=False, reuse=reuse)
        self.assertIn("does not serve these bytes for the reused perch-ed25519-verifier yet", err)
        self.assertEqual(self.sent(), [])
        # It serves them: they go into perch/verifiers too.
        in_registry = run(["python3", DERIVE_ID, "content", self.registry, ed25519, PASSPHRASES["testnet"]],
                          REPO).stdout.strip()

        def serve(state):
            state["published"]["perch-ed25519-verifier@10.0.2"] = ed25519
            state["deployed"][in_registry] = ed25519
        self.edit_state(serve)
        self.deploy(reuse=reuse)
        self.assertEqual(self.sent(into=self.verifiers),
                         ["publish_hash perch-ed25519-verifier", "deploy_stateless perch-ed25519-verifier"])
        self.assertEqual(self.state()["registries"][self.verifiers]["perch-ed25519-verifier@10.0.2"], ed25519)

    def test_a_webauthn_verifier_perch_verifiers_does_not_serve_is_published_there_first_as_the_author(self):
        webauthn = self.hash["perch-webauthn-verifier"]
        self.edit_state(self.unserved)
        self.deploy()
        # Before anything else, into perch/verifiers, authored by --author.
        self.assertEqual(self.sent()[:3], ["upload perch_webauthn_verifier.wasm", "publish_hash perch-webauthn-verifier",
                                           "deploy_stateless perch-webauthn-verifier"])
        self.assertEqual(self.sent(into=self.verifiers),
                         ["publish_hash perch-webauthn-verifier", "deploy_stateless perch-webauthn-verifier"])
        with open(self.log_file) as f:
            publish = next(c for c in map(json.loads, f) if "publish_hash" in c and self.verifiers in c)
        self.assertEqual(publish[publish.index("--author") + 1], self.AUTHOR)
        self.assertEqual(self.state()["registries"][self.verifiers], {"perch-webauthn-verifier@0.1.0": webauthn})
        self.assertEqual(self.state()["deployed"][self.in_verifiers], webauthn)
        with open(self.manifest) as f:
            self.assertEqual(json.load(f)["verifiers"]["contracts"]["perch-webauthn-verifier"]["address"],
                             self.in_verifiers)
        receipt = self.receipts()[0]
        self.assertEqual((receipt["registry"], receipt["author"], receipt["status"], receipt["address"]),
                         (self.verifiers, self.AUTHOR, "published", self.in_verifiers))
        # Idempotent: a second run sends nothing new.
        before = len(self.sent())
        self.deploy()
        self.assertEqual(len(self.sent()), before)

    def test_a_webauthn_verifier_published_but_not_deployed_there_is_deployed_without_a_rule(self):
        # deploy_stateless is permissionless.
        self.edit_state(lambda s: (s["deployed"].pop(self.in_verifiers), s["rules"].clear()))
        self.deploy()
        self.assertEqual(self.sent(into=self.verifiers), ["deploy_stateless perch-webauthn-verifier"])

    def test_a_publish_into_perch_verifiers_that_fails_stops_the_deploy_before_the_stack(self):
        self.edit_state(lambda s: (self.unserved(s), s.update({"refuse": [self.verifiers]})))
        err = self.deploy(check=False)
        self.assertIn("its publish into perch/verifiers as " + self.AUTHOR + " failed", err)
        self.assertIn("the factory pins its WebAuthn verifier there", err)
        self.assertEqual(self.sent(), ["upload perch_webauthn_verifier.wasm", "publish_hash perch-webauthn-verifier"])
        self.assertFalse(os.path.exists(self.manifest))

    def test_a_webauthn_verifier_perch_verifiers_does_not_serve_is_refused_before_anything_is_sent(self):
        # The factory pins it there: every account it creates would refuse
        # its passkey admin. No publish there can help, or the author holds
        # no rule there that is still valid.
        no_rule = "perch/verifiers does not serve perch-webauthn-verifier 0.1.0, and the author " + self.AUTHOR \
            + " holds no unexpired rule on perch/verifiers"
        cases = {
            "is not deployed on testnet": lambda s: s["deployed"].pop(self.verifiers),
            "perch/verifiers serves perch-webauthn-verifier 0.1.0 as " + "ab" * 32:
                lambda s: s["registries"][self.verifiers].update({"perch-webauthn-verifier@0.1.0": "ab" * 32}),
            no_rule + " (no rule)": lambda s: (self.unserved(s), s["rules"].clear()),
            no_rule + " (expired)": lambda s: (self.unserved(s), s["rules"].update({self.AUTHOR: [self.rule(self.verifiers, 4242)]})),
            no_rule + " (on another contract)":
                lambda s: (self.unserved(s), s["rules"].update({self.AUTHOR: [self.rule(self.registry)]})),
        }
        for why, change in cases.items():
            with self.subTest(why=why):
                self.set_state(*self.initial)
                self.edit_state(change)
                err = self.deploy(check=False)
                self.assertIn(why.split(" (")[0], err)
                self.assertIn("the factory pins its WebAuthn verifier there", err)
                self.assertEqual(self.sent(), [])
                self.assertFalse(os.path.exists(self.manifest))
        # A plan reports it and goes on.
        self.assertIn("a real run needs it first", self.deploy("--plan"))
        self.assertEqual([r["status"] for r in self.receipts()], ["reused", "would publish", "would install", "would publish"])

    def test_a_plan_simulates_the_publish_into_perch_verifiers_and_sends_nothing(self):
        self.edit_state(self.unserved)
        before = self.state()
        self.assertIn("perch-webauthn-verifier: a real run publishes it into perch/verifiers before anything else",
                      self.deploy("--plan"))
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.state(), before)
        self.assertFalse(os.path.exists(self.manifest))
        self.assertEqual([(r["registry"], r["status"]) for r in self.receipts()], [
            (self.verifiers, "would publish"), (self.registry, "reused"), (self.registry, "would publish"),
            (self.registry, "would install"), (self.registry, "would publish")])

    def test_a_plan_sends_nothing_and_writes_no_manifest(self):
        before = self.state()
        self.deploy("--plan")
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.state(), before)
        self.assertFalse(os.path.exists(self.manifest))
        self.assertEqual([r["status"] for r in self.receipts()], ["reused", "would publish", "would install", "would publish"])

    def test_a_reused_name_the_registry_does_not_serve_is_refused_before_anything_is_sent(self):
        self.set_state({}, [], {self.registry: "e" * 64})
        self.assertIn("is not published on", self.deploy(check=False))
        self.assertEqual(self.sent(), [])
        # A plan reports it and goes on: a combined mainnet dry run publishes
        # the reused tier-0 in the same dispatch.
        self.deploy("--plan")
        self.assertEqual(self.receipts()[0]["status"], "not published yet (reused)")

    def test_a_reused_name_served_with_other_bytes_is_refused(self):
        self.set_state({"perch-doc-compiler@0.1.0": "ab" * 32}, [], {self.registry: "e" * 64})
        self.assertIn("the stack's is", self.deploy(check=False))
        self.assertEqual(self.sent(), [])

    def test_bytes_build_json_does_not_record_are_refused(self):
        with open(os.path.join(self.stack, "perch_account.wasm"), "ab") as f:
            f.write(b"!")
        self.assertIn("is not the perch-account bytes build.json records", self.deploy(check=False))
        self.assertEqual(self.sent(), [])

    def test_the_registry_the_path_derives_must_exist(self):
        self.set_state({}, [], {})
        self.assertIn("not deployed there", self.deploy(check=False))
        self.assertEqual(self.sent(), [])

    def test_a_promoted_stack_records_its_deployments_circuit(self):
        # A mainnet promotion: scripts/fetch-infra-wasm.sh --stack takes a
        # testnet deployment's bytes, then deploy-stack.sh records them. The
        # zk adapter and pool compile their circuit in, so the record keeps
        # that deployment's circuit (depth 32), never the checkout's, which
        # has moved on (depth 33). Both run from a scratch checkout, against
        # a ledger already serving the stack.
        checkout = os.path.join(self.dir, "checkout")
        for f in ("scripts/fetch-infra-wasm.sh", "scripts/deploy-stack.sh", "scripts/publish-wasm.sh",
                  "scripts/derive-id.py", "scripts/manifest-view.py", "scripts/manifest-registry.sh",
                  "crates/perch-smart-account/wasm/registry.path", "crates/perch-smart-account/wasm/verifiers.path",
                  "crates/perch-account-factory/wasm/verifiers.path"):
            os.makedirs(os.path.dirname(os.path.join(checkout, f)), exist_ok=True)
            shutil.copy2(os.path.join(REPO, f), os.path.join(checkout, f))
        open(os.path.join(checkout, "Cargo.toml"), "w").close()
        os.makedirs(os.path.join(checkout, "circuits"))
        with open(os.path.join(checkout, "circuits", "manifest.json"), "w") as f:
            json.dump({"circuits": {"perch_zk_recovery": {"vk_sha256": "0x" + "33" * 32, "depth": 33}}}, f)
        circuit = {"circuit_id": "32" * 32, "tree_depth": 32, "circuit_manifest": "circuits/manifest.json"}
        # Every name the fetch pins, each served at its content address.
        with open(os.path.join(self.stack, "build.json")) as f:
            artifacts = json.load(f)["artifacts"]
        for pkg in ("perch-interpreter", "perch-spending-limit"):
            data = b"\0asm\1\0\0\0" + pkg.encode()
            self.hash[pkg] = hashlib.sha256(data).hexdigest()
            with open(os.path.join(self.stack, pkg.replace("-", "_") + ".wasm"), "wb") as f:
                f.write(data)
            artifacts.append({"package": pkg, "version": "0.1.0", "sha256": self.hash[pkg], "bytes": len(data), "tier": 0})
            self.content[pkg] = run(["python3", DERIVE_ID, "content", self.registry, self.hash[pkg],
                                     PASSPHRASES["testnet"]], REPO).stdout.strip()
        code = os.path.join(self.dir, "code")
        shutil.move(self.stack, code)
        for a in artifacts:
            os.rename(os.path.join(code, a["package"].replace("-", "_") + ".wasm"),
                      os.path.join(code, a["sha256"] + ".wasm"))
        # The registry code the deployment's registry runs, fetched by hash.
        registry_code = b"\0asm\1\0\0\0perch-constructorless-registry"
        registry_hash = hashlib.sha256(registry_code).hexdigest()
        with open(os.path.join(code, registry_hash + ".wasm"), "wb") as f:
            f.write(registry_code)
        testnet = os.path.join(self.dir, "deployed-testnet.json")
        with open(testnet, "w") as f:
            json.dump({"schema": 1, "network": "testnet", "network_passphrase": PASSPHRASES["testnet"],
                       "rpc_url": "http://127.0.0.1:9", "source": {"commit": "ab" * 20, "dirty": False},
                       "toolchain": {"builder": "scaffold"}, "registry": {"id": self.registry, "wasm_hash": registry_hash},
                       "zk": circuit,
                       "contracts": {a["package"]: {
                           "version": a["version"], "sha256": a["sha256"], "bytes": a["bytes"], "tier": a["tier"],
                           "pins": a.get("pins", {}),
                           **({} if a["package"] == "perch-account" else {"address": self.content[a["package"]]})}
                           for a in artifacts}}, f)
        self.set_state({p + "@0.1.0": h for p, h in self.hash.items()}, [*self.hash.values(), registry_hash],
                       {self.registry: "e" * 64,
                        **{self.content[p]: h for p, h in self.hash.items() if p != "perch-account"}})
        env = {**self.env, "FAKE_CODE": code, "STELLAR_FETCH_ATTEMPTS": "1"}
        for cmd in ([os.path.join(checkout, "scripts", "fetch-infra-wasm.sh"), "--manifest", testnet, "--stack", self.stack],
                    [os.path.join(checkout, "scripts", "deploy-stack.sh"), "--author", self.AUTHOR, "--stack", self.stack,
                     "--manifest", self.manifest, "--reuse", "perch-doc-compiler perch-interpreter"]):
            out = subprocess.run(cmd, capture_output=True, text=True, env=env)
            self.assertEqual(out.returncode, 0, out.stderr)
        with open(self.manifest) as f:
            m = json.load(f)
        self.assertEqual(m["zk"], circuit)
        self.assertEqual({p: c["sha256"] for p, c in m["contracts"].items()}, self.hash)
        self.assertEqual(self.sent(), [])
        # The fetched stack carries the registry code, which is never published.
        with open(os.path.join(self.stack, "build.json")) as f:
            fetched = {a["package"]: a for a in json.load(f)["artifacts"]}
        self.assertEqual((fetched["perch-constructorless-registry"]["sha256"],
                          fetched["perch-constructorless-registry"]["tier"]), (registry_hash, -1))


# A read-only `stellar` for scripts/verify-deployment.sh. FAKE_CHAIN names a
# JSON file of each contract's code hash ("code"), the bytes installed under
# each hash, as hex ("installed"), and each view's answer ("views", keyed by
# "<id> <function> <args...>").
FAKE_CHAIN = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_CHAIN"]) as f:
    chain = json.load(f)
def opt(name):
    return args[args.index(name) + 1]
if args[:2] == ["keys", "address"]:
    print("G" + "R" * 55)
elif args[:3] == ["contract", "info", "hash"]:
    if opt("--id") not in chain["code"]:
        sys.exit("no contract")
    print(chain["code"][opt("--id")])
elif args[:2] == ["contract", "fetch"]:
    if opt("--wasm-hash") not in chain["installed"]:
        sys.exit("Contract Code not found")
    with open(opt("-o"), "wb") as f:
        f.write(bytes.fromhex(chain["installed"][opt("--wasm-hash")]))
elif args[:2] == ["contract", "invoke"] and "--send=no" in args:
    call = " ".join([opt("--id")] + args[args.index("--") + 1:])
    if call not in chain["views"]:
        sys.exit("HostError: no answer for " + call)
    print(json.dumps(chain["views"][call]))
else:
    sys.exit("unexpected call " + " ".join(args))
"""


@unittest.skipUnless(shutil.which("jq"), "jq not on PATH")
class VerifyDeployment(unittest.TestCase):
    """scripts/verify-deployment.sh against a fake chain. A manifest that
    records perch/verifiers is checked against it: it records there every
    verifier the stack deploys (WebAuthn and ML-DSA here), every tier-0
    verifier its contracts carry is checked on chain, and the factory's
    WebAuthn verifier is the stack's hash at its content address there; a
    manifest from before perch/verifiers checks the stack registry's copy. A
    manifest whose stored addresses are not their derivation is refused
    before any chain read."""

    T = PASSPHRASES["testnet"]
    VERSION = '"0.1.0"'

    def derive(self, *args):
        return run(["python3", DERIVE_ID, *args], REPO).stdout.strip()

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.bin = os.path.join(self.dir, "bin")
        os.makedirs(self.bin)
        with open(os.path.join(self.bin, "stellar"), "w") as f:
            f.write(FAKE_CHAIN)
        os.chmod(os.path.join(self.bin, "stellar"), 0o755)
        self.registry = self.derive("registry", self.T)
        self.verifiers = self.derive("registry", self.T, VERIFIERS_PATH)
        account = b"\0asm\1\0\0\0perch-account"
        hashes = {p: hashlib.sha256(p.encode()).hexdigest() for p in (
            "perch-webauthn-verifier", "perch-mldsa-verifier", "perch-account-factory", "perch-zk-adapter",
            "perch-zk-pool")}
        hashes["perch-account"] = hashlib.sha256(account).hexdigest()
        tiers = {"perch-account": 1, "perch-account-factory": 2}
        contracts = {p: {"version": "0.1.0", "sha256": h, "bytes": 1, "tier": tiers.get(p, 0),
                         **({} if p == "perch-account" else {"address": self.derive("content", self.registry, h, self.T)})}
                     for p, h in hashes.items()}
        webauthn = hashes["perch-webauthn-verifier"]
        self.stack_copy = contracts["perch-webauthn-verifier"]["address"]
        verified = {p: {"version": "0.1.0", "sha256": hashes[p], "bytes": 1, "name": p + "@0.1.0",
                        "address": self.derive("content", self.verifiers, hashes[p], self.T)}
                    for p in ("perch-webauthn-verifier", "perch-mldsa-verifier")}
        self.in_verifiers = verified["perch-webauthn-verifier"]["address"]
        self.factory = contracts["perch-account-factory"]["address"]
        adapter, pool = contracts["perch-zk-adapter"]["address"], contracts["perch-zk-pool"]["address"]
        self.manifest = {
            "schema": 1, "network_passphrase": self.T, "rpc_url": "http://127.0.0.1:9", "source": {"commit": "ab" * 20},
            "registry": {"id": self.registry, "wasm_hash": "e" * 64},
            "verifiers": {"id": self.verifiers, "wasm_hash": "e" * 64, "contracts": verified},
            "zk": {"circuit_id": "cc" * 32, "tree_depth": 20},
            "contracts": contracts,
        }
        self.chain = {
            "code": {self.registry: "e" * 64, self.verifiers: "e" * 64,
                     **{v["address"]: v["sha256"] for v in verified.values()},
                     **{c["address"]: c["sha256"] for c in contracts.values() if "address" in c}},
            "installed": {hashes["perch-account"]: account.hex()},
            "views": {
                **{f"{self.registry} fetch_hash --wasm_name {p} --version {self.VERSION}": h for p, h in hashes.items()},
                **{f"{self.verifiers} fetch_hash --wasm_name {p} --version {self.VERSION}": v["sha256"]
                   for p, v in verified.items()},
                f"{self.factory} account_wasm_hash": hashes["perch-account"],
                f"{self.factory} webauthn_verifier": self.in_verifiers,
                f"{adapter} circuit_id": "cc" * 32,
                f"{adapter} tree_depth": 20,
                f"{pool} depth": 20,
            },
        }

    def verify(self, manifest=None, chain=None):
        paths = {}
        for name, doc in (("testnet.json", manifest or self.manifest), ("chain.json", chain or self.chain)):
            paths[name] = os.path.join(self.dir, name)
            with open(paths[name], "w") as f:
                json.dump(doc, f)
        env = {**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"], "FAKE_CHAIN": paths["chain.json"]}
        return subprocess.run([VERIFY_DEPLOYMENT, "--manifest", paths["testnet.json"]],
                              capture_output=True, text=True, env=env)

    def failed(self, out):
        """The label of every failed check."""
        return [l.strip()[len("FAIL  "):].rsplit(": want ", 1)[0]
                for l in out.stdout.splitlines() if l.strip().startswith("FAIL")]

    def copy(self, doc, change):
        doc = json.loads(json.dumps(doc))
        change(doc)
        return doc

    def test_a_deployment_with_perch_verifiers_passes(self):
        out = self.verify()
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        for label in ("perch/verifiers wasm", "perch-webauthn-verifier code in perch/verifiers",
                      "perch-webauthn-verifier perch/verifiers 0.1.0", "factory webauthn verifier",
                      "manifest: perch/verifiers records the stack's perch-webauthn-verifier",
                      "manifest: perch/verifiers records the stack's perch-mldsa-verifier",
                      "perch-mldsa-verifier code in perch/verifiers"):
            self.assertIn("ok    " + label, out.stdout)

    def test_a_record_without_a_verifier_the_stack_deploys_fails(self):
        # A record whose `verifiers` lacks one: consumers read a document's
        # verifier address from there, and the deploy(<network>) PR carries
        # this record.
        for dropped in (["perch-mldsa-verifier"], ["perch-webauthn-verifier", "perch-mldsa-verifier"]):
            with self.subTest(dropped=dropped):
                manifest = self.copy(self.manifest, lambda m: [m["verifiers"]["contracts"].pop(p) for p in dropped])
                out = self.verify(manifest)
                self.assertNotEqual(out.returncode, 0)
                self.assertEqual(self.failed(out), [f"manifest: perch/verifiers records the stack's {p}"
                                                    for p in sorted(dropped)])
                self.assertIn("want perch-mldsa-verifier@0.1.0, got no entry", out.stdout)

    def test_the_factory_verifier_is_the_one_in_perch_verifiers(self):
        # A factory pinning the stack registry's copy creates accounts that
        # refuse their passkey admin (UnverifiedVerifier).
        chain = self.copy(self.chain, lambda c: c["views"].update({f"{self.factory} webauthn_verifier": self.stack_copy}))
        out = self.verify(chain=chain)
        self.assertNotEqual(out.returncode, 0)
        self.assertEqual(self.failed(out), ["factory webauthn verifier"])
        self.assertIn(f"want {self.in_verifiers}, got {self.stack_copy}", out.stdout)

    def test_a_manifest_from_before_perch_verifiers_checks_the_stack_registry_copy(self):
        manifest = self.copy(self.manifest, lambda m: m.pop("verifiers"))
        chain = self.copy(self.chain, lambda c: c["views"].update({f"{self.factory} webauthn_verifier": self.stack_copy}))
        out = self.verify(manifest, chain)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertNotIn("perch/verifiers", out.stdout)
        # A current record that drops the section fails: its factory pins
        # the WebAuthn verifier in perch/verifiers.
        self.assertEqual(self.failed(self.verify(manifest)), ["factory webauthn verifier"])

    def test_the_verifiers_block_is_checked_against_the_chain(self):
        entry = "perch-webauthn-verifier"
        cases = {
            "perch/verifiers wasm": lambda c: c["code"].update({self.verifiers: "ab" * 32}),
            f"{entry} code in perch/verifiers": lambda c: c["code"].update({self.in_verifiers: "ab" * 32}),
            f"{entry} perch/verifiers 0.1.0": lambda c: c["views"].update(
                {f"{self.verifiers} fetch_hash --wasm_name {entry} --version {self.VERSION}": "ab" * 32}),
        }
        for label, on_chain in cases.items():
            with self.subTest(check=label):
                out = self.verify(chain=self.copy(self.chain, on_chain))
                self.assertNotEqual(out.returncode, 0)
                self.assertIn(label, self.failed(out))

    def test_a_verifier_the_record_leaves_out_is_still_checked(self):
        # The stack carries the ML-DSA verifier, deployed in the stack
        # registry, but the record lists no perch/verifiers entry for it, and
        # perch/verifiers does not serve it: the record fails, and the derived
        # set still checks it on chain.
        entry = self.manifest["verifiers"]["contracts"]["perch-mldsa-verifier"]
        manifest = self.copy(self.manifest, lambda m: m["verifiers"]["contracts"].pop("perch-mldsa-verifier"))
        chain = self.copy(self.chain, lambda c: (c["code"].pop(entry["address"]), c["views"].pop(
            f"{self.verifiers} fetch_hash --wasm_name perch-mldsa-verifier --version {self.VERSION}")))
        out = self.verify(manifest, chain)
        self.assertNotEqual(out.returncode, 0)
        # Nothing is at its perch/verifiers address, so neither read answers.
        unanswered = [l.strip()[len("ERROR "):].split(": unavailable")[0]
                      for l in out.stdout.splitlines() if l.strip().startswith("ERROR")]
        self.assertEqual((self.failed(out), unanswered),
                         (["manifest: perch/verifiers records the stack's perch-mldsa-verifier"],
                          ["perch-mldsa-verifier code in perch/verifiers",
                           "perch-mldsa-verifier perch/verifiers 0.1.0"]))
        self.assertIn("ok    perch-mldsa-verifier code", out.stdout)

    def test_a_schema_2_record_is_checked_as_its_view(self):
        # It records no verifier entries: the set its contracts derive is its
        # record, and every one of them is checked on chain.
        out = self.verify(manifest_view.lock(self.manifest))
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        for name in ("perch-webauthn-verifier", "perch-mldsa-verifier"):
            self.assertIn(f"ok    manifest: perch/verifiers records the stack's {name}", out.stdout)
            self.assertIn(f"ok    {name} code in perch/verifiers", out.stdout)

    def test_a_record_whose_addresses_are_not_derived_is_refused(self):
        entry = "perch-webauthn-verifier"
        for why, change in {
            f"verifiers.contracts.{entry}.address": lambda m: m["verifiers"]["contracts"][entry].update(
                {"address": self.stack_copy}),
            f"verifiers.contracts.{entry}.sha256": lambda m: m["verifiers"]["contracts"][entry].update({"sha256": "ab" * 32}),
            f"verifiers.contracts.{entry}.name": lambda m: m["verifiers"]["contracts"][entry].update({"name": entry + "@0.1.1"}),
            "contracts.perch-zk-pool.address": lambda m: m["contracts"]["perch-zk-pool"].update(
                {"address": self.factory}),
        }.items():
            with self.subTest(field=why):
                out = self.verify(self.copy(self.manifest, change))
                self.assertNotEqual(out.returncode, 0)
                self.assertIn(why, out.stderr)
                self.assertIn("is not a consistent manifest", out.stderr)
                self.assertEqual(out.stdout, "")


CONTRACT_RELEASE = "stellar-registry/actions/.github/workflows/contract-release.yml"


@unittest.skipUnless(shutil.which("jq"), "jq not on PATH")
class BootstrapRegistry(unittest.TestCase):
    """scripts/bootstrap-registry.sh all, in a copy of the checkout whose
    pins name synthetic wasm, against a fake `stellar` whose ledger has every
    step done but the perch names, and which refuses every submission: --send
    fails at the first refused one. It serves testnet's code from a directory.
    A fake `gh` attests only the hashes in FAKE_ATTESTED, signed by
    FAKE_SIGNER, and a fake `curl` serves release assets from a directory."""

    TIER0 = ("perch-doc-compiler", "perch-interpreter", "perch-spending-limit", "perch-ed25519-verifier")
    VERIFIERS = ("perch-ed25519-verifier", "perch-webauthn-verifier")

    FAKE = r"""#!/usr/bin/env python3
import json, os, shutil, sys
args = sys.argv[1:]
with open(os.environ["FAKE_STATE"]) as f:
    state = json.load(f)
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(args) + "\n")
def opt(name):
    return args[args.index(name) + 1]
if args[:4] == ["ledger", "entry", "fetch", "contract-data"]:
    wasm = state["contracts"].get(opt("--contract"))
    entries = [] if wasm is None else [{"val": {"contract_data": {"val": {"contract_instance": {"executable": {"wasm": wasm}}}}}}]
    print(json.dumps({"entries": entries}))
elif args[:4] == ["ledger", "entry", "fetch", "contract-code"]:
    print(json.dumps({"entries": [{"liveUntilLedgerSeq": 2}], "latestLedger": 1}))
elif args[:2] == ["contract", "build"] and opt("--package") == "perch-constructorless-registry":
    with open(os.path.join(opt("--out-dir"), "perch_constructorless_registry.wasm"), "wb") as f:
        f.write(b"\0asm\1\0\0\0built " + opt("--package").encode())
elif args[:2] == ["contract", "fetch"]:
    src = os.path.join(os.environ["FAKE_TESTNET"], opt("--wasm-hash") + ".wasm")
    if not os.path.isfile(src):
        sys.exit("error: no code " + opt("--wasm-hash"))
    shutil.copy(src, opt("--out-file"))
elif args[:3] == ["contract", "info", "meta"]:
    import hashlib
    with open(opt("--wasm"), "rb") as f:
        print(" • binver: " + state["binver"].get(hashlib.sha256(f.read()).hexdigest(), ""))
elif args[:2] == ["tx", "simulate"]:
    sys.stdin.read(); print("SIMULATED")
elif args[:2] == ["tx", "decode"]:
    sys.stdin.read(); print(json.dumps({"tx": {"tx": {"fee": 100}}}))
elif args[:2] == ["contract", "invoke"]:
    cid, fn = opt("--id"), args[args.index("--") + 1]
    rest = args[args.index("--") + 2:]
    a = dict(zip(rest[::2], rest[1::2]))
    if "--build-only" in args:
        print("UNSIGNED")
    elif "--send=yes" in args:
        sys.exit("error: transaction submission failed")
    elif fn in ("admin", "manager"):
        print('"' + state["role"] + '"')
    elif fn == "current_version":
        print('"1.0.0"')
    elif fn == "fetch_contract_id":
        at = state["names"].get(cid, {}).get(a["--contract-name"])
        if at is None:
            sys.exit("HostError: Error(Contract, #4)")
        print('"' + at + '"')
    elif fn == "fetch_hash":
        # With no version, the name's latest.
        published = state["published"].get(cid, {})
        if "--version" in a:
            h = published.get(a["--wasm_name"] + "@" + a["--version"].strip('"'))
        else:
            h = next((v for k, v in published.items() if k.split("@")[0] == a["--wasm_name"]), None)
        if h is None:
            sys.exit("HostError: Error(Contract, #1)")
        print('"' + h + '"')
    elif fn == "publish_hash":
        print("null")
    elif fn == "deploy":
        # A named deploy lands at deployer(perch, sha256(name)).
        print('"' + state["deploy_at"][a["--contract_name"]] + '"')
    elif fn == "verifier_registry":
        # Only a compiler that resolves verifier names has the view.
        if "verifier_registry" not in state:
            sys.exit("HostError: Error(WasmVm, MissingValue)")
        print('"' + state["verifier_registry"] + '"')
    elif fn == "infra":
        print(json.dumps(state["infra"]))
    elif fn == "get_context_rules_count":
        print(len(state["rules"].get(cid, [])))
    elif fn == "get_context_rule":
        print(json.dumps(state["rules"][cid][int(a["--context_rule_id"])]))
    elif fn in ("compile_doc", "apply_doc"):
        # A stand-in for the document hash: sha256 of its sorted JSON.
        import hashlib
        doc = json.loads(bytes.fromhex(a["--doc_json"]))
        h = hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        print(json.dumps({"doc_hash": h}) if fn == "compile_doc" else '"' + h + '"')
    elif fn == "revision":
        print("1")
    else:
        sys.exit("unexpected invoke " + fn)
else:
    sys.exit("unexpected call " + " ".join(args))
"""

    # `gh attestation verify <file> ...`: a verified build of FAKE_SOURCE's
    # main when the file's hash is in FAKE_ATTESTED and the signer asked for
    # is FAKE_SIGNER.
    FAKE_GH = r"""#!/usr/bin/env python3
import hashlib, json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_GH_LOG"], "a") as f:
    f.write(json.dumps(args) + "\n")
if args[:2] != ["attestation", "verify"]:
    sys.exit("unexpected gh " + " ".join(args))
with open(args[2], "rb") as f:
    digest = hashlib.sha256(f.read()).hexdigest()
signer = args[args.index("--signer-workflow") + 1]
if digest not in os.environ.get("FAKE_ATTESTED", "").split() or signer != os.environ["FAKE_SIGNER"]:
    sys.exit("Error: failed to fetch attestations for subject: sha256:" + digest)
print(json.dumps([{"verificationResult": {"signature": {"certificate": {
    "sourceRepositoryURI": os.environ.get("FAKE_SOURCE", "https://github.com/stellar-registry/perch"),
    "sourceRepositoryRef": "refs/heads/main", "sourceRepositoryDigest": "ab" * 20}}}}]))
"""

    # `curl -fsSL --retry 3 -o <out> <url>` for a release asset under FAKE_RELEASES.
    FAKE_CURL = r"""#!/usr/bin/env python3
import os, shutil, sys
args = sys.argv[1:]
url = args[-1]
with open(os.environ["FAKE_CURL_LOG"], "a") as f:
    f.write(url + "\n")
prefix = "https://github.com/stellar-registry/perch/releases/download/"
src = os.path.join(os.environ["FAKE_RELEASES"], url[len(prefix):]) if url.startswith(prefix) else ""
if "-o" not in args or not os.path.isfile(src):
    sys.stderr.write("curl: (22) The requested URL returned error: 404\n")
    sys.exit(22)
shutil.copy(src, args[args.index("-o") + 1])
"""

    @staticmethod
    def wasm(name):
        return b"\0asm\1\0\0\0" + name.encode()

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        bin_dir = os.path.join(self.dir, "bin")
        os.makedirs(bin_dir)
        for name, text in (("stellar", self.FAKE), ("gh", self.FAKE_GH), ("curl", self.FAKE_CURL)):
            with open(os.path.join(bin_dir, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(bin_dir, name), 0o755)
        # The checkout the script runs from: its registry.path, with the
        # manifest and the account's pins naming synthetic wasm.
        self.checkout = os.path.join(self.dir, "checkout")
        for rel in ("scripts/bootstrap-registry.sh", "scripts/derive-id.py", "scripts/manifest-view.py", "deployments/testnet.json",
                    "deployments/pending-registry.json", "crates/perch-smart-account/wasm/registry.path",
                    "crates/perch-smart-account/wasm/verifiers.path", "crates/perch-constructorless-registry/Cargo.toml"):
            os.makedirs(os.path.dirname(os.path.join(self.checkout, rel)), exist_ok=True)
            shutil.copy2(os.path.join(REPO, rel), os.path.join(self.checkout, rel))
        self.hash = {n: hashlib.sha256(self.wasm(n)).hexdigest()
                     for n in (*self.TIER0, *self.VERIFIERS, "perch-constructorless-registry", "perch-account")}
        with open(os.path.join(self.checkout, "crates", "perch-constructorless-registry", "Cargo.toml")) as f:
            self.registry_version = re.search(r'(?m)^version = "(.*)"$', f.read()).group(1)
        manifest_file = os.path.join(self.checkout, "deployments", "testnet.json")
        with open(manifest_file) as f:
            manifest = json.load(f)
        manifest["contracts"]["perch-account"]["sha256"] = self.hash["perch-account"]
        manifest["registry"]["wasm_hash"] = self.hash["perch-constructorless-registry"]
        for n in self.VERIFIERS:
            manifest["contracts"][n]["sha256"] = self.hash[n]
        for n in self.TIER0:
            manifest["contracts"][n]["sha256"] = self.hash[n]
            pin = os.path.join(self.checkout, "crates", "perch-smart-account", "wasm", n + ".sha256")
            if os.path.exists(os.path.join(REPO, "crates", "perch-smart-account", "wasm", n + ".sha256")):
                with open(pin, "w") as f:
                    f.write(self.hash[n] + "\n")
        manifest = rederive(manifest)
        with open(manifest_file, "w") as f:
            json.dump(manifest, f)
        self.versions = {n: manifest["contracts"][n]["version"] for n in (*self.TIER0, *self.VERIFIERS)}

        # Release assets, and the account and registry files a run is given.
        self.releases = os.path.join(self.dir, "releases")
        for n, v in [*self.versions.items(), ("perch-account", "9.9.9"), ("perch-constructorless-registry", "9.9.9")]:
            self.release(n, v, self.wasm(n))
        self.author = None
        self.account = os.path.join(self.dir, "perch_account.wasm")
        self.registry = os.path.join(self.dir, "perch_constructorless_registry.wasm")
        for path, n in ((self.account, "perch-account"), (self.registry, "perch-constructorless-registry")):
            with open(path, "wb") as f:
                f.write(self.wasm(n))
        # The code testnet runs, by hash: the account and the registry.
        self.testnet = os.path.join(self.dir, "testnet")
        os.makedirs(self.testnet)
        for n in ("perch-account", "perch-constructorless-registry"):
            with open(os.path.join(self.testnet, self.hash[n] + ".wasm"), "wb") as f:
                f.write(self.wasm(n))

        t = PASSPHRASES["testnet"]
        derive = lambda *a: run(["python3", DERIVE_ID, *a], REPO).stdout.strip()
        self.source = "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H"  # ed25519 key 0x01 * 32, no secret anywhere
        root, perch, constructorless = derive("chain", t).split()
        _, _, verifiers = derive("chain", t, os.path.join(REPO, "crates", "perch-smart-account", "wasm", "verifiers.path")).split()
        self.perch, self.constructorless, self.verifiers = perch, constructorless, verifiers
        self.at = {n: derive("content", constructorless, self.hash[n], t) for n in self.TIER0}
        self.vat = {n: derive("content", verifiers, self.hash[n], t) for n in self.VERIFIERS}
        author = derive("name", self.source, "perch-author", t)
        self.author_id = author
        self.names = [n for n, c in manifest["contracts"].items() if c.get("address") and n not in self.TIER0]
        self.state = {
            "role": self.source,
            "contracts": {root: "e" * 64, perch: "e" * 64, constructorless: self.hash["perch-constructorless-registry"],
                          verifiers: self.hash["perch-constructorless-registry"],
                          author: self.hash["perch-account"], **{self.at[n]: self.hash[n] for n in self.TIER0},
                          **{self.vat[n]: self.hash[n] for n in self.VERIFIERS}},
            "names": {root: {"perch": perch}, perch: {"constructorless": constructorless, "verifiers": verifiers}},
            "deploy_at": {"constructorless": constructorless, "verifiers": verifiers},
            "published": {perch: {f"perch-constructorless-registry@{self.registry_version}": self.hash["perch-constructorless-registry"]},
                          constructorless: {n + "@" + self.versions[n]: self.hash[n] for n in self.TIER0},
                          verifiers: {n + "@" + self.versions[n]: self.hash[n] for n in self.VERIFIERS}},
            "infra": {"doc_compiler": self.at["perch-doc-compiler"], "interpreter": self.at["perch-interpreter"],
                      "spending_limit": self.at["perch-spending-limit"]},
            "rules": {author: [{"name": "ci-publish", "context_type": {"CallContract": constructorless}},
                               {"name": "ci-publish-verifiers", "context_type": {"CallContract": verifiers}}]},
            "binver": {self.hash["perch-constructorless-registry"]: self.registry_version},
        }
        self.state_file = os.path.join(self.dir, "state.json")
        self.save()
        self.log_file = os.path.join(self.dir, "log")
        self.gh_log = os.path.join(self.dir, "gh-log")
        self.curl_log = os.path.join(self.dir, "curl-log")
        for log in (self.log_file, self.gh_log, self.curl_log):
            open(log, "w").close()
        self.env = {**os.environ, "PATH": bin_dir + os.pathsep + os.environ["PATH"],
                    "FAKE_STATE": self.state_file, "FAKE_LOG": self.log_file, "FAKE_GH_LOG": self.gh_log,
                    "FAKE_CURL_LOG": self.curl_log, "FAKE_RELEASES": self.releases, "FAKE_TESTNET": self.testnet,
                    "FAKE_ATTESTED": " ".join(self.hash.values()), "FAKE_SIGNER": CONTRACT_RELEASE,
                    "STELLAR_RPC_URL": "http://127.0.0.1:9"}

    def release(self, name, version, data):
        d = os.path.join(self.releases, f"{name}-v{version}")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, f"{name}_v{version}.wasm"), "wb") as f:
            f.write(data)

    def save(self):
        with open(self.state_file, "w") as f:
            json.dump(self.state, f)

    def attest_only(self, *names):
        self.env["FAKE_ATTESTED"] = " ".join(self.hash[n] for n in names)

    def bootstrap(self, *extra, network="testnet", account=True, registry=True):
        acct = ["--account-wasm", self.account] if account else []
        reg = ["--constructorless-wasm", self.registry] if registry else []
        return subprocess.run([os.path.join(self.checkout, "scripts", "bootstrap-registry.sh"), "--network", network,
                               "--source", self.source, *acct, *reg, "--no-nido", "all", *extra],
                              capture_output=True, text=True, env=self.env)

    def fetched(self):
        """The hash of each `stellar contract fetch` from testnet."""
        with open(self.log_file) as f:
            return [c[c.index("--wasm-hash") + 1] for c in map(json.loads, f) if c[:2] == ["contract", "fetch"]]

    def submissions(self):
        with open(self.log_file) as f:
            return [c for c in map(json.loads, f) if "--send=yes" in c]

    def verified(self):
        """The sha256 of each file `gh attestation verify` was asked about."""
        with open(self.gh_log) as f:
            calls = [json.loads(line) for line in f]
        out = []
        for c in calls:
            with open(c[2], "rb") as w:
                out.append(hashlib.sha256(w.read()).hexdigest())
        return out

    def test_a_dry_run_plans_every_name(self):
        out = self.bootstrap()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("all done", out.stderr)
        self.assertEqual(self.submissions(), [])
        for n in self.names:
            self.assertIn(n + " -> ", out.stderr)

    def test_a_missing_verifiers_registry_is_planned_and_stops_the_run(self):
        del self.state["names"][self.perch]["verifiers"]
        del self.state["contracts"][self.verifiers]
        self.save()
        out = self.bootstrap()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("simulated: verifiers -> " + self.verifiers, out.stderr)
        self.assertIn("remaining, in order:", out.stderr)
        self.assertEqual(self.submissions(), [])

    def test_seed_verifiers_plans_each_verifiers_first_publish_and_deploy(self):
        self.state["published"][self.verifiers] = {}
        for n in self.VERIFIERS:
            del self.state["contracts"][self.vat[n]]
        self.save()
        out = self.bootstrap()
        self.assertEqual(out.returncode, 0, out.stderr)
        for n in self.VERIFIERS:
            self.assertIn(f"{n} {self.versions[n]} in verifiers: first publish of its released hash {self.hash[n]}", out.stderr)
            self.assertIn(f'deploy_stateless("{n}", "{self.versions[n]}") -> {self.vat[n]}', out.stderr)
        self.assertEqual(self.submissions(), [])

    def author_doc(self):
        """A fresh perch author's planned document, its first signer."""
        del self.state["contracts"][self.author_id]
        del self.state["rules"][self.author_id]
        self.save()
        out = self.bootstrap()
        self.assertEqual(out.returncode, 0, out.stderr)
        with open(os.path.join(self.checkout, "target", "bootstrap-registry", "testnet", "perch-author.json")) as f:
            return json.load(f)["signers"][0], out.stderr

    def test_an_author_names_its_verifier_where_the_compiler_resolves_names(self):
        self.state["verifier_registry"] = self.verifiers
        signer, err = self.author_doc()
        self.assertEqual(signer["verifier"], self.vat["perch-ed25519-verifier"])
        self.assertEqual(signer["verifier-name"], "perch-ed25519-verifier@" + self.versions["perch-ed25519-verifier"])
        self.assertIn("admin signer External(ed25519 verifier " + self.vat["perch-ed25519-verifier"], err)

    def test_with_an_earlier_compiler_an_author_names_its_verifier_by_contract_id(self):
        signer, err = self.author_doc()
        self.assertEqual(signer["verifier"], self.at["perch-ed25519-verifier"])
        self.assertNotIn("verifier-name", signer)
        self.assertIn("admin signer External(ed25519 verifier " + self.at["perch-ed25519-verifier"], err)

    def test_a_new_perch_authors_document_holds_ci_publish_verifiers(self):
        self.author_doc()
        with open(os.path.join(self.checkout, "target", "bootstrap-registry", "testnet", "perch-author.json")) as f:
            rules = {r["name"]: r for r in json.load(f)["rules"]}
        self.assertEqual(list(rules), ["admin", "ci-publish", "admin-registry", "ci-publish-verifiers"])
        ci = rules["ci-publish"]
        # ci-publish on perch/verifiers, with publish_hash alone.
        self.assertEqual(rules["ci-publish-verifiers"], {
            **ci, "name": "ci-publish-verifiers", "scope": {"type": "contract", "address": self.verifiers},
            "functions": ["publish_hash"]})
        self.assertEqual(ci["scope"]["address"], self.constructorless)
        self.assertIn("not-after-ledger", ci)

    def test_an_author_from_before_ci_publish_verifiers_is_left_alone(self):
        # Its admin applies the committed document (docs/deploy/README.md).
        self.state["rules"][self.author_id] = [
            r for r in self.state["rules"][self.author_id] if r["name"] != "ci-publish-verifiers"]
        self.save()
        out = self.bootstrap("--ci-key", self.source, "--ci-expiry-ledger", "123")
        self.assertEqual(out.returncode, 0, out.stderr)
        note, = [line for line in out.stderr.splitlines() if "ci-publish-verifiers" in line and "has no" in line]
        self.assertIn("perch author " + self.author_id + " has no ci-publish-verifiers on " + self.verifiers, note)
        self.assertIn("testdata/deploy/perch-author-testnet.json", note)
        # A warning, never a planned step: nothing is left for a rerun to do.
        self.assertNotIn(" ->", note)
        self.assertNotIn("apply_doc", out.stderr)
        self.assertIn("all done", out.stderr)
        self.assertFalse(os.path.exists(os.path.join(
            self.checkout, "target", "bootstrap-registry", "testnet", "perch-author.json")))
        self.assertEqual(self.submissions(), [])

    def test_a_refused_submission_fails_the_run(self):
        self.assertTrue(self.names)
        out = self.bootstrap("--send")
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertNotIn("done", out.stderr)
        self.assertEqual(len(self.submissions()), 1)

    def test_the_registry_and_the_account_are_verified_against_the_release_build_of_main(self):
        out = self.bootstrap()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(self.verified(), [self.hash["perch-constructorless-registry"], self.hash["perch-account"]])
        with open(self.gh_log) as f:
            args = json.loads(f.readline())
        self.assertEqual(dict(zip(args[3::2], args[4::2])), {
            "--owner": "stellar-registry",
            "--signer-workflow": CONTRACT_RELEASE,
            "--source-ref": "refs/heads/main", "--format": "json"})
        self.assertIn("perch-account " + self.hash["perch-account"] + " is attested", out.stderr)
        self.assertIn("perch-constructorless-registry " + self.hash["perch-constructorless-registry"] + " is attested", out.stderr)

    def test_an_unattested_account_stops_before_anything_runs(self):
        self.attest_only("perch-constructorless-registry")
        out = self.bootstrap("--send")
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertIn("perch-account " + self.hash["perch-account"], out.stderr)
        self.assertIn("has no attestation", out.stderr)
        self.assertNotIn("done", out.stderr)
        self.assertEqual(self.submissions(), [])

    def test_a_build_of_another_repository_is_not_attested(self):
        self.env["FAKE_SOURCE"] = "https://github.com/stellar-registry/nido"
        out = self.bootstrap()
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertIn("not as a build of https://github.com/stellar-registry/perch", out.stderr)

    def test_allow_unattested_uses_the_named_wasm_loudly(self):
        self.attest_only("perch-constructorless-registry")
        out = self.bootstrap("--allow-unattested", "perch-account")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("all done", out.stderr)
        self.assertIn("UNATTESTED: perch-account " + self.hash["perch-account"], out.stderr)
        self.assertIn("--allow-unattested perch-account", out.stderr)

    def test_allow_unattested_covers_only_the_names_it_lists(self):
        self.attest_only()
        out = self.bootstrap("--allow-unattested", "perch-account")
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertIn("perch-constructorless-registry " + self.hash["perch-constructorless-registry"], out.stderr)
        self.assertIn("has no attestation", out.stderr)
        out = self.bootstrap("--allow-unattested", "perch-account", "--allow-unattested", "perch-constructorless-registry")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("UNATTESTED: perch-constructorless-registry", out.stderr)

    def test_allow_unattested_names_only_wasm_the_script_uses(self):
        out = self.bootstrap("--allow-unattested", "perch-recovery")
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertIn("got perch-recovery", out.stderr)

    def test_mainnet_refuses_allow_unattested(self):
        for extra in ((), ("--send", "--i-mean-mainnet")):
            out = self.bootstrap("--allow-unattested", "perch-account", *extra, network="mainnet")
            self.assertNotEqual(out.returncode, 0, out.stderr)
            self.assertIn("--allow-unattested is refused with --network mainnet", out.stderr)
        self.assertEqual(self.verified(), [])
        self.assertEqual(self.submissions(), [])

    def test_by_default_the_account_and_the_registry_are_the_testnet_deployments(self):
        out = self.bootstrap(account=False, registry=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("all done", out.stderr)
        self.assertEqual(self.fetched(), [self.hash["perch-constructorless-registry"], self.hash["perch-account"]])
        self.assertEqual(self.verified(), [self.hash["perch-constructorless-registry"], self.hash["perch-account"]])

    def test_the_testnet_deployments_account_carries_its_deploy_stack_attestation(self):
        self.env["FAKE_SIGNER"] = "stellar-registry/perch/.github/workflows/release.yml"
        out = self.bootstrap(account=False, registry=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("perch-account " + self.hash["perch-account"]
                      + " is attested: built by stellar-registry/perch/.github/workflows/release.yml", out.stderr)
        self.env["FAKE_SIGNER"] = "stellar-registry/perch/.github/workflows/other.yml"
        out = self.bootstrap(account=False, registry=False)
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertIn("has no attestation", out.stderr)

    def test_testnet_bytes_that_are_not_the_recorded_hash_stop(self):
        with open(os.path.join(self.testnet, self.hash["perch-account"] + ".wasm"), "wb") as f:
            f.write(self.wasm("something else"))
        out = self.bootstrap(account=False)
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertIn("perch-account is not " + self.hash["perch-account"], out.stderr)
        self.assertNotIn(self.hash["perch-account"], self.verified())

    def test_a_testnet_deployment_in_another_registry_is_refused(self):
        manifest_file = os.path.join(self.checkout, "deployments", "testnet.json")
        with open(manifest_file) as f:
            manifest = json.load(f)
        manifest["registry"]["id"] = self.perch
        with open(manifest_file, "w") as f:
            json.dump(rederive(manifest), f)
        out = self.bootstrap(account=False)
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertIn("but registry.path derives " + self.constructorless + " on testnet", out.stderr)
        self.assertEqual(self.fetched(), [])

    def test_building_the_account_needs_allow_unattested(self):
        out = self.bootstrap("--account-wasm", "build", account=False)
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertIn("--account-wasm build: only off mainnet, with --allow-unattested perch-account", out.stderr)
        self.assertNotIn("building perch-account", out.stderr)

    def test_an_account_release_tag_downloads_its_asset(self):
        out = self.bootstrap("--account-wasm", "perch-account-v9.9.9", account=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        with open(self.curl_log) as f:
            self.assertEqual(f.read().split(), [
                "https://github.com/stellar-registry/perch/releases/download/perch-account-v9.9.9/perch-account_v9.9.9.wasm"])
        self.assertEqual(self.verified(), [self.hash["perch-constructorless-registry"], self.hash["perch-account"]])

    def test_a_missing_release_or_a_wrong_tag_stops(self):
        for value, says in (("perch-account-v1.2.3", "could not download perch-account-v1.2.3"),
                            ("perch-recovery-v1.2.3", "neither a file, a perch-account-vX.Y.Z release tag nor build")):
            out = self.bootstrap("--account-wasm", value, account=False)
            self.assertNotEqual(out.returncode, 0, out.stderr)
            self.assertIn(says, out.stderr)
        self.assertNotIn(self.hash["perch-account"], self.verified())

    def test_a_registry_release_tag_is_downloaded_verified_and_published_at_its_binver(self):
        del self.state["published"][self.perch]
        self.state["binver"][self.hash["perch-constructorless-registry"]] = "9.9.9"
        self.save()
        out = self.bootstrap("--constructorless-wasm", "perch-constructorless-registry-v9.9.9", registry=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        with open(self.curl_log) as f:
            self.assertEqual(f.read().split(), [
                "https://github.com/stellar-registry/perch/releases/download/perch-constructorless-registry-v9.9.9/perch-constructorless-registry_v9.9.9.wasm"])
        self.assertIn(self.hash["perch-constructorless-registry"], self.verified())
        self.assertRegex(out.stderr, r'publish_hash\("perch-constructorless-registry", C[A-Z2-7]{55}, '
                         + self.hash["perch-constructorless-registry"] + r', "9\.9\.9"\)')

    def test_constructorless_must_run_the_registry_code_given(self):
        other = hashlib.sha256(self.wasm("something else")).hexdigest()
        self.release("perch-constructorless-registry", "9.9.10", self.wasm("something else"))
        self.env["FAKE_ATTESTED"] += " " + other
        self.state["binver"][other] = "9.9.10"
        self.save()
        out = self.bootstrap("--constructorless-wasm", "perch-constructorless-registry-v9.9.10", registry=False)
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertIn("constructorless does not run " + other, out.stderr)

    def test_building_the_registry_needs_allow_unattested(self):
        out = self.bootstrap("--constructorless-wasm", "build", registry=False)
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertIn("--constructorless-wasm build: only off mainnet", out.stderr)
        self.assertNotIn("building perch-constructorless-registry", out.stderr)
        built = b"\0asm\1\0\0\0built perch-constructorless-registry"
        self.state["contracts"][self.constructorless] = hashlib.sha256(built).hexdigest()
        self.state["contracts"][self.verifiers] = hashlib.sha256(built).hexdigest()
        self.state["published"][self.perch] = {}
        self.state["binver"][hashlib.sha256(built).hexdigest()] = self.registry_version
        self.save()
        out = self.bootstrap("--constructorless-wasm", "build", "--allow-unattested", "perch-constructorless-registry",
                             registry=False)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("building perch-constructorless-registry from this checkout", out.stderr)
        self.assertIn("UNATTESTED: perch-constructorless-registry " + hashlib.sha256(built).hexdigest(), out.stderr)

    def test_an_existing_author_may_resolve_earlier_tier0_in_constructorless(self):
        t = PASSPHRASES["testnet"]
        old = {k: hashlib.sha256(self.wasm("old " + k)).hexdigest() for k in self.state["infra"]}
        at = {k: run(["python3", DERIVE_ID, "content", self.constructorless, h, t], REPO).stdout.strip() for k, h in old.items()}
        self.state["infra"] = at
        self.state["contracts"].update({at[k]: old[k] for k in at})
        self.save()
        out = self.bootstrap()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("resolves earlier tier-0 in " + self.constructorless, out.stderr)
        # An address constructorless never deployed is refused.
        self.state["contracts"][at["interpreter"]] = old["doc_compiler"]
        self.save()
        out = self.bootstrap()
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertIn(at["interpreter"] + " is not a contract constructorless", out.stderr)

    def test_a_tier0_still_to_seed_is_downloaded_and_verified(self):
        n = "perch-interpreter"
        del self.state["contracts"][self.at[n]]
        self.save()
        self.attest_only("perch-constructorless-registry", "perch-account")
        out = self.bootstrap()
        self.assertNotEqual(out.returncode, 0, out.stderr)
        self.assertIn(f"{n} {self.hash[n]}", out.stderr)
        self.assertIn("has no attestation", out.stderr)
        with open(self.curl_log) as f:
            self.assertEqual(f.read().split(), [
                f"https://github.com/stellar-registry/perch/releases/download/{n}-v{self.versions[n]}/{n}_v{self.versions[n]}.wasm"])
        self.attest_only("perch-constructorless-registry", "perch-account", n)
        out = self.bootstrap()
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn(f"deploy_stateless(\"{n}\"", out.stderr)
        self.assertEqual(sorted(set(self.verified())),
                         sorted({self.hash["perch-constructorless-registry"], self.hash["perch-account"], self.hash[n]}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
