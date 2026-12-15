#!/usr/bin/env python3
"""The view of a deployment manifest every address reader reads: the
schema-1 shape (deployments/<network>.json) with every address derived from
the hashes, offline, by scripts/derive-id.py's derivation:

  contracts.<n>.address   deployer(registry.id, sha256): a `deploy_stateless`
                          content address. Absent for an installed-only
                          contract (the account, which the factory deploys
                          by hash).
  verifiers.contracts     every tier-0 perch-<scheme>-verifier in contracts,
                          at deployer(verifiers.id, sha256) in perch/verifiers
                          and named <n>@<version>. Only when the manifest
                          records perch/verifiers.

Schema 1 stores those addresses beside the hashes. A schema-1 manifest whose
stored address, or stored perch/verifiers entry, disagrees with its
derivation is refused; one that leaves out a verifier its contracts carry
gets it in the view, so scripts/verify-deployment.sh checks it on chain.
Schema 2 (a lockfile no deploy writes yet) stores only the hashes, marks an
installed-only contract `"deploy": "install"`, and records perch/verifiers
without its `contracts`.

  manifest-view.py <manifest>                     the view, as JSON
  manifest-view.py --lock <manifest>              its schema-2 form
  manifest-view.py --dropped <previous> <next>    each entry the previous
      record's view has and the next one's does not, one per line, as
      contracts.<n> or verifiers.contracts.<n> (scripts/deploy-stack.sh
      refuses a record that drops one it was not told to)

scripts/test-release-scripts.py (ManifestView) checks that the view of each
committed manifest, and of its schema-2 form, is that manifest;
packages/perch-artifacts' deploymentView is the TypeScript twin.
"""

import copy
import importlib.util
import json
import os
import re
import sys

_spec = importlib.util.spec_from_file_location(
    "derive_id", os.path.join(os.path.dirname(os.path.abspath(__file__)), "derive-id.py"))
derive_id = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(derive_id)

VERIFIER = re.compile(r"^perch-[a-z0-9]+-verifier$")
DEPLOYS = ("stateless", "install")
# What a schema-1 manifest records for each perch/verifiers entry.
VERIFIER_FIELDS = ("version", "sha256", "bytes", "name", "address")


class ManifestError(ValueError):
    pass


def field(obj, key, where):
    if not isinstance(obj, dict) or key not in obj:
        raise ManifestError(f"{where} has no `{key}`")
    return obj[key]


def content(parent, sha256_hex, passphrase, where):
    if not isinstance(sha256_hex, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256_hex):
        raise ManifestError(f"{where}.sha256 is not a 32-byte lowercase hex hash")
    try:
        return derive_id.deployed(parent, bytes.fromhex(sha256_hex), passphrase)
    except ValueError as e:
        raise ManifestError(f"{where}: {e}") from None


def is_verifier(name, c):
    return bool(VERIFIER.match(name)) and c.get("tier") == 0


def view(doc):
    """The schema-1 view of a schema-1 or schema-2 manifest."""
    schema = field(doc, "schema", "the manifest")
    if schema not in (1, 2):
        raise ManifestError(f"schema {schema!r}: only schema 1 and 2 are read")
    passphrase = field(doc, "network_passphrase", "the manifest")
    registry = field(field(doc, "registry", "the manifest"), "id", "registry")
    problems = []

    contracts = {}
    for name, c in field(doc, "contracts", "the manifest").items():
        where = f"contracts.{name}"
        field(c, "sha256", where)
        if schema == 1:
            out = copy.deepcopy(c)
            if "address" in c:
                want = content(registry, c["sha256"], passphrase, where)
                if c["address"] != want:
                    problems.append(f"{where}.address is {c['address']}, not its content address {want}")
        else:
            deploy = c.get("deploy", "stateless")
            if deploy not in DEPLOYS:
                raise ManifestError(f"{where}.deploy is {deploy!r}, not one of {', '.join(DEPLOYS)}")
            out = {"version": field(c, "version", where), "wasm": name.replace("-", "_") + ".wasm"}
            out.update((k, copy.deepcopy(v)) for k, v in c.items() if k not in ("version", "deploy"))
            if deploy == "stateless":
                out["address"] = content(registry, c["sha256"], passphrase, where)
        contracts[name] = out

    verifiers = None
    if "verifiers" in doc:
        v = doc["verifiers"]
        at = field(v, "id", "verifiers")
        derived = {}
        for name, c in doc["contracts"].items():
            if is_verifier(name, c):
                where = f"contracts.{name}"
                version = field(c, "version", where)
                derived[name] = {"version": version, "sha256": c["sha256"], "bytes": field(c, "bytes", where),
                                 "name": f"{name}@{version}",
                                 "address": content(at, c["sha256"], passphrase, where)}
        stored = v.get("contracts")
        if schema == 2 and stored is not None:
            problems.append("verifiers.contracts: a schema-2 manifest derives it from contracts, and must not record it")
            stored = None
        for name, e in (stored or {}).items():
            where = f"verifiers.contracts.{name}"
            if name not in derived:
                problems.append(f"{where}: contracts carries no tier-0 {name} for perch/verifiers to serve")
                continue
            for k in VERIFIER_FIELDS:
                if e.get(k) != derived[name][k]:
                    problems.append(f"{where}.{k} is {e.get(k)!r}, but the stack's is {derived[name][k]!r}")
        verifiers = {k: copy.deepcopy(x) for k, x in v.items() if k != "contracts"}
        verifiers["contracts"] = derived

    if problems:
        raise ManifestError("\n".join(problems))
    out = {}
    for k, x in doc.items():
        out[k] = 1 if k == "schema" else contracts if k == "contracts" else verifiers if k == "verifiers" \
            else copy.deepcopy(x)
    return out


def lock(doc):
    """The schema-2 form of a manifest: its view with every derived field
    left out."""
    m = view(doc)
    out = {}
    for k, x in m.items():
        if k == "schema":
            out[k] = 2
        elif k == "contracts":
            out[k] = {}
            for name, c in x.items():
                e = {f: v for f, v in c.items() if f not in ("wasm", "address")}
                if "address" not in c:
                    e["deploy"] = "install"
                out[k][name] = e
        elif k == "verifiers":
            out[k] = {f: v for f, v in x.items() if f != "contracts"}
        else:
            out[k] = x
    return out


def entries(doc):
    m = view(doc)
    return [f"contracts.{n}" for n in m["contracts"]] + \
        [f"verifiers.contracts.{n}" for n in m.get("verifiers", {}).get("contracts", {})]


def dropped(previous, following):
    """Each entry the previous record's view has and the next one's lacks."""
    kept = set(entries(following))
    return [e for e in entries(previous) if e not in kept]


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except json.JSONDecodeError as e:
        raise ManifestError(f"{path}: not JSON ({e})") from None


def main(argv):
    if len(argv) == 1 and argv[0] not in ("-h", "--help"):
        return json.dumps(view(load(argv[0])), indent=2)
    if len(argv) == 2 and argv[0] == "--lock":
        return json.dumps(lock(load(argv[1])), indent=2)
    if len(argv) == 3 and argv[0] == "--dropped":
        return "\n".join(dropped(load(argv[1]), load(argv[2])))
    if argv[:1] in (["-h"], ["--help"]):
        print(__doc__.strip())
        sys.exit(0)
    sys.exit("usage: manifest-view.py <manifest>\n"
             "       manifest-view.py --lock <manifest>\n"
             "       manifest-view.py --dropped <previous> <next>")


if __name__ == "__main__":
    try:
        out = main(sys.argv[1:])
        if out:
            print(out)
    except (OSError, ManifestError) as e:
        sys.exit(f"error: {e}")
