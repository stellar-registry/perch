# Changelog

All notable changes to this component are documented here. Contract versions
are the on-chain wasm publishes and `perch-js` versions are the npm releases of
`@stellar-registry/perch`; the format follows [Keep a Changelog](https://keepachangelog.com).

## [0.4.2] - 2026-12-18

### 💼 Other

- *(mainnet)* Recovery stack @ d06f36baa686660ea65631aab38d6de6f07d94d8

## [0.4.1] - 2026-12-17

### 💼 Other

- *(testnet)* Recovery stack @ d06f36baa686660ea65631aab38d6de6f07d94d8

## [0.4.0] - 2026-12-16

### 🚀 Features

- *(manifest)* Read every deployment manifest through its derived view

### 💼 Other

- *(review)* Keep schema-2 lock internal; accept only deploy install
- *(test)* Refuse stored address or wasm in schema-2 manifests

## [0.3.2] - 2026-12-14

### 💼 Other

- *(mainnet)* Recovery stack @ e844485f0a5abe460916482b033489a4349eebbd

## [0.3.1] - 2026-12-03

### 🚀 Features

- *(perch-js)* Follow the account API in the TypeScript packages
- *(smart-account)* Store the rule-eval rule sets the installed rules enforce (#56)
- *(smart-account)* Decide authorizations with rule-eval (#58)
- *(account,doc-compiler)* [**breaking**] Name verifiers from perch/verifiers; refuse unverified ones in admin documents (#68)
- Add exact authorization-root constraints to Perch rules (#69)
- *(perch-doc-compiler)* Give grant documents their own caps and a compact stored layout (#100)

### 🧪 Testing

- Regenerate constants.json, policy.schema.json
- Regenerate diagnostic-events.json
- Regenerate constants.json, policy.schema.json, vectors.json

### 💼 Other

- *(testnet)* Recovery stack @ e844485f0a5abe460916482b033489a4349eebbd

## [0.2.2] - 2026-10-26

### 💼 Other

- *(mainnet)* Recovery stack @ c135aca277745434f2abf679edd9868c95204b51 (#163)

## [0.2.1] - 2026-10-22

### 💼 Other

- *(testnet)* Recovery stack @ c135aca277745434f2abf679edd9868c95204b51

## [0.2.0] - 2026-10-21

### 🚀 Features

- *(perch-registry-resolve)* [**breaking**] Derive the infra registry from the Stellar Registry root; release-path hardening (#146)

### 🐛 Bug Fixes

- *(scripts)* Retry transient RPC errors when fetching deployed wasm

### 💼 Other

- *(testnet)* Recovery stack @ 4e7ae8044b761c7e7ee8b82d3dd5d135f9905fd5

## [0.1.0] - 2026-10-15

### 🚀 Features

- *(spending-limit)* Wire cap composition through apply_doc (#54)
- *(perch-artifacts)* Publish deployments, circuits, vectors, and limits to npm

### 🐛 Bug Fixes

- Restore CI after the binding/canonical-key fixes: release-stack fixtures + testnet redeploy (#119)
- *(perch-program)* Match a string prefix against an argument of any length

### 💼 Other

- Authoritative spec, one recovery statement, and the ZK adapter interface (epic #99 WS1) (#100)
- Constructorless membership pool, real ZK circuit/adapter, reproducible artifacts (epic #99 WS2) (#101)
- New deployables, pin-ordered stack, manifest pipeline, release-stack harness, packages (epic #99 WS4) (#103)
- *(testnet)* Fresh deployment record of the merged #99 stack, from main's 7ae915d (#112)


