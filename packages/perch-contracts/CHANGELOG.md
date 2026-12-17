# Changelog

All notable changes to this component are documented here. Contract versions
are the on-chain wasm publishes and `perch-js` versions are the npm releases of
`@stellar-registry/perch`; the format follows [Keep a Changelog](https://keepachangelog.com).

## [0.2.2] - 2026-12-17

### 💼 Other

- *(testnet)* Recovery stack @ d06f36baa686660ea65631aab38d6de6f07d94d8

## [0.2.1] - 2026-12-03

### 💼 Other

- *(testnet)* Regenerate the bindings for the testnet recovery stack @ e844485f (#204)

## [0.2.0] - 2026-11-20

### 🚀 Features

- *(perch-js)* Follow the account API in the TypeScript packages
- *(account,doc-compiler)* [**breaking**] Name verifiers from perch/verifiers; refuse unverified ones in admin documents (#68)
- Add exact authorization-root constraints to Perch rules (#69)
- *(perch-smart-account)* Rename scoped documents to grants across the account API (#76)
- *(perch-doc-compiler)* Give grant documents their own caps and a compact stored layout (#100)

### 🚜 Refactor

- *(recovery)* [**breaking**] Call the controller through Perch-owned hooks (#65)

## [0.1.2] - 2026-10-22

### 💼 Other

- *(testnet)* Recovery stack @ c135aca277745434f2abf679edd9868c95204b51

## [0.1.1] - 2026-10-21

### 📚 Documentation

- Audit documentation for the recovery stack and policy language (#133)

### 💼 Other

- *(testnet)* Recovery stack @ 4e7ae8044b761c7e7ee8b82d3dd5d135f9905fd5

## [0.1.0] - 2026-10-15

### 🚀 Features

- *(release)* Publish perch-zk, perch-relay, and perch-contracts to npm

### 🐛 Bug Fixes

- Restore CI after the binding/canonical-key fixes: release-stack fixtures + testnet redeploy (#119)

### 💼 Other

- New deployables, pin-ordered stack, manifest pipeline, release-stack harness, packages (epic #99 WS4) (#103)
- *(testnet)* Fresh deployment record of the merged #99 stack, from main's 7ae915d (#112)


