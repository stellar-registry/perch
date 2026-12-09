# Changelog

All notable changes to this component are documented here. Contract versions
are the on-chain wasm publishes and `perch-js` versions are the npm releases of
`@stellar-registry/perch`; the format follows [Keep a Changelog](https://keepachangelog.com).

## [0.2.0] - 2026-12-09

### ⚠️ Notes

- Needs protocol 30: `verify` calls the ML-DSA-65 host function (CAP-0087).
- An invalid signature now traps with `Error(Crypto, InvalidInput)`
  instead of returning `false`.
- Keys and signatures are unchanged: the same public key, `key_data`
  (`sha256(pk)`) and `MlDsaSigData` encoding verify as under 0.1.x.

### 🚀 Features

- *(perch-mldsa-verifier)* [**breaking**] Verify with the protocol-30 ML-DSA-65 host function

### 🐛 Bug Fixes

- *(deps)* Const-oid 0.9.6 -> 0.10.3, 0.9.6
- *(deps)* Crate-git-revision 0.0.6, 0.0.9 -> 0.0.9
- *(deps)* Der 0.7.10 -> 0.7.10, 0.8.3
- *(deps)* Heapless 0.8.0 -> 0.9.4
- *(deps)* Keccak 0.1.6 -> 0.1.6, 0.2.2
- *(deps)* Pkcs8 0.10.2 -> 0.10.2, 0.11.0
- *(deps)* Signature 2.2.0 -> 2.2.0, 3.0.0
- *(deps)* Soroban-builtin-sdk-macros 29.0.1 -> 30.0.1
- *(deps)* Soroban-env-common 29.0.1 -> 30.0.1
- *(deps)* Soroban-env-guest 29.0.1 -> 30.0.1
- *(deps)* Soroban-env-host 29.0.1 -> 30.0.1
- *(deps)* Soroban-env-macros 29.0.1 -> 30.0.1
- *(deps)* Soroban-ledger-snapshot 29.0.1 -> 30.0.0
- *(deps)* Soroban-sdk 29.0.1 -> 30.0.0
- *(deps)* Soroban-sdk-macros 29.0.1 -> 30.0.0
- *(deps)* Soroban-spec 29.0.1 -> 30.0.0
- *(deps)* Soroban-spec-rust 29.0.1 -> 30.0.0
- *(deps)* Soroban-wasmi 0.31.1-soroban.29.0.0 -> 29.0.0
- *(deps)* Spki 0.7.3 -> 0.7.3, 0.8.1
- *(deps)* Stellar-strkey 0.0.13, 0.0.16 -> 1.0.0
- *(deps)* Stellar-xdr 28.0.0 -> 30.0.0

## [0.1.0] - 2026-10-22

### 🚀 Features

- Add perch-mldsa-verifier, an ML-DSA-65 verifier for External signers


