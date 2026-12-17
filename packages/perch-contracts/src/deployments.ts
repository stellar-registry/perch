// GENERATED FILE — do not edit by hand. Regenerate with
// scripts/bindings-contracts.sh from deployments/testnet.json.

import type { Deployment } from "./deployment.js";

export const testnet: Deployment = {
  "schema": 1,
  "network": "testnet",
  "network_passphrase": "Test SDF Network ; September 2015",
  "rpc_url": "https://soroban-testnet.stellar.org",
  "channel": "beta",
  "deployed_at": "2026-12-17T21:28:21Z",
  "deployed_ledger": 6303836,
  "source": {
    "commit": "d06f36baa686660ea65631aab38d6de6f07d94d8",
    "dirty": false
  },
  "toolchain": {
    "builder": "scaffold",
    "rustc": "rustc 1.99.1 (58cf8f9c3 2026-10-13)",
    "stellar": "stellar 28.0.0-aha.0 (70667cde89632b363d1c8dfb84ff698cbb646988)",
    "scaffold": "scaffold 0.0.27 (stellar-scaffold-cli-v0.0.27-0-g6f1f06c3e8d2cf82573ec214b20d1550e9ce326b)"
  },
  "registry": {
    "id": "CDZGU4AIND6QRCGAN72I7DCS2EKRZ76JSKYY7KKJR4CG5IR2AMFIBZTM",
    "wasm_hash": "0acc4da2b0b44b70988fe9a3b64b31e7ace166e5a949e9e6846f72c6ce93c055",
    "admin": "GAMPJROHOAW662FINQ4XQOY2ULX5IEGYXCI4SMZYE75EHQBR6PSTJG3M",
    "manager": "GAMPJROHOAW662FINQ4XQOY2ULX5IEGYXCI4SMZYE75EHQBR6PSTJG3M",
    "root": "CAAXJETKPYAATU4HVVQUTE2FFBULNFGZNEOC3MS635U5K3GZLAY2HI4M"
  },
  "verifiers": {
    "id": "CCHJ7RWPMO33JB5PS74B64N4LVTWCGLEMH5IAKYCV32X56MXGYLHN5HW",
    "wasm_hash": "0acc4da2b0b44b70988fe9a3b64b31e7ace166e5a949e9e6846f72c6ce93c055",
    "admin": "GAMPJROHOAW662FINQ4XQOY2ULX5IEGYXCI4SMZYE75EHQBR6PSTJG3M",
    "manager": "GAMPJROHOAW662FINQ4XQOY2ULX5IEGYXCI4SMZYE75EHQBR6PSTJG3M",
    "root": "CAAXJETKPYAATU4HVVQUTE2FFBULNFGZNEOC3MS635U5K3GZLAY2HI4M",
    "contracts": {
      "perch-ed25519-verifier": {
        "version": "10.0.3",
        "sha256": "019639007ca1ed13cc0a584734eb4deb8e8daba575bd976db17c3b33fe38b7fe",
        "bytes": 1863,
        "name": "perch-ed25519-verifier@10.0.3",
        "address": "CB56PBTP4NNJHBC2MJ25LNQVMUTRB6IUQHM4OZCJIKYB7IQB3MMKXEQI"
      },
      "perch-webauthn-verifier": {
        "version": "0.1.3",
        "sha256": "5544d316407718809b0b22fd2389dc574d2decc9d3be0992ad0fd7ccdbc25840",
        "bytes": 11825,
        "name": "perch-webauthn-verifier@0.1.3",
        "address": "CB5OHHMFCANLWLHXROFNUA2EBOBR6VCBIIT7YNQD6DM4TFVGBGEFFHTS"
      },
      "perch-mldsa-verifier": {
        "version": "0.2.0",
        "sha256": "a5f7b4e82219d386bdf33611b43706295ea243a6b8e35d27b3a793966f9c3a7c",
        "bytes": 2759,
        "name": "perch-mldsa-verifier@0.2.0",
        "address": "CACOWV5F3DGV2GLGSS2HFV66WFLCHG3Z26X2EAWGV4JVEDDLKZ267I2J"
      }
    }
  },
  "zk": {
    "circuit_id": "9e39c41f4f35aad43e64b255dfe3ba13f10e8c9d36d6f56fce23c2d97c0a0b4a",
    "tree_depth": 32,
    "circuit_manifest": "circuits/manifest.json"
  },
  "contracts": {
    "perch-doc-compiler": {
      "version": "0.5.0",
      "wasm": "perch_doc_compiler.wasm",
      "sha256": "8d39e12b0cc86ab00f05cf2f05ea901884d56b49bea2ecaaf7258cefcde95811",
      "bytes": 117552,
      "tier": 0,
      "pins": {},
      "address": "CDWSA2AGDRG7BSOO7SYKTRC4D7D5TMY346GQ3FDT44NZBZ45OFY6PAD5"
    },
    "perch-interpreter": {
      "version": "0.2.0",
      "wasm": "perch_interpreter.wasm",
      "sha256": "668a8ea48deb16a54448435f4576dce09fe85b0b573c042eef54ac5b0bcf6e45",
      "bytes": 19031,
      "tier": 0,
      "pins": {},
      "address": "CC6HX5JUB326BHVXKUQYHBCLIOUD6XL7DMVWTL5GVP6QCYLH3JZ42GYC"
    },
    "perch-spending-limit": {
      "version": "0.1.5",
      "wasm": "perch_spending_limit.wasm",
      "sha256": "05fc411729f6f727f1a7839ddd5988ef6b369f1a2f63c8ed54829e518eb83647",
      "bytes": 13945,
      "tier": 0,
      "pins": {},
      "address": "CBFXAZBNU47SW7TFPVUNBIBTYMKLO5VEGWJTKAMDRHAB2XE3FO4OAW4N"
    },
    "perch-ed25519-verifier": {
      "version": "10.0.3",
      "wasm": "perch_ed25519_verifier.wasm",
      "sha256": "019639007ca1ed13cc0a584734eb4deb8e8daba575bd976db17c3b33fe38b7fe",
      "bytes": 1863,
      "tier": 0,
      "pins": {},
      "address": "CAMUVWZGKEIGKDYQE55X4X4GRITEDW3BOFYWQSG6GGPOD4KBQF7HUUSS"
    },
    "perch-webauthn-verifier": {
      "version": "0.1.3",
      "wasm": "perch_webauthn_verifier.wasm",
      "sha256": "5544d316407718809b0b22fd2389dc574d2decc9d3be0992ad0fd7ccdbc25840",
      "bytes": 11825,
      "tier": 0,
      "pins": {},
      "address": "CD5KNZFUMGDZWFBPQPI5WEGBBRF7YYR2CVSYNF6BRSWCAHPQJW7LCQ4S"
    },
    "perch-zk-pool": {
      "version": "0.2.1",
      "wasm": "perch_zk_pool.wasm",
      "sha256": "c9f6c6ee50dbc9fc9fb889f77d071ecdcda5c01eac5e37805ee0f9f6de9ea4fa",
      "bytes": 27027,
      "tier": 0,
      "pins": {},
      "address": "CD5M5Z3VJBCJF5XDITG4PRND6JY2EVHLXJ4E3PJKFUQ4Y6QMU7N4TGV5"
    },
    "perch-zk-adapter": {
      "version": "0.2.1",
      "wasm": "perch_zk_adapter.wasm",
      "sha256": "9dbd5669f93a909afbf3bc9dc4d5a997f1a3ad33f0df659d84bf5d2c694150fb",
      "bytes": 57020,
      "tier": 0,
      "pins": {},
      "address": "CBTMUZQ6MCHMOOQJ6LQCTF2NEY3X65LBD3JDMMX2GTNLM3QSXMHKIYRG"
    },
    "perch-recovery": {
      "version": "0.3.0",
      "wasm": "perch_recovery.wasm",
      "sha256": "3459ac15c968e28390c1f964a67921e3b17174f649e93bb26094584ab2f50444",
      "bytes": 68143,
      "tier": 0,
      "pins": {},
      "address": "CA2775R2DBMJPLCK5TYW5PIOKCHIZGWICQ5GXBGAKNOOAFSQLOOGFEJW"
    },
    "perch-mldsa-verifier": {
      "version": "0.2.0",
      "wasm": "perch_mldsa_verifier.wasm",
      "sha256": "a5f7b4e82219d386bdf33611b43706295ea243a6b8e35d27b3a793966f9c3a7c",
      "bytes": 2759,
      "tier": 0,
      "pins": {},
      "address": "CCULC2T2DBF7JAR2GBFLEPG66HMGMVE5SP66CUAVH7HRL2QA5GRIBDIQ"
    },
    "perch-account": {
      "version": "0.7.0",
      "wasm": "perch_account.wasm",
      "sha256": "284d940a78f3affbd364c573b6ce8eb63ce074037c93326ff9ee398a1ed6efb6",
      "bytes": 114651,
      "tier": 1,
      "pins": {
        "perch-doc-compiler": "8d39e12b0cc86ab00f05cf2f05ea901884d56b49bea2ecaaf7258cefcde95811",
        "perch-interpreter": "668a8ea48deb16a54448435f4576dce09fe85b0b573c042eef54ac5b0bcf6e45",
        "perch-spending-limit": "05fc411729f6f727f1a7839ddd5988ef6b369f1a2f63c8ed54829e518eb83647"
      }
    },
    "perch-account-factory": {
      "version": "0.5.0",
      "wasm": "perch_account_factory.wasm",
      "sha256": "459d6408104dc20a1da97488d55e9f7711209a69827f4fda922e731564babf58",
      "bytes": 4605,
      "tier": 2,
      "pins": {
        "perch-account": "284d940a78f3affbd364c573b6ce8eb63ce074037c93326ff9ee398a1ed6efb6",
        "perch-webauthn-verifier": "5544d316407718809b0b22fd2389dc574d2decc9d3be0992ad0fd7ccdbc25840"
      },
      "address": "CDRUZWYQNVGCC4H6OADYEQPOAZ6OCCEENQZAB66PZUPOHYJBL3KAKLEW"
    }
  }
}
;
