// GENERATED FILE — do not edit by hand. Regenerate with
// scripts/bindings-contracts.sh from deployments/testnet.json.

import type { Deployment } from "./deployment.js";

export const testnet: Deployment = {
  "schema": 1,
  "network": "testnet",
  "network_passphrase": "Test SDF Network ; September 2015",
  "rpc_url": "https://soroban-testnet.stellar.org",
  "channel": "beta",
  "deployed_at": "2026-12-02T18:17:39Z",
  "deployed_ledger": 6042339,
  "source": {
    "commit": "e844485f0a5abe460916482b033489a4349eebbd",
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
      "version": "0.4.0",
      "wasm": "perch_doc_compiler.wasm",
      "sha256": "c92b48e47e83c333e24db25873418857c255569ff154b53c1e6a27f3a516405e",
      "bytes": 117026,
      "tier": 0,
      "pins": {},
      "address": "CB66WZHQ5XH6BERTN45BYRGTM2GXOQ2ZZMFTJ7IYB4E4K2PLMOAEEXE4"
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
      "version": "0.2.0",
      "wasm": "perch_zk_pool.wasm",
      "sha256": "6960dc976a75366829d2a1dfd90654c713b4cd1c12324bf352fb45e4b754a2a1",
      "bytes": 27027,
      "tier": 0,
      "pins": {},
      "address": "CCJJXQNCLJCSOZ3NLN3XEXM7W2GOW4KNDVUBSRU64NRQX67LXNF5OVWC"
    },
    "perch-zk-adapter": {
      "version": "0.2.0",
      "wasm": "perch_zk_adapter.wasm",
      "sha256": "cd9ac55d7cafa9c544c4b6e6b5e45e3c767cde99885aef78a8965d752edfd6b8",
      "bytes": 57020,
      "tier": 0,
      "pins": {},
      "address": "CB4YSTHEO4BVLH4F3XOZM5RFSFQREMM56V2L7A6SK5CGB6SLQCN7PKOB"
    },
    "perch-recovery": {
      "version": "0.2.0",
      "wasm": "perch_recovery.wasm",
      "sha256": "59efda3e745244965c3139ca87bd7cb4a7f1d0868504833da57326c65485bf43",
      "bytes": 68087,
      "tier": 0,
      "pins": {},
      "address": "CAPP4XYVRWUNXTE44MICR5NV33MJE32JHQM732V3QGS3Z3VZ6MCDLMWB"
    },
    "perch-account": {
      "version": "0.6.0",
      "wasm": "perch_account.wasm",
      "sha256": "b7cbceb23296d8fb4ee06f1aa4fbf05ca2b92479019e498c2f610ecf2581215c",
      "bytes": 109905,
      "tier": 1,
      "pins": {
        "perch-doc-compiler": "c92b48e47e83c333e24db25873418857c255569ff154b53c1e6a27f3a516405e",
        "perch-interpreter": "668a8ea48deb16a54448435f4576dce09fe85b0b573c042eef54ac5b0bcf6e45",
        "perch-spending-limit": "05fc411729f6f727f1a7839ddd5988ef6b369f1a2f63c8ed54829e518eb83647"
      }
    },
    "perch-account-factory": {
      "version": "0.4.0",
      "wasm": "perch_account_factory.wasm",
      "sha256": "f81e560fc672a15acdcb51410048b37769283b9ee3631a0dc579a1c689302503",
      "bytes": 4605,
      "tier": 2,
      "pins": {
        "perch-account": "b7cbceb23296d8fb4ee06f1aa4fbf05ca2b92479019e498c2f610ecf2581215c",
        "perch-webauthn-verifier": "5544d316407718809b0b22fd2389dc574d2decc9d3be0992ad0fd7ccdbc25840"
      },
      "address": "CAWQ35Q5J56MKE47KIEDUNJ63W2NFRWVY3FLUGLZRXAGJTT2BTENDIZB"
    },
    "perch-mldsa-verifier": {
      "version": "0.2.0",
      "wasm": "perch_mldsa_verifier.wasm",
      "sha256": "a5f7b4e82219d386bdf33611b43706295ea243a6b8e35d27b3a793966f9c3a7c",
      "bytes": 2759,
      "tier": 0,
      "pins": {},
      "address": "CCULC2T2DBF7JAR2GBFLEPG66HMGMVE5SP66CUAVH7HRL2QA5GRIBDIQ"
    }
  }
}
;
