// The contract's wasm gets a 64 KiB stack instead of rustc's 1 MiB default,
// as the other contracts do: every cross-contract call instantiates a fresh VM
// and is charged its whole initial linear memory (docs/recovery/budgets.md,
// "Wasm stack"). The host verifies the signature (`verify_sig_ml_dsa_65`), so
// the contract only decodes and hashes. Measured on 2026-12-08 (rustc 1.99.1,
// soroban-sdk 30.0.0): `verify` passes with a 4 KiB stack. Verifying in guest
// wasm (fips204, in 0.1) needed 122 KiB and linked 256 KiB.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("wasm") {
        println!("cargo:rustc-link-arg-cdylib=-zstack-size=65536");
    }
}
