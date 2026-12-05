#![forbid(unsafe_code)]

fn main() {
    println!("cargo::rustc-check-cfg=cfg(signet_servil_core)");
    let target = std::env::var("TARGET").unwrap_or_default();
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let endian = std::env::var("CARGO_CFG_TARGET_ENDIAN").unwrap_or_default();
    let ptr = std::env::var("CARGO_CFG_TARGET_POINTER_WIDTH").unwrap_or_default();

    let supported_64 = endian == "little"
        && ptr == "64"
        && matches!(
            (arch.as_str(), os.as_str(), env.as_str()),
            ("x86_64" | "riscv64", "linux", "gnu" | "musl")
                | ("x86_64" | "aarch64" | "riscv64", "none", _)
                | ("aarch64", "linux", "gnu" | "musl")
                | ("aarch64", "macos", _)
        );
    let supported_cortex_m = matches!(target.as_str(), "thumbv8m.main-none-eabi" | "thumbv8m.main-none-eabihf");

    if supported_64 || supported_cortex_m {
        println!("cargo::rustc-cfg=signet_servil_core");
    }
}
