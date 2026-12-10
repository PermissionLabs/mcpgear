fn main() {
    println!("cargo:rerun-if-changed=src/macos_auth.m");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/macos_auth.m")
            .flag("-fobjc-arc")
            .compile("mcpgear_macos_auth");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    }
}
