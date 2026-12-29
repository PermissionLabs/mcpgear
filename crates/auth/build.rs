fn main() {
    println!("cargo:rerun-if-changed=src/macos_auth.m");
    println!("cargo:rerun-if-changed=src/macos_keychain.c");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/macos_auth.m")
            .flag("-fobjc-arc")
            .compile("mcpgear_macos_auth");
        cc::Build::new()
            .file("src/macos_keychain.c")
            .compile("mcpgear_macos_keychain");
        println!("cargo:rustc-link-lib=framework=CoreFoundation");
        println!("cargo:rustc-link-lib=framework=Security");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    }
}
