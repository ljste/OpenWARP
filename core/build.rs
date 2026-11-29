fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        cc::Build::new()
            .file("windows_guard.c")
            .compile("openwarp_guard");
        println!("cargo:rustc-link-lib=fwpuclnt");
        println!("cargo:rustc-link-lib=uuid");
        println!("cargo:rerun-if-changed=windows_guard.c");
        return;
    }
    cc::Build::new()
        .file("dns.m")
        .flag("-fobjc-arc")
        .compile("openwarp_dns");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=framework=SystemConfiguration");
    println!("cargo:rerun-if-changed=dns.m");
}
