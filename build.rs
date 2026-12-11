fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "macos" {
        #[cfg(target_os = "macos")]
        {
            println!("cargo:rerun-if-changed=macos/bridge.m");
            println!("cargo:rerun-if-env-changed=IDIS_BRIDGE_SANITIZER");
            let mut build = cc::Build::new();
            build
                .file("macos/bridge.m")
                .flag("-fobjc-arc")
                .flag("-fmodules")
                .flag("-Wall")
                .flag("-Wno-deprecated-declarations");
            if let Ok(raw_san) = std::env::var("IDIS_BRIDGE_SANITIZER") {
                let mut valid = Vec::new();
                for part in raw_san.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    match part {
                        "address" | "thread" | "undefined" => valid.push(part),
                        other => panic!(
                            "Unsupported IDIS_BRIDGE_SANITIZER={other:?} (expected address, thread, or undefined)"
                        ),
                    }
                }
                if !valid.is_empty() {
                    let joined = valid.join(",");
                    build
                        .flag(format!("-fsanitize={joined}"))
                        .flag("-fno-omit-frame-pointer");
                    println!("cargo:rustc-link-arg=-fsanitize={joined}");
                }
            }
            build.compile("idis_macos_bridge");

            for fw in [
                "Foundation",
                "AppKit",
                "CoreGraphics",
                "CoreMedia",
                "CoreVideo",
                "VideoToolbox",
                "ScreenCaptureKit",
                "IOSurface",
                "IOKit",
                "ApplicationServices",
            ] {
                println!("cargo:rustc-link-lib=framework={fw}");
            }
        }
    }
}
