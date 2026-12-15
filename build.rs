fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        // Match Linux/macOS 8 MiB main-thread stack on Windows (default MSVC stack is only 1 MiB,
        // which debug clap/server frames can overflow).
        println!("cargo:rustc-link-arg-bins=/STACK:8388608");
    }
    if target_os == "macos" {
        #[cfg(target_os = "macos")]
        {
            for f in [
                "macos/bridge.m",
                "macos/bridge_bonjour_display.inc.m",
                "macos/bridge_capture.inc.m",
                "macos/bridge_windows_clipboard.inc.m",
                "macos/bridge_input_sidecar.inc.m",
                "macos/bridge_topology_power.inc.m",
                "macos/bridge_annotation.inc.m",
            ] {
                println!("cargo:rerun-if-changed={f}");
            }
            println!("cargo:rerun-if-env-changed=IDIS_BRIDGE_SANITIZER");
            let mut build = cc::Build::new();
            build
                .file("macos/bridge.m")
                .flag("-fobjc-arc")
                .flag("-fmodules")
                .flag("-Wall")
                .flag("-Wno-deprecated-declarations")
                .flag("-Wno-nullability-completeness");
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
                    // `rustc` passes `-nodefaultlibs` to Apple Clang, which causes Clang to skip
                    // linking `libclang_rt.*_osx_dynamic.dylib` even when `-fsanitize=...` is set.
                    // Link the matching runtime dylib and rpath explicitly from Clang's resource dir.
                    if let Some(darwin_dir) = macos_clang_darwin_runtime_dir() {
                        println!("cargo:rustc-link-arg=-Wl,-rpath,{}", darwin_dir.display());
                        let mut dylibs: Vec<&str> = Vec::new();
                        if valid.contains(&"address") {
                            dylibs.push("libclang_rt.asan_osx_dynamic.dylib");
                        } else if valid.contains(&"thread") {
                            dylibs.push("libclang_rt.tsan_osx_dynamic.dylib");
                        }
                        if valid.contains(&"undefined") && !valid.contains(&"address") {
                            dylibs.push("libclang_rt.ubsan_osx_dynamic.dylib");
                        }
                        for dylib in dylibs {
                            let dylib_path = darwin_dir.join(dylib);
                            if dylib_path.exists() {
                                println!("cargo:rustc-link-arg={}", dylib_path.display());
                            }
                        }
                    }
                }
            }
            build.compile("idis_macos_bridge");

            // `rustc` passes `-nodefaultlibs` to Apple Clang (especially noticeable under fat LTO),
            // which omits `libclang_rt.osx.a` that provides `___isPlatformVersionAtLeast` for
            // `@available(macOS 14.0, *)` runtime checks in `macos/*.m`. Link it explicitly.
            if let Some(darwin_dir) = macos_clang_darwin_runtime_dir() {
                if darwin_dir.join("libclang_rt.osx.a").exists() {
                    println!("cargo:rustc-link-search=native={}", darwin_dir.display());
                    println!("cargo:rustc-link-lib=static=clang_rt.osx");
                }
            }

            for fw in [
                "Foundation",
                "AppKit",
                "QuartzCore",
                "CoreGraphics",
                "CoreMedia",
                "CoreVideo",
                "VideoToolbox",
                "ScreenCaptureKit",
                "IOSurface",
                "IOKit",
                "ApplicationServices",
                "Carbon",
            ] {
                println!("cargo:rustc-link-lib=framework={fw}");
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_clang_darwin_runtime_dir() -> Option<std::path::PathBuf> {
    let candidates: &[(&str, &[&str])] = &[
        ("xcrun", &["clang", "-print-resource-dir"]),
        ("clang", &["-print-resource-dir"]),
    ];
    for (bin, args) in candidates {
        let Ok(output) = std::process::Command::new(bin).args(*args).output() else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let raw = String::from_utf8_lossy(&output.stdout);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let dir = std::path::PathBuf::from(trimmed).join("lib").join("darwin");
        if dir.is_dir() {
            return Some(dir);
        }
    }
    None
}
