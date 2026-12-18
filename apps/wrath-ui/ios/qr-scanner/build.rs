use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/scanner.m");
    println!("cargo:rerun-if-changed=src/WrathTabBar.swift");
    println!("cargo:rerun-if-env-changed=IPHONEOS_DEPLOYMENT_TARGET");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "ios" {
        return;
    }

    let target = env::var("TARGET").expect("TARGET");
    let target_abi = env::var("CARGO_CFG_TARGET_ABI").unwrap_or_default();
    assert!(
        target_abi != "macabi" && !target.ends_with("-macabi"),
        "wrath-ios-qr does not support Mac Catalyst ({target})"
    );
    let is_sim = target_abi == "sim" || target.ends_with("-sim");
    let sdk = if is_sim { "iphonesimulator" } else { "iphoneos" };
    let min_os = env::var("IPHONEOS_DEPLOYMENT_TARGET").unwrap_or_else(|_| "15.0".to_string());
    let major: u32 = min_os.split('.').next().and_then(|s| s.parse().ok()).unwrap_or(0);
    assert!(major >= 15, "wrath-ios-qr requires iOS 15.0 or newer (got {min_os})");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let obj = out_dir.join("scanner.o");
    let swift_obj = out_dir.join("tabbar.o");
    let lib = out_dir.join("libwrath_ios_qr.a");

    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let clang_target = match (arch.as_str(), is_sim) {
        ("aarch64", true) => format!("arm64-apple-ios{min_os}-simulator"),
        ("x86_64", true) => format!("x86_64-apple-ios{min_os}-simulator"),
        ("aarch64", false) => format!("arm64-apple-ios{min_os}"),
        _ => panic!("unsupported iOS target: {target}"),
    };

    let status = Command::new("xcrun")
        .args([
            "--sdk",
            sdk,
            "clang",
            "-fobjc-arc",
            "-fmodules",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-target",
            &clang_target,
            "-c",
            "src/scanner.m",
            "-o",
        ])
        .arg(&obj)
        .status()
        .expect("run xcrun clang for wrath-ios-qr");
    assert!(status.success(), "xcrun clang failed for src/scanner.m");

    let swift_status = Command::new("xcrun")
        .args([
            "--sdk",
            sdk,
            "swiftc",
            "-emit-object",
            "-parse-as-library",
            "-swift-version",
            "5",
            "-O",
            "-target",
            &clang_target,
            "-module-name",
            "WrathIosTabBar",
            "src/WrathTabBar.swift",
            "-o",
        ])
        .arg(&swift_obj)
        .status()
        .expect("run xcrun swiftc for wrath-ios-qr");
    assert!(swift_status.success(), "xcrun swiftc failed for src/WrathTabBar.swift");

    let sdk_path_out = Command::new("xcrun")
        .args(["--sdk", sdk, "--show-sdk-path"])
        .output()
        .expect("xcrun --show-sdk-path");
    assert!(sdk_path_out.status.success(), "xcrun --show-sdk-path failed");
    let sdk_path = String::from_utf8(sdk_path_out.stdout).expect("utf8 sdk path");
    let sdk_path = sdk_path.trim();

    let toolchain_swiftc = Command::new("xcrun")
        .args(["--sdk", sdk, "--find", "swiftc"])
        .output()
        .expect("xcrun --find swiftc");
    assert!(toolchain_swiftc.status.success(), "xcrun --find swiftc failed");
    let swiftc_path = PathBuf::from(String::from_utf8(toolchain_swiftc.stdout).expect("utf8").trim());
    if let Some(toolchain_usr) = swiftc_path.parent().and_then(|p| p.parent()) {
        println!("cargo:rustc-link-search=native={}/lib/swift/{sdk}", toolchain_usr.display());
    }
    println!("cargo:rustc-link-search=native={sdk_path}/usr/lib/swift");

    let _ = std::fs::remove_file(&lib);
    let ar = Command::new("xcrun")
        .args(["ar", "rcs"])
        .arg(&lib)
        .arg(&obj)
        .arg(&swift_obj)
        .status()
        .expect("run xcrun ar for wrath-ios-qr");
    assert!(ar.success(), "xcrun ar failed for libwrath_ios_qr.a");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=wrath_ios_qr");
    for fw in ["AVFoundation", "CoreGraphics", "Foundation", "QuartzCore", "UIKit"] {
        println!("cargo:rustc-link-lib=framework={fw}");
    }
}
