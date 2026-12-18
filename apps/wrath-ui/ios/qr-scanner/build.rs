use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/scanner.m");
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

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let obj = out_dir.join("scanner.o");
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

    let ar = Command::new("xcrun")
        .args(["ar", "rcs"])
        .arg(&lib)
        .arg(&obj)
        .status()
        .expect("run xcrun ar for wrath-ios-qr");
    assert!(ar.success(), "xcrun ar failed for libwrath_ios_qr.a");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=wrath_ios_qr");
    for fw in ["AVFoundation", "CoreGraphics", "Foundation", "QuartzCore", "UIKit"] {
        println!("cargo:rustc-link-lib=framework={fw}");
    }
}
