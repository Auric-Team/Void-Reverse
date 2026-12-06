use std::env;
use std::fs;
use std::path::PathBuf;

// Minimal valid 1x1 transparent PNG fallback used only if ../assets/app.png does not exist yet.
const FALLBACK_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
    0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F,
    0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00,
    0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
    0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let root_assets = manifest_dir.join("..").join("assets");

    println!("cargo:rerun-if-changed=resources/setup.rc");
    println!("cargo:rerun-if-changed=resources/setup.manifest.xml");
    println!("cargo:rerun-if-changed=payload/bundle.vpkg");
    println!("cargo:rerun-if-changed=../assets/app.ico");
    println!("cargo:rerun-if-changed=../assets/app.png");

    // 1. Sync icon ICO into installer/resources/app.ico for windres.
    let src_ico = root_assets.join("app.ico");
    let dst_ico = manifest_dir.join("resources").join("app.ico");
    if src_ico.exists() {
        let _ = fs::copy(&src_ico, &dst_ico);
    }

    // 2. Sync spiral PNG into OUT_DIR/app.png for GPUI UI display.
    let src_png = root_assets.join("app.png");
    let dst_png = out_dir.join("app.png");
    if src_png.exists() {
        fs::copy(&src_png, &dst_png).expect("failed to copy assets/app.png to OUT_DIR");
    } else {
        fs::write(&dst_png, FALLBACK_PNG).expect("failed to write fallback PNG");
    }

    // 3. Stage payload/bundle.vpkg into OUT_DIR/bundle.vpkg (or write valid empty stub for dev checks).
    let src_pkg = manifest_dir.join("payload").join("bundle.vpkg");
    let dst_pkg = out_dir.join("bundle.vpkg");
    if src_pkg.exists() {
        fs::copy(&src_pkg, &dst_pkg).expect("failed to copy payload/bundle.vpkg to OUT_DIR");
    } else {
        let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
        let stub_manifest = format!(
            r#"{{"version":"{pkg_ver}","app_name":"Void-Reverse","total_uncompressed":0,"files":[]}}"#
        );
        let stub_bytes = stub_manifest.as_bytes();
        let mut stub = Vec::with_capacity(12 + stub_bytes.len());
        stub.extend_from_slice(b"VREVPKG1");
        stub.extend_from_slice(&(stub_bytes.len() as u32).to_le_bytes());
        stub.extend_from_slice(stub_bytes);
        fs::write(&dst_pkg, stub).expect("failed to write placeholder bundle.vpkg");
    }

    // 4. Embed Windows icon, manifest, and VERSIONINFO resources.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") && dst_ico.exists() {
        embed_resource::compile("resources/setup.rc", embed_resource::NONE)
            .manifest_required()
            .expect("failed to compile installer Windows resource file");
    }
}
