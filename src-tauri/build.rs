use std::env;
use std::path::PathBuf;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    let mut attributes = tauri_build::Attributes::new();

    // On Windows/MSVC, Tauri embeds its app manifest only into the main
    // binary. Test binaries then fail with STATUS_ENTRYPOINT_NOT_FOUND because
    // they load Common Controls v5. Embed the manifest via the linker instead,
    // which applies to binaries *and* tests.
    if target_os == "windows" && target_env == "msvc" {
        let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let manifest = PathBuf::from(manifest_dir).join("windows-app-manifest.xml");
        println!("cargo:rerun-if-changed=windows-app-manifest.xml");
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
        attributes = attributes
            .windows_attributes(tauri_build::WindowsAttributes::new_without_app_manifest());
    }

    if let Err(err) = tauri_build::try_build(attributes) {
        panic!("tauri-build failed: {err:#}");
    }
}
