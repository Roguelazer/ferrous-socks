fn main() {
    println!("cargo::rerun-if-env-changed=WRITE_EXECUTABLE_METADATA");
    if std::env::var("WRITE_EXECUTABLE_METADATA").is_ok_and(|v| v == "1") {
        println!("cargo::rerun-if-env-changed=RELEASE_VERSION");
        let mut package_metadata =
            rust_executable_metadata::PackageMetadataBuilder::new_from_cargo(env!(
                "CARGO_PKG_NAME"
            ))
            .unwrap()
            .version(env!("CARGO_PKG_VERSION"))
            .copyright("Copyright 2020 Simpler Postage, Inc., 2025-2026 James Brown")
            .license("ISC")
            .maintainer(env!("CARGO_PKG_AUTHORS"));
        if let Ok(sha) = std::env::var("GITHUB_SHA") {
            package_metadata = package_metadata.hash(sha);
        }
        package_metadata
            .build()
            .unwrap()
            .write_linker_script_and_inject_argument()
            .unwrap();
    }
}
