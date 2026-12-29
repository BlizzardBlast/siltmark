#![forbid(unsafe_code)]

fn main() -> std::io::Result<()> {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var_os("DOCS_RS").is_none()
        && std::env::var_os("CARGO_CFG_TARGET_OS").is_some_and(|os| os == "windows")
    {
        let mut res = winresource::WindowsResource::new();
        res.set("ProductName", "Siltmark")
            .set("FileDescription", env!("CARGO_PKG_DESCRIPTION"))
            .set("OriginalFilename", "siltmark.exe")
            .set("InternalName", "siltmark")
            .set(
                "LegalCopyright",
                "Copyright (c) Siltmark Contributors (MIT License)",
            );
        res.compile_for("siltmark")?;
    }
    Ok(())
}
