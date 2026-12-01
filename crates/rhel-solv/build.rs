use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=native/preview.c");
    println!("cargo:rerun-if-env-changed=LIBSOLV_PREFIX");
    let Some(prefix) = env::var_os("LIBSOLV_PREFIX").map(PathBuf::from) else {
        cc::Build::new()
            .file("native/preview.c")
            .flag_if_supported("-std=c11")
            .compile("rhel_solv_preview");
        println!("cargo:rustc-link-lib=solvext");
        println!("cargo:rustc-link-lib=solv");
        return;
    };
    let lib = prefix.join("lib");
    let include = prefix.join("include");
    for input in [
        include.join("solv"),
        lib.join("libsolv.a"),
        lib.join("libexpat.a"),
        lib.join("libz.a"),
        lib.join("libsolvext.a"),
    ] {
        assert!(
            input.exists(),
            "missing target library or headers: {}",
            input.display()
        );
        println!("cargo:rerun-if-changed={}", input.display());
    }
    cc::Build::new()
        .flag("-isystem")
        .flag(include.to_str().expect("UTF-8 libsolv prefix"))
        .file("native/preview.c")
        .flag_if_supported("-std=c11")
        .compile("rhel_solv_preview");
    println!("cargo:rustc-link-search=native={}", lib.display());
    for library in ["static=solvext", "static=solv", "static=expat", "static=z"] {
        println!("cargo:rustc-link-lib={library}");
    }
}
