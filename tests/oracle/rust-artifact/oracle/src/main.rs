// ART-06. cargo audit bin prints findings, but its exact input list is available here.
use rustsec::binary_scanning::{load_deps_from_binary, BinaryReport};
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os().nth(1).ok_or("expected an ELF file")?;
    let bytes = std::fs::read(path)?;
    let (_, report) = load_deps_from_binary(&bytes, None)?;
    let BinaryReport::Complete(lock) = report else {
        return Err("fixture has no complete cargo-auditable inventory".into());
    };
    let mut components: Vec<_> = lock
        .packages
        .into_iter()
        .map(|p| (p.name, p.version))
        .collect();
    components.sort();
    for (name, version) in components {
        println!("{name}\t{version}");
    }
    Ok(())
}
