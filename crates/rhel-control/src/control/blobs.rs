//! Durable content-addressed inventories. Only the index is transactionally
//! visible. A crash between publication and COMMIT can leave an unreferenced
//! immutable blob, which is safe to reuse on retry.
use super::*;
use std::{
    fs,
    io::{Read, Write},
    path::PathBuf,
};

fn directory(db: &Connection) -> Option<PathBuf> {
    db.path().filter(|path| !path.is_empty()).map(|path| {
        let mut dir = PathBuf::from(path).into_os_string();
        dir.push(".inventory");
        PathBuf::from(dir)
    })
}
pub(super) fn put(tx: &Transaction<'_>, digest: &str, body: &[u8]) -> Result<()> {
    if let Some(dir) = directory(tx) {
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
            fs::File::open(dir.parent().unwrap_or(Path::new(".")))?.sync_all()?;
        }
        let dest = dir.join(digest);
        if dest.try_exists()? {
            read(tx, digest, None)?;
        } else {
            let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
            tmp.write_all(body)?;
            tmp.as_file().sync_all()?;
            match tmp.persist_noclobber(&dest) {
                Ok(_) => {}
                Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
                    read(tx, digest, None)?;
                }
                Err(e) => return Err(e.error.into()),
            }
            fs::File::open(dir)?.sync_all()?;
        }
        tx.execute("INSERT OR IGNORE INTO blobs VALUES(?,NULL)", [digest])?;
    } else {
        tx.execute(
            "INSERT OR IGNORE INTO blobs VALUES(?,?)",
            params![digest, body],
        )?;
    }
    Ok(())
}
pub(super) fn read(db: &Connection, digest: &str, inline: Option<Vec<u8>>) -> Result<Vec<u8>> {
    if !types::digest(digest) {
        return Err(Error::Invalid("inventory digest"));
    }
    let body = match inline {
        Some(bytes) => bytes,
        None => {
            let path = directory(db).ok_or(Error::Conflict)?.join(digest);
            let mut body = Vec::new();
            fs::File::open(path)?
                .take(16 * 1024 * 1024 + 1)
                .read_to_end(&mut body)?;
            body
        }
    };
    if body.len() > 16 * 1024 * 1024 || hex::encode(hash(&body)) != digest {
        return Err(Error::Invalid("inventory integrity"));
    }
    Ok(body)
}
