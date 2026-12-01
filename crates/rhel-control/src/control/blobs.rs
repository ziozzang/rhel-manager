//! Durable content-addressed inventories. Only the index is transactionally
//! visible. A crash between publication and COMMIT can leave an unreferenced
//! immutable blob, which is safe to reuse on retry.
use super::*;
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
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
    let over_limit: bool = tx.query_row(
        "SELECT total + ?1 > 17179869184 AND NOT EXISTS(SELECT 1 FROM blobs WHERE digest=?2) FROM inventory_usage",
        params![body.len() as i64,digest], |r|r.get(0))?;
    if over_limit {
        return Err(Error::Invalid("fleet inventory quota"));
    }
    if let Some(dir) = directory(tx) {
        if !dir.is_dir() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)?;
            fs::File::open(dir.parent().unwrap_or(Path::new(".")))?.sync_all()?;
        }
        if fs::metadata(&dir)?.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        let dest = dir.join(digest);
        let replace = if dest.try_exists()? {
            match read(tx, digest, None) {
                Ok(_) => false,
                Err(Error::Invalid("inventory integrity")) => true,
                Err(e) => return Err(e),
            }
        } else {
            true
        };
        if replace {
            let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
            tmp.write_all(body)?;
            tmp.as_file().sync_all()?;
            tmp.persist(&dest).map_err(|e| e.error)?;
            fs::File::open(dir)?.sync_all()?;
        }
        tx.execute(
            "INSERT OR IGNORE INTO blobs VALUES(?,NULL,?)",
            params![digest, body.len() as i64],
        )?;
    } else {
        tx.execute(
            "INSERT OR IGNORE INTO blobs VALUES(?,?,?)",
            params![digest, body, body.len() as i64],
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

pub(super) fn reclaim(db: &Transaction<'_>, digest: &str) -> Result<()> {
    if !types::digest(digest) {
        return Err(Error::Invalid("inventory digest"));
    }
    db.execute("DELETE FROM inventory_reclaims WHERE digest=?", [digest])?;
    if db.execute(
        "DELETE FROM blobs WHERE digest=?1
                AND NOT EXISTS(SELECT 1 FROM inventories WHERE digest=?1)
                AND NOT EXISTS(SELECT 1 FROM targets WHERE inventory=?1)
                AND NOT EXISTS(SELECT 1 FROM hosts WHERE inventory=?1)",
        [digest],
    )? == 0
    {
        return Ok(());
    }
    if let Some(dir) = directory(db) {
        match fs::remove_file(dir.join(digest)) {
            Ok(()) => fs::File::open(dir)?.sync_all()?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
