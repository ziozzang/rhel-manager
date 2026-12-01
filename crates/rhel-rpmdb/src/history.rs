//! Join libdnf4 history tables using the NEVRA and action criteria of Swdb::getRPMRepo.
use crate::{
    error::invalid,
    sqlite::{columns, Column, Database},
    Error, ReadSeek, Snapshot,
};
use std::{
    collections::HashMap,
    io::{Read, Seek},
};

impl<'a> Column<'a> {
    fn number(self) -> Result<u64, Error> {
        match self.kind {
            1..=6 if self.data.first().is_some_and(|b| b & 128 == 0) => {
                Ok(self.data.iter().fold(0, |n, b| (n << 8) | u64::from(*b)))
            }
            8 => Ok(0),
            9 => Ok(1),
            _ => Err(invalid("libdnf history unsigned integer")),
        }
    }
    fn text(self) -> Result<&'a str, Error> {
        if self.kind < 13 || self.kind.is_multiple_of(2) {
            return Err(invalid("libdnf history text"));
        }
        std::str::from_utf8(self.data).map_err(|_| invalid("libdnf history UTF-8"))
    }
}
fn fields<const N: usize>(record: &[u8]) -> Result<[Column<'_>; N], Error> {
    let mut out = [Column { kind: 0, data: &[] }; N];
    let mut count = 0;
    columns(record, |i, c| {
        if let Some(slot) = out.get_mut(i) {
            *slot = c;
            count += 1;
        }
    })?;
    if count != N {
        return Err(invalid("libdnf history columns"));
    }
    Ok(out)
}

impl Snapshot {
    /// Optional enrichment. On error all previous values are preserved. A successful
    /// lookup sets unmatched packages to None. Supply history.sqlite's own WAL.
    pub fn load_origins(
        &mut self,
        history: impl Read + Seek,
        wal: Option<&mut dyn ReadSeek>,
    ) -> Result<usize, Error> {
        let origins = self.origins(history, wal)?;
        Ok(self.assign_origins(origins))
    }
    pub(super) fn assign_origins(&mut self, origins: Vec<Option<String>>) -> usize {
        let matched = origins.iter().flatten().count();
        for (p, origin) in self.packages.iter_mut().zip(origins) {
            p.repo_id = origin;
        }
        matched
    }
    pub(super) fn origins(
        &self,
        history: impl Read + Seek,
        wal: Option<&mut dyn ReadSeek>,
    ) -> Result<Vec<Option<String>>, Error> {
        self.origins_with_budget(history, wal, crate::MAX_RETAINED)
    }
    fn origins_with_budget(
        &self,
        history: impl Read + Seek,
        wal: Option<&mut dyn ReadSeek>,
        limit: usize,
    ) -> Result<Vec<Option<String>>, Error> {
        let mut db = Database::with_wal(history, wal)?;
        let [Some(rpm), Some(repo), Some(items)] = db.roots(&[b"rpm", b"repo", b"trans_item"])?
        else {
            return Err(invalid("unrecognized libdnf history schema"));
        };
        let mut retained = 0usize;
        let mut reserve = |bytes: usize| {
            retained = retained.saturating_add(bytes);
            if retained > limit {
                return Err(Error::Limit {
                    field: "retained history data",
                    value: retained as u64,
                });
            }
            Ok(())
        };
        let mut positions = HashMap::new();
        let mut groups = Vec::new();
        for (i, p) in self.packages.iter().enumerate() {
            reserve(128)?;
            let key = (
                p.name.as_str(),
                u64::from(p.epoch.unwrap_or(0)),
                p.version.as_str(),
                p.release.as_str(),
                p.arch.as_deref().unwrap_or(""),
            );
            let group = *positions.entry(key).or_insert_with(|| {
                groups.push(Vec::new());
                groups.len() - 1
            });
            groups
                .get_mut(group)
                .ok_or_else(|| invalid("history group"))?
                .push(i);
        }
        let mut installed = HashMap::new();
        db.table(rpm, |_, record| {
            let [item, name, epoch, version, release, arch] = fields(record)?;
            let key = (
                name.text()?,
                epoch.number()?,
                version.text()?,
                release.text()?,
                arch.text()?,
            );
            if let Some(i) = positions.get(&key) {
                reserve(48)?;
                installed.insert(item.number()?, *i);
            }
            Ok(())
        })?;
        let mut repos = HashMap::new();
        db.table(repo, |id, record| {
            let [_, name] = fields(record)?;
            let name = name.text()?;
            reserve(64 + name.len())?;
            repos.insert(id, name.to_owned());
            Ok(())
        })?;
        let mut latest = vec![None; groups.len()];
        db.table(items, |row, record| {
            let [_, _, item, repo, action] = fields(record)?;
            if matches!(action.number()?, 3 | 5 | 7 | 10) || repo.kind == 0 {
                return Ok(());
            }
            if let (Some(indices), Some(name)) =
                (installed.get(&item.number()?), repos.get(&repo.number()?))
            {
                let entry = latest
                    .get_mut(*indices)
                    .ok_or_else(|| invalid("history package group"))?;
                if entry.is_none_or(|(id, _)| row > id) {
                    *entry = Some((row, name.as_str()));
                }
            }
            Ok(())
        })?;
        db.check_boundary()?;
        let mut result = vec![None; self.packages.len()];
        for (entry, group) in latest.into_iter().zip(groups) {
            if let Some((_, name)) = entry.filter(|(_, s)| !s.is_empty()) {
                reserve(group.len().saturating_mul(name.len()))?;
                for index in group {
                    *result
                        .get_mut(index)
                        .ok_or_else(|| invalid("history package index"))? = Some(name.to_owned());
                }
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn even_unmatched_repository_strings_are_budgeted() {
        let input = std::io::Cursor::new(include_bytes!("../tests/data/ubi9-history"));
        let snapshot = crate::Snapshot {
            backend: crate::Backend::Sqlite,
            packages: vec![],
            bad_blobs: 0,
        };
        assert!(matches!(
            snapshot.origins_with_budget(input, None, 1),
            Err(crate::Error::Limit {
                field: "retained history data",
                ..
            })
        ));
    }
}
