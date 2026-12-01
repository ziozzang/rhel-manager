use crate::{hash, readonly, valid_digest, Error, Repository, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{symlink, DirBuilderExt},
    path::{Path, PathBuf},
};
use tempfile::{Builder, NamedTempFile};

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub sequence_number: u64,
    pub created_at: u64,
}
impl Checkpoint {
    pub fn advance(self, next: Self) -> Result<()> {
        if next.sequence_number <= self.sequence_number {
            return Err(Error::Sequence);
        }
        if next.created_at < self.created_at {
            return Err(Error::TimeRollback);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Channel {
    Dev,
    Stage,
    Prod,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageEvidence {
    pub snapshot_id: String,
    pub operator: String,
    pub tested_hosts: u32,
    pub successful_hosts: u32,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    checkpoint: Checkpoint,
    dev: Option<String>,
    stage: Option<String>,
    prod: Option<String>,
    undo: Option<String>,
    production_review: Option<StageEvidence>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema_version: u32,
    state: State,
}

/// A private directory on one POSIX filesystem, writable only by the import service.
pub struct Store {
    root: PathBuf,
}

fn sync(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

impl Store {
    pub fn open(root: &Path) -> Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root)?;
        let root = root.canonicalize()?;
        for dir in ["pool", "snapshots", "generations", "staging", "quarantine"] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(root.join(dir))?;
        }
        sync(&root)?;
        Ok(Self { root })
    }

    pub fn staging(&self) -> PathBuf {
        self.root.join("staging")
    }
    pub fn channels(&self) -> PathBuf {
        self.root.join("channels")
    }

    fn state(&self) -> Result<State> {
        // A missing file inside a committed generation indicates corruption, never first use.
        match fs::symlink_metadata(self.channels()) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(e.into()),
            Ok(_) => {
                let journal: Journal =
                    serde_json::from_reader(File::open(self.channels().join("state.json"))?)?;
                if journal.schema_version != 1 {
                    return Err(Error::Invalid("unknown journal version"));
                }
                Ok(journal.state)
            }
        }
    }
    pub fn checkpoint(&self) -> Result<Checkpoint> {
        Ok(self.state()?.checkpoint)
    }

    fn lock(&self) -> Result<File> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("writer.lock"))?;
        fs2::FileExt::lock_exclusive(&lock)?;
        Ok(lock)
    }

    /// Publish the complete channel set and replay cursor with one atomic rename.
    fn commit(&self, state: State) -> Result<()> {
        let parent = self.root.join("generations");
        let next = Builder::new().prefix("release-").tempdir_in(&parent)?;
        for (name, target) in [
            ("dev", &state.dev),
            ("stage", &state.stage),
            ("prod", &state.prod),
            ("undo", &state.undo),
        ] {
            if let Some(id) = target {
                if !valid_digest(id) {
                    return Err(Error::Invalid("corrupt channel target"));
                }
                symlink(
                    Path::new("../../snapshots").join(id),
                    next.path().join(name),
                )?;
            }
        }
        let mut file = File::create(next.path().join("state.json"))?;
        serde_json::to_writer(
            &mut file,
            &Journal {
                schema_version: 1,
                state,
            },
        )?;
        file.flush()?;
        file.sync_all()?;
        sync(next.path())?;
        let path = next.keep();
        sync(&parent)?;
        let alias_dir = tempfile::tempdir_in(&self.root)?;
        let alias = alias_dir.path().join("channels");
        symlink(
            path.strip_prefix(&self.root)
                .map_err(|_| Error::Invalid("generation path"))?,
            &alias,
        )?;
        fs::rename(alias, self.channels())?;
        sync(&self.root)
    }

    /// Preserve rejected RPM bytes outside all repositories for operator inspection.
    pub fn quarantine(&self, path: &Path) -> Result<()> {
        let parent = self.root.join("quarantine");
        let mut tmp = NamedTempFile::new_in(&parent)?;
        std::io::copy(&mut File::open(path)?, &mut tmp)?;
        let id = hash(File::open(tmp.path())?)?;
        readonly(tmp.path())?;
        tmp.as_file().sync_all()?;
        match tmp.persist_noclobber(parent.join(id)) {
            Ok(_) => (),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.error.into()),
        }
        sync(&parent)
    }

    fn snapshot(
        &self,
        repo: &Repository,
        id: &str,
        authorize: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let parent = self.root.join("snapshots");
        let target = parent.join(id);
        let temp = tempfile::tempdir_in(&parent)?;
        for dir in ["Packages", "repodata"] {
            fs::create_dir(temp.path().join(dir))?;
        }
        let pool = self.root.join("pool");
        let mut pending = std::collections::BTreeMap::<&str, NamedTempFile>::new();
        for (name, digest) in repo.files() {
            let source = repo.root().join(name);
            let blob = pool.join(digest);
            let link = temp.path().join(name);
            if let Some(staged) = pending.get(digest.as_str()) {
                fs::hard_link(staged.path(), link)?;
            } else if blob.try_exists()? {
                if hash(File::open(&blob)?)? != *digest {
                    return Err(Error::Invalid("corrupt pool object"));
                }
                fs::hard_link(blob, link)?;
            } else {
                // A caller may retain a writable staging file. Only link snapshots
                // to a separately owned, rehashed and sealed copy in the pool.
                let mut tmp = NamedTempFile::new_in(self.staging())?;
                std::io::copy(&mut File::open(source)?, &mut tmp)?;
                if hash(File::open(tmp.path())?)? != *digest {
                    return Err(Error::Invalid("staged bytes changed"));
                }
                readonly(tmp.path())?;
                tmp.as_file().sync_all()?;
                fs::hard_link(tmp.path(), link)?;
                pending.insert(digest, tmp);
            }
        }
        for dir in ["Packages", "repodata", ""] {
            sync(&temp.path().join(dir))?;
        }
        // Identical authenticated inventories reuse the original immutable snapshot.
        authorize()?;
        for (digest, tmp) in pending {
            tmp.persist_noclobber(pool.join(digest))
                .map_err(|e| e.error)?;
        }
        sync(&pool)?;
        if !target.try_exists()? {
            fs::rename(temp.path(), target)?;
            sync(&parent)?;
        }
        Ok(())
    }

    /// The caller owns verification of RPM provenance. Re-read trust and time in
    /// authorize immediately before replacing channels, while holding the writer lock.
    pub fn publish(
        &self,
        repo: &Repository,
        cursor: Checkpoint,
        destination: Channel,
        authorize: impl FnOnce(Checkpoint) -> Result<()>,
    ) -> Result<String> {
        if matches!(destination, Channel::Prod) {
            return Err(Error::Invalid("production requires stage review"));
        }
        let _guard = self.lock()?;
        let mut state = self.state()?;
        state.checkpoint.advance(cursor)?;
        let id = repo.id();
        self.snapshot(repo, &id, || authorize(state.checkpoint))?;
        state.checkpoint = cursor;
        state.dev = Some(id.clone());
        if matches!(destination, Channel::Stage) {
            state.stage = Some(id.clone());
        }
        self.commit(state)?;
        Ok(id)
    }

    pub fn promote_stage(&self, expected_dev: &str) -> Result<()> {
        let _guard = self.lock()?;
        let mut state = self.state()?;
        if state.dev.as_deref() != Some(expected_dev) {
            return Err(Error::ChannelChanged);
        }
        state.stage = state.dev.clone();
        self.commit(state)
    }

    /// Caller authenticates the operator and authorizes promotion. Keep previous prod for undo.
    pub fn promote_prod(&self, evidence: StageEvidence) -> Result<()> {
        let _guard = self.lock()?;
        let mut state = self.state()?;
        if state.stage.as_deref() != Some(&evidence.snapshot_id) {
            return Err(Error::ChannelChanged);
        }
        if evidence.operator.trim().is_empty()
            || evidence.tested_hosts == 0
            || evidence.successful_hosts > evidence.tested_hosts
        {
            return Err(Error::Invalid("missing or inconsistent stage evidence"));
        }
        if state.prod != state.stage {
            state.undo = state.prod.replace(evidence.snapshot_id.clone());
        }
        state.production_review = Some(evidence);
        self.commit(state)
    }
}
