use crate::report::{Run, RunFailure, RunStatus};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, BufReader},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use uuid::Uuid;

pub(crate) struct Store {
    root: PathBuf,
    _lock: File,
}

impl Store {
    pub fn open(root: &Path) -> io::Result<Self> {
        DirBuilder::new().mode(0o700).recursive(true).create(root)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(root.join(".lock"))?;
        lock.try_lock()?;
        let store = Self {
            root: root.into(),
            _lock: lock,
        };
        store.recover()?;
        Ok(store)
    }

    pub fn get(&self, id: Uuid) -> io::Result<Option<Run>> {
        let file = match File::open(self.path(id)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let run: Run = serde_json::from_reader(BufReader::new(file))?;
        if run.id != id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stored run ID does not match its file",
            ));
        }
        Ok(Some(run))
    }

    pub fn write(&self, run: &Run) -> io::Result<()> {
        let mut file = NamedTempFile::new_in(&self.root)?;
        serde_json::to_writer(&mut file, run)?;
        file.as_file().sync_all()?;
        file.persist(self.path(run.id))
            .map_err(|error| error.error)?;
        Ok(())
    }

    fn recover(&self) -> io::Result<()> {
        for entry in fs::read_dir(&self.root)? {
            let path = entry?.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            let Some(id) = path
                .file_stem()
                .and_then(|stem| Uuid::parse_str(stem.to_str()?).ok())
            else {
                continue;
            };
            if path != self.path(id) {
                continue;
            }
            if let Some(mut run) = self.get(id)?
                && matches!(run.status, RunStatus::Queued | RunStatus::Running)
            {
                run.status = RunStatus::Failed;
                run.error = Some(RunFailure::Interrupted);
                self.write(&run)?;
            }
        }
        Ok(())
    }

    fn path(&self, id: Uuid) -> PathBuf {
        self.root.join(format!("{id}.json"))
    }
}
