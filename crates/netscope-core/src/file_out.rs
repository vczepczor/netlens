//! Writing a file the user chose without risking the one already there.

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// Makes the temporary names of one process unique.
static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A file that appears under its name only after [`SafeFile::commit`].
/// Until then everything goes to a temporary file in the same folder, so a
/// full disk or a crash leaves the previous file as it was. Dropping it
/// without `commit` removes the temporary file.
#[derive(Debug)]
pub struct SafeFile {
    // `None` only after `commit` or while dropping.
    out: Option<BufWriter<File>>,
    /// `None` = writes go straight to the target, which is not a regular
    /// file (`/dev/stdout`, a named pipe).
    temp: Option<PathBuf>,
    target: PathBuf,
}

impl SafeFile {
    /// Fails when the folder does not exist or cannot be written.
    pub fn create(target: &Path) -> io::Result<Self> {
        let existing = std::fs::metadata(target).ok();
        if existing.as_ref().is_some_and(|m| m.is_dir()) {
            return Err(io::Error::new(
                io::ErrorKind::IsADirectory,
                "the target is a folder",
            ));
        }
        if existing.as_ref().is_some_and(|m| !m.is_file()) {
            return Ok(Self {
                out: Some(BufWriter::new(File::create(target)?)),
                temp: None,
                target: target.to_owned(),
            });
        }
        if existing.is_some_and(|m| m.permissions().readonly()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the target is read-only",
            ));
        }
        // Follow links, so that a link stays a link.
        let target = target.canonicalize().unwrap_or_else(|_| target.to_owned());
        let Some(name) = target.file_name() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a file name",
            ));
        };
        let mut temp_name = std::ffi::OsString::from(".");
        temp_name.push(name);
        temp_name.push(format!(
            ".{}-{}.tmp",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let temp = target.with_file_name(temp_name);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        Ok(Self {
            out: Some(BufWriter::new(file)),
            temp: Some(temp),
            target,
        })
    }

    fn writer(&mut self) -> io::Result<&mut BufWriter<File>> {
        self.out
            .as_mut()
            .ok_or_else(|| io::Error::other("the file is already closed"))
    }

    /// Finish writing and put the file in place of the previous one.
    pub fn commit(mut self) -> io::Result<()> {
        let mut out = self
            .out
            .take()
            .ok_or_else(|| io::Error::other("the file is already closed"))?;
        out.flush()?;
        if let Some(temp) = &self.temp {
            // On disk before the rename: otherwise a power failure could
            // leave an empty file under the final name.
            out.get_ref().sync_all()?;
            drop(out);
            std::fs::rename(temp, &self.target)?;
            self.temp = None;
        }
        Ok(())
    }
}

impl Write for SafeFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer()?.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer()?.flush()
    }
}

impl Drop for SafeFile {
    fn drop(&mut self) {
        // Windows cannot delete a file that is still open.
        drop(self.out.take());
        if let Some(temp) = &self.temp {
            let _ = std::fs::remove_file(temp);
        }
    }
}

/// Write `content` to `target`, replacing a previous file only when
/// everything was written.
pub fn write_file(target: &Path, content: &[u8]) -> io::Result<()> {
    let mut file = SafeFile::create(target)?;
    file.write_all(content)?;
    file.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new empty folder, removed at the end.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("netscope-file-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn names(&self) -> Vec<String> {
            std::fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn replaces_the_previous_file_only_when_finished() {
        let dir = Folder::new("replace");
        let target = dir.0.join("report.html");
        write_file(&target, b"old").unwrap();

        let mut file = SafeFile::create(&target).unwrap();
        file.write_all(b"new").unwrap();
        file.flush().unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        file.commit().unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert_eq!(dir.names(), ["report.html"]);
    }

    #[test]
    fn an_abandoned_file_leaves_nothing_behind() {
        let dir = Folder::new("abandon");
        let target = dir.0.join("capture.pcapng");
        write_file(&target, b"old").unwrap();
        let mut file = SafeFile::create(&target).unwrap();
        file.write_all(b"half").unwrap();
        drop(file);
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        assert_eq!(dir.names(), ["capture.pcapng"]);
    }

    #[test]
    fn a_missing_folder_or_a_folder_as_target_fails_at_once() {
        let dir = Folder::new("missing");
        assert!(SafeFile::create(&dir.0.join("nowhere").join("x.pcapng")).is_err());
        assert!(SafeFile::create(&dir.0).is_err());
        assert!(dir.names().is_empty());
    }
}
