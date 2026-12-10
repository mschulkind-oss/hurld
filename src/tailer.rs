use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Rotation- and truncation-safe line tailer for an append-only log file.
pub struct LogTailer {
    path: PathBuf,
    seek_end_on_first_open: bool,
    reader: Option<BufReader<File>>,
    ino: Option<u64>,
    dev: Option<u64>,
    offset: u64,
}

impl LogTailer {
    pub fn new(path: impl Into<PathBuf>, seek_end: bool) -> Self {
        Self {
            path: path.into(),
            seek_end_on_first_open: seek_end,
            reader: None,
            ino: None,
            dev: None,
            offset: 0,
        }
    }

    pub fn close(&mut self) {
        self.reader = None;
        self.ino = None;
        self.dev = None;
        self.offset = 0;
    }

    fn open(&mut self) -> io::Result<bool> {
        let mut file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        self.ino = Some(meta.ino());
        self.dev = Some(meta.dev());
        if self.seek_end_on_first_open {
            self.offset = file.seek(SeekFrom::End(0))?;
            self.seek_end_on_first_open = false;
        } else {
            self.offset = 0;
        }
        self.reader = Some(BufReader::new(file));
        Ok(true)
    }

    fn reopen(&mut self) -> io::Result<bool> {
        self.close();
        self.open()
    }

    /// Read next line; on EOF check st_ino/st_size and reopen from offset 0 if rotated/truncated.
    pub fn readline(&mut self) -> io::Result<Option<String>> {
        if self.reader.is_none() && !self.open()? {
            return Ok(None);
        }

        let mut line = String::new();
        {
            let reader = self.reader.as_mut().expect("reader opened");
            let n = reader.read_line(&mut line)?;
            if n > 0 {
                self.offset += n as u64;
                return Ok(Some(line));
            }
        }

        let meta = match fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };

        let rotated = Some(meta.ino()) != self.ino || Some(meta.dev()) != self.dev;
        let shrunk = !rotated && meta.len() < self.offset;
        if !rotated && !shrunk {
            return Ok(None);
        }

        if rotated {
            // Drain any final line written to the old inode just before rename.
            let mut extra = String::new();
            let reader = self.reader.as_mut().expect("reader opened");
            let n = reader.read_line(&mut extra)?;
            if n > 0 {
                self.offset += n as u64;
                return Ok(Some(extra));
            }
        }

        if !self.reopen()? {
            return Ok(None);
        }
        let mut reopened_line = String::new();
        let reader = self.reader.as_mut().expect("reader opened");
        let n = reader.read_line(&mut reopened_line)?;
        if n > 0 {
            self.offset += n as u64;
            Ok(Some(reopened_line))
        } else {
            Ok(None)
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}
