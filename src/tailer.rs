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
    partial: Vec<u8>,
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
            partial: Vec::new(),
        }
    }

    pub fn close(&mut self) {
        self.reader = None;
        self.ino = None;
        self.dev = None;
        self.offset = 0;
        self.partial.clear();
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
        self.partial.clear();
        Ok(true)
    }

    fn reopen(&mut self) -> io::Result<bool> {
        self.close();
        self.open()
    }

    fn read_complete_line(&mut self) -> io::Result<Option<String>> {
        let mut chunk = Vec::new();
        let reader = self.reader.as_mut().expect("reader opened");
        let n = reader.read_until(b'\n', &mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        self.offset += n as u64;
        if chunk.ends_with(b"\n") {
            let mut full = std::mem::take(&mut self.partial);
            full.extend_from_slice(&chunk);
            Ok(Some(String::from_utf8_lossy(&full).into_owned()))
        } else {
            // Buffer unterminated trailing bytes until newline arrives or file rotates.
            self.partial.extend_from_slice(&chunk);
            Ok(None)
        }
    }

    /// Read next complete line; on EOF check st_ino/st_size and reopen from offset 0 if rotated/truncated.
    pub fn readline(&mut self) -> io::Result<Option<String>> {
        if self.reader.is_none() && !self.open()? {
            return Ok(None);
        }

        if let Some(line) = self.read_complete_line()? {
            return Ok(Some(line));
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
            // Drain any final bytes written to the old inode just before rename.
            if let Some(extra) = self.read_complete_line()? {
                return Ok(Some(extra));
            }
            if !self.partial.is_empty() {
                let flushed = std::mem::take(&mut self.partial);
                let line = String::from_utf8_lossy(&flushed).into_owned();
                let _ = self.reopen();
                return Ok(Some(line));
            }
        }

        if !self.reopen()? {
            return Ok(None);
        }
        self.read_complete_line()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}
