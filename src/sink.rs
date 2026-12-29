use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufWriter, Write};
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_BYTES: u64 = 50 * 1024 * 1024;

/// Line-oriented append sink with single-backup size-based rotation.
pub struct RotatingSink {
    path: PathBuf,
    backup_path: PathBuf,
    max_bytes: u64,
    writer: Option<BufWriter<File>>,
    size: u64,
}

impl RotatingSink {
    pub fn new(path: impl Into<PathBuf>, max_bytes: u64) -> io::Result<Self> {
        if max_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("max_bytes must be positive, got {max_bytes}"),
            ));
        }
        let path = path.into();
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid log path"))?;
        let backup_path = path.with_file_name(format!("{file_name}.1"));
        let mut sink = Self {
            path,
            backup_path,
            max_bytes,
            writer: None,
            size: 0,
        };
        sink.open()?;
        Ok(sink)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn backup_path(&self) -> &Path {
        &self.backup_path
    }

    fn open(&mut self) -> io::Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.size = file.metadata()?.len();
        self.writer = Some(BufWriter::new(file));
        Ok(())
    }

    /// Flush and close active file, atomically replace `<path>.1`, and open a fresh file.
    pub fn rotate(&mut self) -> io::Result<()> {
        if let Some(mut writer) = self.writer.take() {
            writer.flush()?;
        }
        if self.path.exists() {
            fs::rename(&self.path, &self.backup_path)?;
        }
        self.open()
    }

    /// Write a single line, rotating first if it would exceed max_bytes.
    pub fn write_line(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.writer.is_none() {
            self.open()?;
        }
        if self.size > 0 && self.size.saturating_add(data.len() as u64) > self.max_bytes {
            self.rotate()?;
        }
        let writer = self.writer.as_mut().expect("writer opened");
        if let Err(e) = writer.write_all(data).and_then(|()| writer.flush()) {
            // Drop writer so partial buffered bytes are not re-emitted on the next write.
            self.writer = None;
            return Err(e);
        }
        self.size = self.size.saturating_add(data.len() as u64);
        Ok(())
    }

    /// Read lines from a buffered reader until EOF and write them to the sink.
    pub fn copy_stream<R: BufRead>(&mut self, mut reader: R) -> io::Result<usize> {
        let mut count = 0;
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n = reader.read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            self.write_line(&buf)?;
            count += 1;
        }
        Ok(count)
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if let Some(writer) = self.writer.as_mut() {
            writer.flush()?;
        }
        Ok(())
    }
}

impl Drop for RotatingSink {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}
