//! Persistent audit log: one JSON object per line, synced on every write.
//! Protection against tampering rests on the directory ACL only.
//! Only identifiers and fixed codes are recorded, never request content.

use crate::{BrokerError, BrokerResult};
use cfss_core::BoxId;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Size at which the live file is rotated.
pub const MAX_AUDIT_BYTES: u64 = 8 * 1024 * 1024;
/// Rotated files kept besides the live one; older records are discarded.
const ROTATED: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Attempt,
    Success,
    Denied,
    Failed,
}

impl Outcome {
    fn name(self) -> &'static str {
        match self {
            Self::Attempt => "attempt",
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Failed => "failed",
        }
    }
}

pub struct Event<'a> {
    pub operation: &'a str,
    pub user_sid: Option<&'a str>,
    pub pid: Option<u32>,
    /// Written only if it parses as a box id.
    pub box_id: Option<&'a str>,
    pub outcome: Outcome,
    pub code: Option<&'a str>,
}

pub struct AuditLog {
    path: PathBuf,
    max_bytes: u64,
    file: Mutex<Option<File>>,
}

fn failed(what: &str, e: std::io::Error) -> BrokerError {
    BrokerError::Storage(format!("audit {what} failed: {e}"))
}

/// Open for appending, terminating a line torn by an earlier crash.
fn open_file(path: &Path) -> BrokerResult<File> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.is_file() || crate::is_link(&m) => {
            return Err(BrokerError::Storage(
                "audit path is not a regular file".into(),
            ))
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(failed("stat", e)),
    }
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
        .map_err(|e| failed("open", e))?;
    if file.metadata().map_err(|e| failed("stat", e))?.len() > 0 {
        let mut last = [0u8];
        file.seek(SeekFrom::End(-1))
            .and_then(|_| file.read_exact(&mut last))
            .map_err(|e| failed("read", e))?;
        if last != *b"\n" {
            file.write_all(b"\n").map_err(|e| failed("repair", e))?;
        }
    }
    Ok(file)
}

fn json_string(out: &mut String, key: &str, value: &str) {
    let _ = write!(out, ",\"{key}\":\"");
    for c in value.chars().take(256) {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

impl AuditLog {
    pub fn open(dir: &Path) -> BrokerResult<Self> {
        Self::open_with_limit(dir, MAX_AUDIT_BYTES)
    }

    pub(crate) fn open_with_limit(dir: &Path, max_bytes: u64) -> BrokerResult<Self> {
        let path = dir.join("audit.log");
        let file = Mutex::new(Some(open_file(&path)?));
        Ok(Self {
            path,
            max_bytes,
            file,
        })
    }

    fn rotated(&self, index: u32) -> PathBuf {
        self.path.with_file_name(format!("audit.{index}.log"))
    }

    fn rotate(&self) -> BrokerResult<()> {
        for index in (1..=ROTATED).rev() {
            let from = if index == 1 {
                self.path.clone()
            } else {
                self.rotated(index - 1)
            };
            match std::fs::rename(&from, self.rotated(index)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(failed("rotate", e)),
            }
        }
        Ok(())
    }

    /// Append one record. Returns only after the data has been synced.
    pub fn record(&self, event: &Event<'_>) -> BrokerResult<()> {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let mut line = format!("{{\"ts_ms\":{millis}");
        json_string(&mut line, "op", event.operation);
        json_string(&mut line, "outcome", event.outcome.name());
        if let Some(sid) = event.user_sid {
            json_string(&mut line, "sid", sid);
        }
        if let Some(pid) = event.pid {
            let _ = write!(line, ",\"pid\":{pid}");
        }
        if let Some(id) = event.box_id.and_then(BoxId::parse) {
            json_string(&mut line, "box", id.as_str());
        }
        if let Some(code) = event.code {
            json_string(&mut line, "code", code);
        }
        line.push_str("}\n");

        let mut slot = self.file.lock().unwrap_or_else(|e| e.into_inner());
        // A handle is absent only after a failed rotation; try to reopen.
        let mut file = match slot.take() {
            Some(file) => file,
            None => open_file(&self.path)?,
        };
        if file.metadata().map_err(|e| failed("stat", e))?.len() >= self.max_bytes {
            drop(file);
            self.rotate()?;
            file = open_file(&self.path)?;
        }
        let written = file
            .write_all(line.as_bytes())
            .and_then(|()| file.sync_data())
            .map_err(|e| failed("write", e));
        *slot = Some(file);
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event<'a>(box_id: Option<&'a str>, code: Option<&'a str>) -> Event<'a> {
        Event {
            operation: "PurgeBox",
            user_sid: Some("S-1-5-21-1"),
            pid: Some(7),
            box_id,
            outcome: Outcome::Denied,
            code,
        }
    }

    fn read(dir: &Path, name: &str) -> String {
        std::fs::read_to_string(dir.join(name)).unwrap()
    }

    #[test]
    fn records_persist_across_reopen_and_cannot_be_injected() {
        let dir = tempfile::tempdir().unwrap();
        AuditLog::open(dir.path())
            .unwrap()
            .record(&event(Some("n0123456789abcdef"), Some("a\"\n{")))
            .unwrap();
        AuditLog::open(dir.path())
            .unwrap()
            .record(&event(Some("C:\\secret"), None))
            .unwrap();
        let text = read(dir.path(), "audit.log");
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"box\":\"n0123456789abcdef\""));
        assert!(lines[0].contains("a\\\"\\u000a{"));
        assert!(!lines[1].contains("secret"));
    }

    #[test]
    fn a_torn_line_is_terminated() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("audit.log"), "{\"torn").unwrap();
        AuditLog::open(dir.path())
            .unwrap()
            .record(&event(None, None))
            .unwrap();
        assert_eq!(read(dir.path(), "audit.log").lines().count(), 2);
    }

    #[test]
    fn rotation_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open_with_limit(dir.path(), 1).unwrap();
        for _ in 0..8 {
            log.record(&event(None, None)).unwrap();
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 4);
        assert_eq!(read(dir.path(), "audit.log").lines().count(), 1);
    }

    #[test]
    fn a_directory_in_place_of_the_log_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("audit.log")).unwrap();
        assert!(AuditLog::open(dir.path()).is_err());
    }
}
