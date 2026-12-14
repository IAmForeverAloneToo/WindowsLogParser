//! The chain-of-custody log: one line per event, UTC, written to
//! `<collection>.log` as it happens and stored in the collection as
//! `collection.log` when the run ends.

use std::fs::File;
use std::io::Write;
use std::path::Path;

pub fn now_utc() -> String {
    let ts = jiff::Timestamp::now();
    crate::source::iso_ticks(ts.as_second(), ts.subsec_nanosecond().max(0) as u32)
        .unwrap_or_default()
}

pub struct Log {
    file: Option<File>,
    pub text: Vec<u8>,
    pub warnings: u64,
}

impl Log {
    pub fn create(path: &Path) -> std::io::Result<Log> {
        let file = File::options().create_new(true).append(true).open(path)?;
        Ok(Log {
            file: Some(file),
            text: Vec::new(),
            warnings: 0,
        })
    }

    pub fn line(&mut self, level: &str, msg: &str) {
        if level == "WARN" || level == "ERROR" {
            self.warnings += 1;
        }
        let mut l = format!("{} {:<5} {}\n", now_utc(), level, msg.replace('\n', " | "));
        if l.contains('\r') {
            l = l.replace('\r', "");
        }
        self.text.extend_from_slice(l.as_bytes());
        if let Some(f) = &mut self.file {
            let _ = f.write_all(l.as_bytes());
            let _ = f.flush();
        }
    }

    pub fn info(&mut self, msg: &str) {
        self.line("INFO", msg)
    }
    pub fn warn(&mut self, msg: &str) {
        self.line("WARN", msg)
    }
    pub fn error(&mut self, msg: &str) {
        self.line("ERROR", msg)
    }

    /// A line for the file beside the collection only: written after the
    /// collection (and its copy of this log) was sealed.
    pub fn after_seal(&mut self, level: &str, msg: &str) {
        let l = format!("{} {:<5} {}\n", now_utc(), level, msg);
        if let Some(f) = &mut self.file {
            let _ = f.write_all(l.as_bytes());
            let _ = f.sync_all();
        }
    }
}
