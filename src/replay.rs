//! Replay protection.
//!
//! A valid, signed message can be captured and delivered again. Every opener
//! therefore remembers `(sender, msg_id)` pairs until they would have expired
//! anyway (see [`crate::Policy::replay_window`]), which keeps the state bounded.

use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use crate::{
    Error,
    codec::{hex, unhex},
    identity::Fingerprint,
};

/// One accepted message, as seen by a replay guard.
#[derive(Clone, Copy, Debug)]
pub struct Seen {
    /// Who sent it.
    pub sender: Fingerprint,
    /// Its random id.
    pub msg_id: [u8; 16],
    /// When the entry may be forgotten (Unix seconds).
    pub forget_after: u64,
    /// Current time (Unix seconds), for pruning.
    pub now: u64,
}

/// Remembers accepted messages.
pub trait ReplayGuard {
    /// Atomically check whether `seen` is new and, if so, record it.
    /// Returns `Ok(true)` for a fresh message and `Ok(false)` for a replay.
    fn check_and_record(&mut self, seen: Seen) -> Result<bool, Error>;
}

/// In-memory guard, for long-running agents and tests.
#[derive(Debug, Default)]
pub struct MemoryReplayGuard {
    seen: HashMap<(Fingerprint, [u8; 16]), u64>,
}

impl MemoryReplayGuard {
    /// An empty guard.
    pub fn new() -> Self {
        Self::default()
    }
}

impl ReplayGuard for MemoryReplayGuard {
    fn check_and_record(&mut self, seen: Seen) -> Result<bool, Error> {
        self.seen
            .retain(|_, forget_after| *forget_after >= seen.now);
        Ok(self
            .seen
            .insert((seen.sender, seen.msg_id), seen.forget_after)
            .is_none())
    }
}

/// File-backed guard, safe across concurrent processes via an exclusive
/// advisory lock. One line per entry: `<fingerprint> <msg_id> <forget_after>`.
#[derive(Debug)]
pub struct FileReplayGuard {
    path: PathBuf,
}

impl FileReplayGuard {
    /// Use (and create on first write) the file at `path`.
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_owned(),
        }
    }

    fn parse_line(line: &str) -> Option<(Fingerprint, [u8; 16], u64)> {
        let mut parts = line.split(' ');
        let fp = parts.next()?.parse().ok()?;
        let id = unhex::<16>(parts.next()?)?;
        let t = parts.next()?.parse().ok()?;
        parts.next().is_none().then_some((fp, id, t))
    }
}

impl ReplayGuard for FileReplayGuard {
    fn check_and_record(&mut self, seen: Seen) -> Result<bool, Error> {
        let mut file: File = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.path)?;
        file.lock()?; // released when `file` is dropped

        let mut kept = Vec::new();
        let mut replay = false;
        for line in BufReader::new(&file).lines() {
            let line = line?;
            // Unparseable lines are dropped rather than trusted.
            let Some((fp, id, forget_after)) = Self::parse_line(&line) else {
                continue;
            };
            if forget_after < seen.now {
                continue;
            }
            replay |= fp == seen.sender && id == seen.msg_id;
            kept.push(line);
        }
        if !replay {
            kept.push(format!(
                "{} {} {}",
                seen.sender,
                hex(&seen.msg_id),
                seen.forget_after
            ));
        }

        file.seek(SeekFrom::Start(0))?;
        file.set_len(0)?;
        let mut out = String::with_capacity(kept.len() * 80);
        for line in &kept {
            out.push_str(line);
            out.push('\n');
        }
        file.write_all(out.as_bytes())?;
        file.sync_data()?;
        Ok(!replay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    fn seen(fp: Fingerprint, id: u8, forget_after: u64, now: u64) -> Seen {
        Seen {
            sender: fp,
            msg_id: [id; 16],
            forget_after,
            now,
        }
    }

    fn exercise(guard: &mut dyn ReplayGuard) {
        let fp = Identity::generate("a").unwrap().fingerprint();
        assert!(guard.check_and_record(seen(fp, 1, 100, 10)).unwrap());
        assert!(
            !guard.check_and_record(seen(fp, 1, 100, 20)).unwrap(),
            "replay"
        );
        assert!(
            guard.check_and_record(seen(fp, 2, 100, 20)).unwrap(),
            "other id"
        );
        // After the window, the entry is pruned (the message would be expired anyway).
        assert!(guard.check_and_record(seen(fp, 1, 300, 200)).unwrap());
    }

    #[test]
    fn memory_guard() {
        exercise(&mut MemoryReplayGuard::new());
    }

    #[test]
    fn file_guard() {
        let dir = tempfile::tempdir().unwrap();
        exercise(&mut FileReplayGuard::new(dir.path().join("replay.log")));
    }
}
