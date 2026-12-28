//! Safe, non-destructive CFSS self-check.
//!
//! This probe never writes to the user profile, registry, scheduled tasks,
//! startup locations, or external network. It exclusively creates a uniquely
//! named file (`create_new(true)`) in its current working directory, verifies
//! write/sync, and removes only the file it created before exit.
//! It does not claim to prove OS isolation boundaries.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CREATE_ATTEMPTS: u32 = 32;
const PROBE_PAYLOAD: &[u8] = b"CFSS safe probe\n";

static ATTEMPT_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Blocked,
    Allowed,
    Error,
}

fn classify_io_kind(kind: io::ErrorKind) -> Outcome {
    match kind {
        io::ErrorKind::PermissionDenied => Outcome::Blocked,
        _ => Outcome::Error,
    }
}

fn classify_io<T>(result: &io::Result<T>) -> Outcome {
    match result {
        Ok(_) => Outcome::Allowed,
        Err(e) => classify_io_kind(e.kind()),
    }
}

fn candidate_probe_path(dir: &Path, attempt: u32) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let pid = std::process::id();
    let seq = ATTEMPT_COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".cfss-probe-{pid}-{nonce}-{seq}-{attempt}.tmp"))
}

/// Strictly tracks ownership of a file created exclusively by this probe.
#[derive(Debug)]
struct OwnedProbeFile {
    path: PathBuf,
    created_by_probe: bool,
}

impl OwnedProbeFile {
    fn from_created(path: PathBuf) -> Self {
        Self {
            path,
            created_by_probe: true,
        }
    }

    fn cleanup(mut self) -> io::Result<()> {
        if !self.created_by_probe {
            return Ok(());
        }
        self.created_by_probe = false;
        fs::remove_file(&self.path)
    }
}

/// Attempt exclusive creation of a probe file at `path` using `create_new(true)`.
/// Never opens, truncates, or overwrites an existing file.
fn create_exclusive(path: &Path) -> io::Result<(File, OwnedProbeFile)> {
    let file = OpenOptions::new().write(true).create_new(true).open(path)?;
    Ok((file, OwnedProbeFile::from_created(path.to_path_buf())))
}

/// Create a uniquely named probe file in `dir`, retrying up to `max_attempts`
/// on `AlreadyExists` collisions.
fn create_unique_probe_in<F>(
    dir: &Path,
    max_attempts: u32,
    mut make_path: F,
) -> io::Result<(File, OwnedProbeFile)>
where
    F: FnMut(&Path, u32) -> PathBuf,
{
    if max_attempts == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "max_attempts must be greater than zero",
        ));
    }
    let mut last_collision = None;
    for attempt in 0..max_attempts {
        let path = make_path(dir, attempt);
        match create_exclusive(&path) {
            Ok(pair) => return Ok(pair),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_collision = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_collision.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not find a unique temporary probe file name",
        )
    }))
}

/// Run the probe inside `dir` using the supplied path generator and write hook.
fn run_in_dir<P, W>(
    dir: &Path,
    max_attempts: u32,
    make_path: P,
    write_fn: W,
) -> Result<(Outcome, PathBuf), String>
where
    P: FnMut(&Path, u32) -> PathBuf,
    W: FnOnce(&mut File) -> io::Result<()>,
{
    let create_res = create_unique_probe_in(dir, max_attempts, make_path);
    let (mut file, owned) = match create_res {
        Ok(pair) => pair,
        Err(e) => {
            let outcome = classify_io_kind(e.kind());
            if outcome == Outcome::Blocked {
                return Ok((Outcome::Blocked, PathBuf::new()));
            }
            return Err(format!("could not create temporary probe file: {e}"));
        }
    };

    let created_path = owned.path.clone();
    let write_res = write_fn(&mut file).and_then(|()| file.sync_all());
    // Explicitly close handle before removing file (required on Windows).
    drop(file);

    let outcome = classify_io(&write_res);
    let cleanup_res = owned.cleanup();

    match (write_res, cleanup_res) {
        (Ok(()), Ok(())) => Ok((outcome, created_path)),
        (Ok(()), Err(ce)) => Err(format!(
            "probe write succeeded but cleanup failed for {}: {ce}",
            created_path.display()
        )),
        (Err(we), Ok(())) => {
            if outcome == Outcome::Blocked {
                Ok((Outcome::Blocked, created_path))
            } else {
                Err(format!(
                    "probe write failed for {}: {we}",
                    created_path.display()
                ))
            }
        }
        (Err(we), Err(ce)) => Err(format!(
            "probe write failed ({we}) AND cleanup failed for {} ({ce})",
            created_path.display()
        )),
    }
}

fn default_write(file: &mut File) -> io::Result<()> {
    file.write_all(PROBE_PAYLOAD)
}

fn run() -> Result<(), String> {
    let cwd = std::env::current_dir().map_err(|e| format!("cannot get current directory: {e}"))?;
    let (outcome, _path) = run_in_dir(
        &cwd,
        MAX_CREATE_ATTEMPTS,
        candidate_probe_path,
        default_write,
    )?;

    println!("CFSS safe self-check");
    println!("working-directory write: {outcome:?}");
    println!("host registry: NOT TESTED (intentionally non-destructive)");
    println!("scheduled tasks: NOT TESTED (intentionally non-destructive)");
    println!("user profile access: NOT TESTED (intentionally non-destructive)");
    println!("network isolation: NOT TESTED (requires a dedicated controlled test harness)");
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("cfss-probe: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_dir(tag: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pid = std::process::id();
        let seq = ATTEMPT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cfss-probe-unit-{tag}-{pid}-{nonce}-{seq}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn distinguishes_permission_denied_from_other_errors() {
        let denied: io::Result<()> = Err(io::Error::from(io::ErrorKind::PermissionDenied));
        let missing: io::Result<()> = Err(io::Error::from(io::ErrorKind::NotFound));
        let exists: io::Result<()> = Err(io::Error::from(io::ErrorKind::AlreadyExists));
        let allowed: io::Result<()> = Ok(());
        assert_eq!(classify_io(&denied), Outcome::Blocked);
        assert_eq!(classify_io(&missing), Outcome::Error);
        assert_eq!(classify_io(&exists), Outcome::Error);
        assert_eq!(classify_io(&allowed), Outcome::Allowed);
    }

    #[test]
    fn probe_creates_writes_and_removes_its_own_file() {
        let dir = unique_test_dir("ok");
        let (outcome, created) = run_in_dir(
            &dir,
            MAX_CREATE_ATTEMPTS,
            candidate_probe_path,
            default_write,
        )
        .unwrap();
        assert_eq!(outcome, Outcome::Allowed);
        assert!(!created.exists(), "probe must remove the file it created");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn refuses_to_overwrite_or_delete_existing_file() {
        let dir = unique_test_dir("collision");
        let existing = dir.join("fixed-collision.tmp");
        let sentinel = b"PRE-EXISTING USER DATA";
        fs::write(&existing, sentinel).unwrap();

        let err = create_exclusive(&existing).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

        let res = run_in_dir(&dir, 3, |d, _| d.join("fixed-collision.tmp"), default_write);
        assert!(res.is_err(), "exhausted collisions must fail");
        assert!(existing.exists(), "pre-existing file must never be deleted");
        assert_eq!(
            fs::read(&existing).unwrap(),
            sentinel,
            "pre-existing file contents must remain identical"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn retries_on_collision_and_preserves_existing_file() {
        let dir = unique_test_dir("retry");
        let existing = dir.join("slot-0.tmp");
        let sentinel = b"KEEP ME";
        fs::write(&existing, sentinel).unwrap();

        let (outcome, created) = run_in_dir(
            &dir,
            4,
            |d, attempt| d.join(format!("slot-{attempt}.tmp")),
            default_write,
        )
        .unwrap();
        assert_eq!(outcome, Outcome::Allowed);
        assert_eq!(created, dir.join("slot-1.tmp"));
        assert!(!created.exists(), "new probe file must be removed");
        assert_eq!(fs::read(&existing).unwrap(), sentinel);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cleanup_never_removes_file_not_created_by_probe() {
        let dir = unique_test_dir("owned");
        let foreign = dir.join("foreign.tmp");
        fs::write(&foreign, b"foreign").unwrap();

        let not_owned = OwnedProbeFile {
            path: foreign.clone(),
            created_by_probe: false,
        };
        not_owned.cleanup().unwrap();
        assert!(foreign.exists(), "cleanup must not remove unowned files");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_failure_returns_error_and_cleans_up_owned_file() {
        let dir = unique_test_dir("writefail");
        let target = dir.join("will-fail.tmp");

        let err = run_in_dir(
            &dir,
            1,
            |d, _| d.join("will-fail.tmp"),
            |_file| Err(io::Error::other("simulated write error")),
        )
        .unwrap_err();
        assert!(err.contains("simulated write error"));
        assert!(
            !target.exists(),
            "owned file must be cleaned up after write failure"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn works_with_arabic_and_unicode_paths() {
        let dir = unique_test_dir("فحص-مجلد-عربي");
        let (outcome, created) = run_in_dir(
            &dir,
            MAX_CREATE_ATTEMPTS,
            candidate_probe_path,
            default_write,
        )
        .unwrap();
        assert_eq!(outcome, Outcome::Allowed);
        assert!(created.to_string_lossy().contains("فحص-مجلد-عربي"));
        assert!(!created.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn creation_failure_on_missing_directory_returns_error() {
        let missing = std::env::temp_dir().join("cfss-probe-definitely-missing-dir-999999");
        let err = run_in_dir(&missing, 2, candidate_probe_path, default_write).unwrap_err();
        assert!(err.contains("could not create temporary probe file"));
    }

    #[test]
    fn zero_max_attempts_rejected() {
        let dir = unique_test_dir("zero");
        let err = create_unique_probe_in(&dir, 0, candidate_probe_path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        fs::remove_dir_all(&dir).unwrap();
    }
}
