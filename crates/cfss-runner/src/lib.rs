//! cfss-runner: Light backend (AppContainer + Job Object). Windows only.
#[cfg(not(windows))]
use cfss_core::SessionReport;
use cfss_core::{BoxId, Policy};
use std::path::{Path, PathBuf};

/// Return true if `meta` describes a symbolic link or (on Windows) an NTFS
/// reparse point such as a directory junction.
pub fn is_reparse_point_or_symlink(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

#[derive(Debug, thiserror::Error)]
pub enum RunnerError {
    #[error("the Light backend only runs on Windows 10/11")]
    UnsupportedPlatform,
    #[error("{0}")]
    Refused(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("win32 call {call} failed: 0x{code:08X}")]
    Win32 { call: &'static str, code: u32 },
}

pub struct RunRequest<'a> {
    pub target: &'a Path,
    pub policy: &'a Policy,
    pub boxes_root: &'a Path,
    pub box_id: BoxId,
    /// Keep the box (profile + state) after the run; otherwise purge it.
    pub persist: bool,
}

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::{purge_box, reset_box, run};

#[cfg(not(windows))]
pub fn run(_: RunRequest<'_>) -> Result<SessionReport, RunnerError> {
    Err(RunnerError::UnsupportedPlatform)
}
#[cfg(not(windows))]
pub fn purge_box(_: &Path, _: &BoxId) -> Result<(), RunnerError> {
    Err(RunnerError::UnsupportedPlatform)
}
#[cfg(not(windows))]
pub fn reset_box(_: &Path, _: &BoxId) -> Result<(), RunnerError> {
    Err(RunnerError::UnsupportedPlatform)
}

/// Listing returns only valid, non-reparse box directories directly under `boxes_root`.
pub fn list_boxes(boxes_root: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(boxes_root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let Some(name) = e.file_name().to_str().map(str::to_owned) else {
                return false;
            };
            if BoxId::parse(&name).is_none() {
                return false;
            }
            match std::fs::symlink_metadata(e.path()) {
                Ok(meta) => !is_reparse_point_or_symlink(&meta) && meta.is_dir(),
                Err(_) => false,
            }
        })
        .map(|e| e.path())
        .collect();
    v.sort();
    v
}
