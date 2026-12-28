//! Layout of the Broker-owned storage root `%ProgramData%\CFSS\`. Securing it
//! on Windows is in `storage_secure.rs`.

use std::path::PathBuf;

/// The Broker-owned storage root and its subdirectories.
#[derive(Clone)]
pub struct StorageRoot {
    pub root: PathBuf,
    /// Box-specific data.
    pub boxes_dir: PathBuf,
    /// Box ownership records.
    pub meta_dir: PathBuf,
    pub locks_dir: PathBuf,
    pub audit_dir: PathBuf,
    /// Reserved; staging is not implemented.
    pub staging_dir: PathBuf,
    /// Trusted policies, installed by an administrator.
    pub policies_dir: PathBuf,
    /// Reserved; execution is not implemented.
    pub executions_dir: PathBuf,
    /// Reserved.
    pub temp_dir: PathBuf,
}

impl StorageRoot {
    /// Compute the layout under `root` without touching the filesystem.
    pub fn layout(root: PathBuf) -> Self {
        Self {
            boxes_dir: root.join("Boxes"),
            meta_dir: root.join("Meta"),
            locks_dir: root.join("Locks"),
            audit_dir: root.join("Audit"),
            staging_dir: root.join("Staging"),
            policies_dir: root.join("Policies"),
            executions_dir: root.join("Executions"),
            temp_dir: root.join("Temp"),
            root,
        }
    }

    /// Every directory, parents first.
    pub fn directories(&self) -> [&PathBuf; 9] {
        [
            &self.root,
            &self.boxes_dir,
            &self.meta_dir,
            &self.locks_dir,
            &self.audit_dir,
            &self.staging_dir,
            &self.policies_dir,
            &self.executions_dir,
            &self.temp_dir,
        ]
    }

    /// Ownership record for a box (outside the box).
    pub fn meta_path(&self, box_id: &str) -> PathBuf {
        self.meta_dir.join(format!("{box_id}.box"))
    }

    /// Resolve a box directory under `Boxes/`.
    pub fn box_dir(&self, box_id: &str) -> PathBuf {
        self.boxes_dir.join(box_id)
    }
}
