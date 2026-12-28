//! Box lifecycle with broker-side ownership.
//!
//! Each box has a record in `Meta\` naming its owner and policy. Every
//! operation on an existing box is authorized against that record, using the
//! SID taken from the pipe token. Clients never supply an owner or a path.
//!
//! These operations are not reachable over IPC (see `protocol::availability`).

use crate::{BrokerError, BrokerResult, StorageRoot};
use cfss_core::{BoxId, BoxLayout, Policy};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

const BOX_SUBDIRS: [&str; 4] = ["state", "in", "work", "tmp"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxRecord {
    pub owner_sid: String,
    pub policy_id: String,
    pub policy_hash: String,
}

fn valid_sid(s: &str) -> bool {
    s.len() <= 184
        && s.strip_prefix("S-1-").is_some_and(|rest| {
            rest.split('-')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        })
}

impl BoxRecord {
    fn encode(&self) -> String {
        format!(
            "version=1\nowner_sid={}\npolicy_id={}\npolicy_hash={}\n",
            self.owner_sid, self.policy_id, self.policy_hash
        )
    }

    /// Strict: exactly these four lines, in this order.
    fn decode(text: &str) -> Option<Self> {
        let mut lines = text.strip_suffix('\n')?.split('\n');
        let mut field = |key: &str| lines.next()?.strip_prefix(key)?.strip_prefix('=');
        if field("version")? != "1" {
            return None;
        }
        let record = Self {
            owner_sid: field("owner_sid")?.to_string(),
            policy_id: field("policy_id")?.to_string(),
            policy_hash: field("policy_hash")?.to_string(),
        };
        let hash_ok = record.policy_hash.len() == 64
            && record.policy_hash.bytes().all(|b| b.is_ascii_hexdigit());
        (lines.next().is_none()
            && valid_sid(&record.owner_sid)
            && crate::policy_store::valid_policy_id(&record.policy_id)
            && hash_ok)
            .then_some(record)
    }
}

/// The same error for "no such box" and "someone else's box".
fn denied() -> BrokerError {
    BrokerError::Authorization("box is not available to this caller".into())
}

fn storage(what: &str, e: std::io::Error) -> BrokerError {
    BrokerError::Storage(format!("{what} failed: {e}"))
}

/// `Ok(false)` if absent; an error if it is anything but a plain directory.
fn plain_dir(path: &Path) -> BrokerResult<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() && !crate::is_link(&m) => Ok(true),
        Ok(_) => Err(BrokerError::Storage(
            "refusing a link or non-directory in the box tree".into(),
        )),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(storage("stat", e)),
    }
}

/// Box manager: owns per-box state and lifecycle operations.
pub struct BoxManager {
    storage: StorageRoot,
    /// The broker is the only writer, so one lock serializes all changes.
    lock: Mutex<()>,
}

impl BoxManager {
    pub fn new(storage: StorageRoot) -> Self {
        Self {
            storage,
            lock: Mutex::new(()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read_record(&self, id: &BoxId) -> BrokerResult<Option<BoxRecord>> {
        let path = self.storage.meta_path(id.as_str());
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() && !crate::is_link(&m) && m.len() <= 1024 => {}
            Ok(_) => return Err(BrokerError::Storage("invalid box record".into())),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(storage("stat record", e)),
        }
        let text = std::fs::read_to_string(&path).map_err(|e| storage("read record", e))?;
        BoxRecord::decode(&text)
            .map(Some)
            .ok_or_else(|| BrokerError::Storage("corrupt box record".into()))
    }

    fn owned(&self, caller_sid: &str, id: &BoxId) -> BrokerResult<BoxRecord> {
        self.read_record(id)?
            .filter(|r| r.owner_sid == caller_sid)
            .ok_or_else(denied)
    }

    /// Publish the record atomically and without replacing an existing one.
    fn claim(&self, id: &BoxId, record: &BoxRecord) -> BrokerResult<()> {
        let path = self.storage.meta_path(id.as_str());
        let tmp = path.with_extension("new");
        // A leftover from an interrupted create; only the broker writes here.
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(storage("remove stale record", e)),
        }
        let result = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .and_then(|mut f| {
                f.write_all(record.encode().as_bytes())?;
                f.sync_all()
            })
            .and_then(|()| std::fs::hard_link(&tmp, &path))
            .map_err(|e| storage("write record", e));
        let _ = std::fs::remove_file(&tmp);
        result
    }

    pub fn create_box(&self, caller_sid: &str, id: &BoxId, policy: &Policy) -> BrokerResult<()> {
        let record = BoxRecord {
            owner_sid: caller_sid.to_string(),
            policy_id: policy.policy_id.clone(),
            policy_hash: policy.hash(),
        };
        if BoxRecord::decode(&record.encode()).as_ref() != Some(&record) {
            return Err(BrokerError::Internal("unrecordable box owner".into()));
        }
        let _guard = self.lock();
        if let Some(existing) = self.read_record(id)? {
            return Err(if existing.owner_sid == caller_sid {
                BrokerError::BoxAlreadyExists(id.as_str().into())
            } else {
                denied()
            });
        }
        let layout = BoxLayout::new(&self.storage.boxes_dir, id);
        if plain_dir(&layout.root)? {
            return Err(BrokerError::Storage("box directory has no record".into()));
        }
        self.claim(id, &record)?;
        if let Err(e) = layout.create_dirs() {
            let _ = std::fs::remove_dir_all(&layout.root);
            let _ = std::fs::remove_file(self.storage.meta_path(id.as_str()));
            return Err(storage("create box", e));
        }
        Ok(())
    }

    /// Ids of the caller's own boxes, sorted.
    pub fn list_boxes(&self, caller_sid: &str) -> BrokerResult<Vec<String>> {
        let _guard = self.lock();
        let mut boxes = Vec::new();
        let entries = std::fs::read_dir(&self.storage.meta_dir).map_err(|e| storage("list", e))?;
        for entry in entries {
            let name = entry.map_err(|e| storage("list", e))?.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|n| n.strip_suffix(".box"))
                .and_then(BoxId::parse)
            else {
                continue;
            };
            if self
                .read_record(&id)?
                .is_some_and(|r| r.owner_sid == caller_sid)
            {
                boxes.push(id.as_str().to_string());
            }
        }
        boxes.sort();
        Ok(boxes)
    }

    /// The record, and whether the box directory is present.
    pub fn details(&self, caller_sid: &str, id: &BoxId) -> BrokerResult<(BoxRecord, bool)> {
        let _guard = self.lock();
        let record = self.owned(caller_sid, id)?;
        let exists = plain_dir(&self.storage.box_dir(id.as_str()))?;
        Ok((record, exists))
    }

    /// Empty the box, keeping its owner and policy binding. `current` must be
    /// the broker's policy for the box, unchanged since creation.
    pub fn reset_box(&self, caller_sid: &str, id: &BoxId, current: &Policy) -> BrokerResult<()> {
        let _guard = self.lock();
        let record = self.owned(caller_sid, id)?;
        if current.policy_id != record.policy_id || current.hash() != record.policy_hash {
            return Err(BrokerError::PolicyHashMismatch(id.as_str().into()));
        }
        let root = self.storage.box_dir(id.as_str());
        if !plain_dir(&root)? {
            return Err(BrokerError::BoxNotFound(id.as_str().into()));
        }
        // Check all four before deleting any.
        for sub in BOX_SUBDIRS {
            plain_dir(&root.join(sub))?;
        }
        for sub in BOX_SUBDIRS {
            let path = root.join(sub);
            if plain_dir(&path)? {
                // Does not follow links or junctions found inside the tree.
                std::fs::remove_dir_all(&path).map_err(|e| storage("reset", e))?;
            }
            std::fs::create_dir(&path).map_err(|e| storage("reset", e))?;
        }
        Ok(())
    }

    /// Policy of an owned box, for looking up the current one.
    pub fn policy_id(&self, caller_sid: &str, id: &BoxId) -> BrokerResult<String> {
        let _guard = self.lock();
        Ok(self.owned(caller_sid, id)?.policy_id)
    }

    /// Remove the tree, then the record, so an interrupted purge can be
    /// retried by the owner. AppContainer profiles are not touched because
    /// the broker creates none.
    pub fn purge_box(&self, caller_sid: &str, id: &BoxId) -> BrokerResult<()> {
        let _guard = self.lock();
        self.owned(caller_sid, id)?;
        let root = self.storage.box_dir(id.as_str());
        if plain_dir(&root)? {
            std::fs::remove_dir_all(&root).map_err(|e| storage("purge", e))?;
        }
        std::fs::remove_file(self.storage.meta_path(id.as_str()))
            .map_err(|e| storage("remove record", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "S-1-5-21-1-1-1-1001";
    const BOB: &str = "S-1-5-21-1-1-1-1002";

    fn setup() -> (tempfile::TempDir, BoxManager, Policy, BoxId) {
        let dir = tempfile::tempdir().unwrap();
        let storage = StorageRoot::layout(dir.path().to_path_buf());
        for d in [&storage.boxes_dir, &storage.meta_dir] {
            std::fs::create_dir(d).unwrap();
        }
        let policy = Policy::from_yaml(include_str!("../../../policies/strict-exe.yaml")).unwrap();
        (dir, BoxManager::new(storage), policy, BoxId::named("a"))
    }

    fn is_denied<T>(r: BrokerResult<T>) -> bool {
        matches!(r, Err(BrokerError::Authorization(_)))
    }

    #[test]
    fn another_user_can_do_nothing_with_a_box() {
        let (_dir, boxes, policy, id) = setup();
        boxes.create_box(ALICE, &id, &policy).unwrap();
        let marker = boxes.storage.box_dir(id.as_str()).join("state/keep");
        std::fs::write(&marker, "x").unwrap();

        assert!(is_denied(boxes.details(BOB, &id)));
        assert!(is_denied(boxes.reset_box(BOB, &id, &policy)));
        assert!(is_denied(boxes.purge_box(BOB, &id)));
        assert!(is_denied(boxes.create_box(BOB, &id, &policy)));
        assert!(boxes.list_boxes(BOB).unwrap().is_empty());
        assert!(marker.exists());
        assert_eq!(boxes.list_boxes(ALICE).unwrap(), [id.as_str()]);
        // A missing box is indistinguishable from a foreign one.
        assert!(is_denied(boxes.details(BOB, &BoxId::named("none"))));
    }

    #[test]
    fn owner_lifecycle() {
        let (_dir, boxes, policy, id) = setup();
        boxes.create_box(ALICE, &id, &policy).unwrap();
        assert!(matches!(
            boxes.create_box(ALICE, &id, &policy),
            Err(BrokerError::BoxAlreadyExists(_))
        ));
        let (record, exists) = boxes.details(ALICE, &id).unwrap();
        assert_eq!((record.policy_hash, exists), (policy.hash(), true));
        let marker = boxes.storage.box_dir(id.as_str()).join("work/f");
        std::fs::write(&marker, "x").unwrap();
        boxes.reset_box(ALICE, &id, &policy).unwrap();
        assert!(!marker.exists() && marker.parent().unwrap().is_dir());
        boxes.purge_box(ALICE, &id).unwrap();
        assert!(!boxes.storage.box_dir(id.as_str()).exists());
        assert!(is_denied(boxes.details(ALICE, &id)));
    }

    #[test]
    fn a_changed_policy_blocks_reset() {
        let (_dir, boxes, mut policy, id) = setup();
        boxes.create_box(ALICE, &id, &policy).unwrap();
        policy.resources.max_processes += 1;
        assert!(matches!(
            boxes.reset_box(ALICE, &id, &policy),
            Err(BrokerError::PolicyHashMismatch(_))
        ));
    }

    #[test]
    fn a_corrupt_record_fails_closed() {
        let (_dir, boxes, policy, id) = setup();
        boxes.create_box(ALICE, &id, &policy).unwrap();
        std::fs::write(boxes.storage.meta_path(id.as_str()), "owner_sid=x\n").unwrap();
        assert!(boxes.details(ALICE, &id).is_err());
        assert!(boxes.purge_box(ALICE, &id).is_err());
        assert!(boxes.storage.box_dir(id.as_str()).exists());
    }

    #[cfg(unix)]
    #[test]
    fn links_in_the_box_tree_are_not_followed() {
        let (dir, boxes, policy, id) = setup();
        boxes.create_box(ALICE, &id, &policy).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("sentinel"), "x").unwrap();
        let root = boxes.storage.box_dir(id.as_str());
        std::os::unix::fs::symlink(&outside, root.join("work/nested")).unwrap();
        boxes.reset_box(ALICE, &id, &policy).unwrap();
        std::fs::remove_dir(root.join("tmp")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("tmp")).unwrap();
        assert!(boxes.reset_box(ALICE, &id, &policy).is_err());
        boxes.purge_box(ALICE, &id).unwrap();
        assert!(outside.join("sentinel").exists());
    }
}
