//! Broker-trusted policies, loaded once at startup from `Policies\`.
//! Any unexpected or invalid entry rejects the whole store.

use crate::{BrokerError, BrokerResult};
use cfss_core::Policy;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

const MAX_POLICY_BYTES: u64 = 64 * 1024;
const MAX_POLICIES: usize = 256;

#[derive(Default)]
pub struct PolicyStore(BTreeMap<String, Policy>);

/// `[a-z0-9._-]{1,64}`, not starting with a dot.
pub fn valid_policy_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with('.')
        && id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn rejected(path: &Path, why: impl std::fmt::Display) -> BrokerError {
    BrokerError::PolicyValidation(format!("{}: {why}", path.display()))
}

impl PolicyStore {
    pub fn load(dir: &Path) -> BrokerResult<Self> {
        let mut policies = BTreeMap::new();
        for entry in std::fs::read_dir(dir).map_err(|e| rejected(dir, e))? {
            let path = entry.map_err(|e| rejected(dir, e))?.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| rejected(&path, e))?;
            if !meta.is_file() || crate::is_link(&meta) {
                return Err(rejected(&path, "not a regular file"));
            }
            let id = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(".yaml"))
                .filter(|id| valid_policy_id(id))
                .ok_or_else(|| rejected(&path, "name must be <policy_id>.yaml"))?;
            let mut text = String::new();
            std::fs::File::open(&path)
                .and_then(|f| f.take(MAX_POLICY_BYTES + 1).read_to_string(&mut text))
                .map_err(|e| rejected(&path, e))?;
            if text.len() as u64 > MAX_POLICY_BYTES {
                return Err(rejected(&path, "too large"));
            }
            let policy = Policy::from_yaml(&text).map_err(|e| rejected(&path, e))?;
            if policy.policy_id != id {
                return Err(rejected(&path, "policy_id does not match the file name"));
            }
            if policies.len() >= MAX_POLICIES {
                return Err(rejected(dir, "too many policies"));
            }
            policies.insert(id.to_string(), policy);
        }
        Ok(Self(policies))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// There is no default policy: an unknown id is an error.
    pub fn get(&self, id: &str) -> BrokerResult<&Policy> {
        self.0
            .get(id)
            .ok_or_else(|| BrokerError::PolicyValidation("unknown policy id".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHIPPED: &str = include_str!("../../../policies/strict-exe.yaml");
    const ID: &str = "strict-exe-untrusted-v1";

    fn load(files: &[(&str, &str)]) -> BrokerResult<PolicyStore> {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in files {
            std::fs::write(dir.path().join(name), text).unwrap();
        }
        PolicyStore::load(dir.path())
    }

    #[test]
    fn loads_a_valid_policy_and_has_no_default() {
        let store = load(&[("strict-exe-untrusted-v1.yaml", SHIPPED)]).unwrap();
        assert_eq!(store.get(ID).unwrap().policy_id, ID);
        assert!(store.get("other").is_err());
        assert!(load(&[]).unwrap().is_empty());
    }

    #[test]
    fn one_bad_entry_rejects_the_store() {
        let good = ("strict-exe-untrusted-v1.yaml", SHIPPED);
        let weaker = SHIPPED.replacen("default: deny", "default: allow", 1);
        let unknown_field = format!("{SHIPPED}surprise: true\n");
        let v2 = SHIPPED.replacen("schema_version: 1", "schema_version: 2", 1);
        for bad in [
            ("other.yaml", SHIPPED),
            ("notes.txt", "x"),
            ("broken.yaml", "{"),
            ("strict-exe-untrusted-v1.yaml", weaker.as_str()),
            ("strict-exe-untrusted-v1.yaml", unknown_field.as_str()),
            ("strict-exe-untrusted-v1.yaml", v2.as_str()),
        ] {
            let files = if bad.0 == good.0 {
                vec![bad]
            } else {
                vec![good, bad]
            };
            assert!(load(&files).is_err(), "{}", bad.0);
        }
        assert!(PolicyStore::load(Path::new("does-not-exist")).is_err());
    }

    #[test]
    fn policy_ids_cannot_carry_paths() {
        for id in ["", ".x", "..", "a/b", "a\\b", "A", "a:b"] {
            assert!(!valid_policy_id(id), "{id}");
        }
    }
}
