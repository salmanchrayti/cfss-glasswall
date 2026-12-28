//! Box identity and on-disk layout (foundation doc, section 7.1).
//! A Box has a stable id -> stable AppContainer name -> stable SID.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxId(String);

impl BoxId {
    /// `per_file` strategy: derived from the file's SHA-256.
    pub fn per_file(sha256_hex: &str) -> Self {
        // Accept only a complete SHA-256 digest. Never slice arbitrary UTF-8
        // input or derive an identity from a malformed/truncated digest.
        let normalized = sha256_hex.to_ascii_lowercase();
        let digest = if normalized.len() == 64 && normalized.bytes().all(|b| b.is_ascii_hexdigit())
        {
            normalized
        } else {
            let fallback = Sha256::digest(sha256_hex.as_bytes());
            fallback.iter().map(|b| format!("{b:02x}")).collect()
        };
        Self(format!("f{}", &digest[..16]))
    }

    /// `named` / `per_publisher` strategy: derived from a user-chosen name.
    /// Hashed so arbitrary (even hostile) names can never reach a path or
    /// AppContainer name unsanitised.
    pub fn named(name: &str) -> Self {
        let d = Sha256::digest(name.trim().to_lowercase().as_bytes());
        let hex: String = d.iter().take(8).map(|b| format!("{b:02x}")).collect();
        Self(format!("n{hex}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// AppContainer profile name (max 64 chars; [A-Za-z0-9._-] only).
    pub fn appcontainer_name(&self) -> String {
        format!("cfss.box.{}", self.0)
    }

    /// Parse an id previously produced by this type (for `box reset <id>`).
    pub fn parse(s: &str) -> Option<Self> {
        let prefix = s.as_bytes().first().copied()?;
        let digits = s.get(1..)?;
        let expected_len = match prefix {
            b'f' => 16,
            b'n' => 16,
            _ => return None,
        };
        (digits.len() == expected_len
            && digits
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
        .then(|| Self(s.to_string()))
    }
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Boxes/<box_id>/{state,in,work,tmp}
#[derive(Debug, Clone)]
pub struct BoxLayout {
    pub root: PathBuf,
    pub state: PathBuf,
    pub input: PathBuf,
    pub work: PathBuf,
    pub tmp: PathBuf,
}

impl BoxLayout {
    pub fn new(boxes_root: &Path, id: &BoxId) -> Self {
        let root = boxes_root.join(id.as_str());
        Self {
            state: root.join("state"),
            input: root.join("in"),
            work: root.join("work"),
            tmp: root.join("tmp"),
            root,
        }
    }

    /// Metadata file storing the last verified policy SHA-256 *outside* the box.
    pub fn policy_hash_path(boxes_root: &Path, id: &BoxId) -> PathBuf {
        boxes_root
            .join(".meta")
            .join(format!("{}.policy-hash", id.as_str()))
    }

    /// Lock file stored *outside* the box for per-box concurrency serialization.
    pub fn lock_path(boxes_root: &Path, id: &BoxId) -> PathBuf {
        boxes_root
            .join(".locks")
            .join(format!("{}.lock", id.as_str()))
    }

    pub fn create_dirs(&self) -> std::io::Result<()> {
        for d in [&self.state, &self.input, &self.work, &self.tmp] {
            std::fs::create_dir_all(d)?;
        }
        Ok(())
    }

    /// Expand `${SESSION}` / `${BOX}` in policy paths. Anything else that still
    /// contains `${`, traversal components, or Windows stream markers is rejected.
    pub fn expand(&self, template: &str) -> Option<PathBuf> {
        if template.contains('\0') || template.contains(':') {
            return None;
        }
        let rest = if template == "${SESSION}" || template == "${BOX}" {
            ""
        } else {
            template
                .strip_prefix("${SESSION}/")
                .or_else(|| template.strip_prefix("${SESSION}\\"))
                .or_else(|| template.strip_prefix("${BOX}/"))
                .or_else(|| template.strip_prefix("${BOX}\\"))?
        };
        if rest.contains("${") {
            return None;
        }
        if rest
            .split(['/', '\\'])
            .any(|part| part == ".." || part == ".")
        {
            return None;
        }
        if rest.is_empty() {
            Some(self.root.clone())
        } else {
            Some(self.root.join(rest))
        }
    }
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Reject file names that could escape the `in` directory or alias Windows devices.
pub fn safe_file_name(p: &Path) -> Option<String> {
    let n = p.file_name()?.to_str()?;
    if n.is_empty()
        || n.contains(['/', '\\', ':', '\0'])
        || n.bytes().any(|b| b < 0x20)
        || n == "."
        || n == ".."
        || n.ends_with(['.', ' '])
        || is_windows_reserved_device_name(n)
    {
        return None;
    }
    Some(n.to_string())
}
