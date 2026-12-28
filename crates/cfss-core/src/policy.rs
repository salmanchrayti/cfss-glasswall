//! Policy schema (foundation doc, section 4 and 7.4) with strict validation.
//! Unknown fields are rejected so a typo can never silently weaken a policy.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("failed to parse policy: {0}")]
    Parse(#[from] serde_yaml::Error),
    #[error("unsupported schema_version {0} (expected 1)")]
    SchemaVersion(u32),
    #[error("policy violates strict invariants: {0}")]
    Invariant(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema_version: u32,
    pub policy_id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, rename = "match")]
    pub match_rules: Option<MatchRules>,
    pub isolation: Isolation,
    pub filesystem: Filesystem,
    pub registry: Registry,
    pub network: Network,
    pub os: OsRules,
    pub resources: Resources,
    pub clipboard: Clipboard,
    pub session: SessionCfg,
    #[serde(default, rename = "box")]
    pub box_cfg: Option<BoxCfg>,
    #[serde(default)]
    pub tagging: Option<Tagging>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchRules {
    #[serde(default)]
    pub file_type: Vec<String>,
    #[serde(default)]
    pub any_of: Vec<serde_yaml::Value>,
    #[serde(default)]
    pub except: Vec<serde_yaml::Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    Light,
    Hard,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Isolation {
    pub backend: Backend,
    #[serde(default)]
    pub ultra_strict_lpac: bool,
    #[serde(default = "default_low")]
    pub integrity_level: String,
}
fn default_low() -> String {
    "low".into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    ReadExecute,
    ReadWrite,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsAllow {
    pub path: String,
    pub access: Access,
    #[serde(default)]
    pub quota_mb: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultAction {
    Deny,
    Allow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filesystem {
    pub default: DefaultAction,
    #[serde(default)]
    pub allow: Vec<FsAllow>,
    #[serde(default)]
    pub deny_always: Vec<String>,
    #[serde(default)]
    pub user_grants: Vec<serde_yaml::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub default: DefaultAction,
    #[serde(default)]
    pub private_hive_only: bool,
    #[serde(default)]
    pub deny_always: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetMode {
    Offline,
    Allowlist,
    Monitor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub mode: NetMode,
    #[serde(default)]
    pub allowlist: Vec<serde_yaml::Value>,
    #[serde(default)]
    pub log_attempts: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsRules {
    #[serde(default)]
    pub allow_elevation: bool,
    #[serde(default = "yes")]
    pub block_persistence: bool,
    #[serde(default = "yes")]
    pub allow_child_processes: bool,
    #[serde(default)]
    pub max_child_processes: Option<u32>,
    #[serde(default = "yes")]
    pub allow_dynamic_code: bool,
}
fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub max_memory_mb: u64,
    pub cpu_rate_percent: u32,
    pub max_runtime_minutes: u64,
    pub max_processes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Toggle {
    Deny,
    Allow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clipboard {
    pub read: Toggle,
    pub write: Toggle,
    #[serde(default)]
    pub paste_in_once: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCfg {
    pub on_exit: String,
    #[serde(default)]
    pub retain_report_days: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoxCfg {
    pub id_strategy: String,
    #[serde(default)]
    pub name: Option<String>,
    pub persistence: String,
    #[serde(default)]
    pub state: Option<serde_yaml::Value>,
    #[serde(default)]
    pub reassert: Option<serde_yaml::Value>,
    #[serde(default)]
    pub snapshots: Option<serde_yaml::Value>,
    #[serde(default)]
    pub export_gate: Option<String>,
    #[serde(default)]
    pub on_dirty: Option<String>,
    #[serde(default)]
    pub ttl_days: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tagging {
    pub persistent: bool,
    pub tag: String,
}

/// Paths that must never be granted to a sandboxed session (FS-02).
const FORBIDDEN_GRANT_MARKERS: &[&str] = &[
    "${USERPROFILE}",
    "documents",
    "desktop",
    "pictures",
    "downloads",
    "appdata",
];

impl Policy {
    pub fn from_yaml(text: &str) -> Result<Self, PolicyError> {
        let p: Policy = serde_yaml::from_str(text)?;
        p.validate()?;
        Ok(p)
    }

    /// SHA-256 over the canonical (re-serialised) policy; used for the
    /// "policy hash check" on every re-assert (section 7.1, item 4).
    pub fn hash(&self) -> String {
        let canon = serde_yaml::to_string(self).expect("policy serialises");
        let d = Sha256::digest(canon.as_bytes());
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Enforce the non-negotiable Strict Default Policy invariants (3.3).
    pub fn validate(&self) -> Result<(), PolicyError> {
        let bad = |m: &str| Err(PolicyError::Invariant(m.to_string()));
        if self.schema_version != 1 {
            return Err(PolicyError::SchemaVersion(self.schema_version));
        }
        if self.policy_id.trim().is_empty() {
            return bad("policy_id must not be empty");
        }
        if self.isolation.integrity_level != "low" {
            return bad("this schema currently supports only integrity_level: low");
        }
        if !self.filesystem.user_grants.is_empty() {
            return bad("filesystem.user_grants are not implemented; refusing user-defined grants");
        }
        if self.session.on_exit != "report_then_ask"
            && self.session.on_exit != "purge"
            && self.session.on_exit != "keep"
        {
            return bad("session.on_exit must be report_then_ask, purge, or keep");
        }
        if self.filesystem.default != DefaultAction::Deny {
            return bad("FS-01: filesystem.default must be deny");
        }
        if self.registry.default != DefaultAction::Deny {
            return bad("REG-01: registry.default must be deny");
        }
        if self.os.allow_elevation {
            return bad("OS-01: allow_elevation must be false");
        }
        if !self.os.block_persistence {
            return bad("OS-02: block_persistence must be true");
        }
        if self.resources.max_memory_mb == 0
            || self.resources.max_processes == 0
            || self.resources.max_runtime_minutes == 0
            || !(1..=100).contains(&self.resources.cpu_rate_percent)
        {
            return bad("RES-01: resource caps must be set (cpu 1..=100)");
        }
        let max_mem_bytes = self.resources.max_memory_mb.checked_mul(1024 * 1024);
        if max_mem_bytes.is_none()
            || max_mem_bytes.is_some_and(|bytes| usize::try_from(bytes).is_err())
        {
            return bad("RES-01: max_memory_mb overflows platform address space");
        }
        let max_runtime_ms = self.resources.max_runtime_minutes.checked_mul(60_000);
        if max_runtime_ms.is_none() || max_runtime_ms.is_some_and(|ms| ms >= u32::MAX as u64) {
            return bad("RES-01: max_runtime_minutes exceeds supported WaitForSingleObject limit");
        }
        for a in &self.filesystem.allow {
            let lower = a.path.to_lowercase();
            if a.quota_mb == Some(0) {
                return bad("FS-01: quota_mb must be greater than zero when specified");
            }
            if a.path.contains('\0') {
                return bad("FS-01: NUL bytes are not allowed in allow paths");
            }
            if a.path.contains(':') {
                return bad("FS-01: ':' (drive letters or alternate data streams) is not allowed in allow paths");
            }
            if a.path
                .split(['/', '\\'])
                .any(|part| part == ".." || part == ".")
            {
                return bad("FS-01: dot path components are not allowed in allow paths");
            }
            let in_session = lower == "${session}"
                || lower.starts_with("${session}/")
                || lower.starts_with("${session}\\");
            let in_box =
                lower == "${box}" || lower.starts_with("${box}/") || lower.starts_with("${box}\\");
            if !in_session && !in_box {
                return Err(PolicyError::Invariant(format!(
                    "FS-01: allow path '{}' must live under ${{SESSION}} or ${{BOX}}",
                    a.path
                )));
            }
            if a.path.contains("..") {
                return bad("FS-01: '..' is not allowed in allow paths");
            }
            for m in FORBIDDEN_GRANT_MARKERS {
                if lower.contains(&m.to_lowercase()) {
                    return Err(PolicyError::Invariant(format!(
                        "FS-02: allow path '{}' touches protected location '{m}'",
                        a.path
                    )));
                }
            }
        }
        if self.network.mode == NetMode::Allowlist && self.network.allowlist.is_empty() {
            return bad("NET-02: allowlist mode requires a non-empty allowlist");
        }
        if self.network.mode == NetMode::Offline && !self.network.allowlist.is_empty() {
            return bad("NET-01: offline mode must not carry an allowlist");
        }
        if self.registry.deny_always.is_empty() {
            return bad("REG-01: registry.deny_always must explicitly include protected roots");
        }
        if self.os.max_child_processes == Some(0) {
            return bad("OS-04: max_child_processes must be greater than zero");
        }
        if let Some(box_cfg) = &self.box_cfg {
            if !matches!(
                box_cfg.id_strategy.as_str(),
                "per_file" | "per_publisher" | "named"
            ) {
                return bad("box.id_strategy must be per_file, per_publisher, or named");
            }
            if !matches!(
                box_cfg.persistence.as_str(),
                "persistent" | "ephemeral" | "persistent_snapshot"
            ) {
                return bad(
                    "box.persistence must be persistent, ephemeral, or persistent_snapshot",
                );
            }
            if let Some(gate) = &box_cfg.export_gate {
                if !matches!(gate.as_str(), "ask" | "deny" | "allow_to_folder") {
                    return bad("box.export_gate must be ask, deny, or allow_to_folder");
                }
            }
            if box_cfg.ttl_days == Some(0) {
                return bad("box.ttl_days must be greater than zero when specified");
            }
        }
        Ok(())
    }

    /// Capabilities that this source snapshot cannot honestly claim to enforce.
    /// A caller must refuse execution when this list is non-empty.
    pub fn unsupported_by_current_runner(&self) -> Vec<&'static str> {
        let mut unsupported = Vec::new();
        if self.isolation.backend != Backend::Light {
            unsupported.push("isolation.backend=hard (Hyper-V/VM backend is not implemented)");
        }
        if self.isolation.ultra_strict_lpac {
            unsupported.push("isolation.ultra_strict_lpac (LPAC mode is not implemented)");
        }
        if self.match_rules.is_some() {
            unsupported.push("file matching, publisher/signature/Mark-of-the-Web evaluation");
        }
        if self.network.mode != NetMode::Offline {
            unsupported.push("network allowlist/monitor enforcement (WFP is not implemented)");
        }
        unsupported.push("registry isolation rules (no private-hive broker or registry filter)");
        if self
            .filesystem
            .allow
            .iter()
            .any(|rule| rule.quota_mb.is_some())
        {
            unsupported.push("filesystem quotas");
        }
        if self.filesystem.allow.iter().any(|rule| {
            let norm = rule.path.replace('\\', "/").to_ascii_lowercase();
            !matches!(
                (norm.as_str(), rule.access),
                ("${session}/in" | "${box}/in", Access::ReadExecute)
                    | ("${session}/work" | "${box}/work", Access::ReadWrite)
            )
        }) {
            unsupported
                .push("custom filesystem.allow rules (Runner hardcodes box directory DACLs)");
        }
        if !self.filesystem.deny_always.is_empty() {
            unsupported.push("filesystem deny_always enforcement beyond AppContainer ACLs");
        }
        unsupported
            .push("complete persistence prevention (Run keys, services, tasks, startup locations)");
        if !self.os.allow_child_processes {
            unsupported.push("blocking child processes (PROCESS_CREATION_CHILD_PROCESS_RESTRICTED wired in win.rs but not yet live-verified on Windows)");
        }
        if self.os.allow_child_processes && self.os.max_child_processes.is_some() {
            unsupported.push("separate child-process limit (only total Job process limit exists)");
        }
        if self.clipboard.read == Toggle::Allow || self.clipboard.write == Toggle::Allow {
            unsupported.push(
                "clipboard allow mode (Runner unconditionally applies Job UI clipboard limits)",
            );
        }
        if self.clipboard.paste_in_once {
            unsupported.push("one-time clipboard broker operation");
        }
        unsupported.push("session exit policy and report retention lifecycle");
        if self.box_cfg.is_some() {
            unsupported.push(
                "advanced box state, snapshots, TTL, export gate, and re-assert configuration",
            );
        }
        if self.tagging.as_ref().is_some_and(|tag| tag.persistent) {
            unsupported.push("persistent file tagging");
        }
        unsupported
    }
}
