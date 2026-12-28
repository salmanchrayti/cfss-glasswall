//! Post-session text report (process count, exit code, and created files).

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct SessionReport {
    pub box_id: String,
    pub policy_id: String,
    pub policy_hash: String,
    pub target: String,
    pub exit_code: Option<u32>,
    pub timed_out: bool,
    pub total_processes: u32,
    pub elapsed_ms: u128,
    pub launch_ms: u128,
    pub created_files: Vec<PathBuf>,
}

pub fn list_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(p),
                Ok(_) => out.push(p),
                _ => {}
            }
        }
    }
    out.sort();
    out
}

impl SessionReport {
    pub fn render(&self) -> String {
        let mut s = String::new();
        s.push_str("=== CFSS session report ===\n");
        s.push_str(&format!("box:      {}\n", self.box_id));
        let hash_prefix: String = self.policy_hash.chars().take(12).collect();
        s.push_str(&format!("policy:   {} ({hash_prefix})\n", self.policy_id));
        s.push_str(&format!("target:   {}\n", self.target));
        s.push_str(&format!("launch:   {} ms\n", self.launch_ms));
        s.push_str(&format!("runtime:  {} ms\n", self.elapsed_ms));
        s.push_str(&format!("processes started: {}\n", self.total_processes));
        match (self.timed_out, self.exit_code) {
            (true, _) => s.push_str("exit:     killed (max runtime exceeded)\n"),
            (false, Some(c)) => s.push_str(&format!("exit:     {c}\n")),
            _ => s.push_str("exit:     unknown\n"),
        }
        s.push_str(&format!("files in work/: {}\n", self.created_files.len()));
        for f in self.created_files.iter().take(50) {
            s.push_str(&format!("  {}\n", f.display()));
        }
        s
    }
}
