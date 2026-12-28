use cfss_core::{boxes::*, Policy};
use std::path::Path;

const STRICT: &str = include_str!("../../../policies/strict-exe.yaml");

#[test]
fn strict_policy_parses_and_is_stable() {
    let p = Policy::from_yaml(STRICT).unwrap();
    assert_eq!(p.policy_id, "strict-exe-untrusted-v1");
    assert_eq!(p.hash(), Policy::from_yaml(STRICT).unwrap().hash());
    assert_eq!(p.hash().len(), 64);
}

fn mutate(from: &str, to: &str) -> Result<Policy, cfss_core::PolicyError> {
    let normalized = STRICT.replace("\r\n", "\n");
    let from_norm = from.replace("\r\n", "\n");
    let to_norm = to.replace("\r\n", "\n");
    assert!(
        normalized.contains(&from_norm),
        "test fixture drifted: {from}"
    );
    Policy::from_yaml(&normalized.replace(&from_norm, &to_norm))
}

#[test]
fn weakening_changes_hash() {
    let a = Policy::from_yaml(STRICT).unwrap().hash();
    let b = mutate("max_processes: 16", "max_processes: 17")
        .unwrap()
        .hash();
    assert_ne!(a, b);
}

#[test]
fn rejects_elevation_persistence_and_default_allow() {
    assert!(mutate("allow_elevation: false", "allow_elevation: true").is_err());
    assert!(mutate("block_persistence: true", "block_persistence: false").is_err());
    assert!(mutate("  default: deny\n  allow:", "  default: allow\n  allow:").is_err());
}

#[test]
fn rejects_grants_outside_session_or_into_user_folders() {
    assert!(mutate("'${SESSION}/work'", "'C:/Users/me/Documents'").is_err());
    assert!(mutate("'${SESSION}/work'", "'${SESSION}/../Documents'").is_err());
    assert!(mutate("{ path: '${SESSION}/in'", "{ path: '${SESSION}/Downloads'").is_err());
}

#[test]
fn rejects_unknown_fields_and_bad_network() {
    assert!(Policy::from_yaml(&format!("{STRICT}\nbogus_key: 1\n")).is_err());
    assert!(mutate("mode: offline", "mode: allowlist").is_err());
    assert!(mutate("cpu_rate_percent: 50", "cpu_rate_percent: 0").is_err());
}

#[test]
fn box_ids_are_stable_and_sanitised() {
    let id = BoxId::named("Invoice-Tool");
    assert_eq!(id, BoxId::named("  invoice-tool "));
    assert!(BoxId::parse(id.as_str()).is_some());
    assert!(BoxId::parse("../etc").is_none());
    assert!(BoxId::parse("nZZ").is_none());
    assert!(id.appcontainer_name().len() <= 64);
    assert_ne!(BoxId::named("a"), BoxId::named("b"));
    let f = BoxId::per_file(&"ab".repeat(32));
    assert_eq!(f.as_str(), "fabababababababab");
}

#[test]
fn layout_expands_only_known_variables() {
    let l = BoxLayout::new(Path::new("/b"), &BoxId::named("x"));
    assert!(l.expand("${SESSION}/in").is_some());
    assert!(l.expand("${USERPROFILE}/x").is_none());
}

#[test]
fn file_name_escape_rejected() {
    assert!(safe_file_name(Path::new("a/setup.exe")).is_some());
    assert!(safe_file_name(Path::new("/")).is_none());
}

#[test]
fn box_id_parser_requires_exact_digest_length() {
    assert!(BoxId::parse("f0123456789abcdef").is_some());
    assert!(BoxId::parse("n0123456789abcdef").is_some());
    assert!(BoxId::parse("fabc").is_none());
    assert!(BoxId::parse("n0123456789abcdef0").is_none());
    assert!(BoxId::parse("f0123456789abcdeé").is_none());
}

#[test]
fn malformed_file_digest_never_panics_or_creates_path_input() {
    let a = BoxId::per_file("not-a-digest");
    let b = BoxId::per_file("not-a-digest");
    assert_eq!(a, b);
    assert_eq!(a.as_str().len(), 17);
    assert!(BoxId::parse(a.as_str()).is_some());
}

#[test]
fn unsupported_capabilities_are_reported_instead_of_implied() {
    let p = Policy::from_yaml(STRICT).unwrap();
    let unsupported = p.unsupported_by_current_runner();
    assert!(unsupported.iter().any(|item| item.contains("registry")));
    assert!(unsupported.iter().any(|item| item.contains("clipboard")));
    assert!(unsupported
        .iter()
        .any(|item| item.contains("persistent file tagging")));
}

#[test]
fn rejects_zero_filesystem_quota_and_unknown_session_exit_action() {
    assert!(mutate("quota_mb: 512", "quota_mb: 0").is_err());
    assert!(mutate("on_exit: report_then_ask", "on_exit: silently_ignore").is_err());
}

#[test]
fn rejects_session_prefix_confusion_and_streams() {
    assert!(mutate("'${SESSION}/work'", "'${SESSION}_escape/work'").is_err());
    assert!(mutate("'${SESSION}/work'", "'${BOX}evil/work'").is_err());
    assert!(mutate("'${SESSION}/work'", "'${SESSION}/work:stream'").is_err());
    assert!(mutate("'${SESSION}/work'", "'${SESSION}/./work'").is_err());
}

#[test]
fn rejects_overflowing_resource_limits() {
    assert!(mutate("max_memory_mb: 2048", "max_memory_mb: 18446744073709551615").is_err());
    assert!(mutate("max_runtime_minutes: 30", "max_runtime_minutes: 100000").is_err());
}

#[test]
fn rejects_invalid_box_cfg_values() {
    let with_bad_strategy =
        format!("{STRICT}\nbox:\n  id_strategy: random\n  persistence: persistent\n");
    assert!(Policy::from_yaml(&with_bad_strategy).is_err());

    let with_bad_persistence =
        format!("{STRICT}\nbox:\n  id_strategy: named\n  persistence: forever\n");
    assert!(Policy::from_yaml(&with_bad_persistence).is_err());

    let with_zero_ttl =
        format!("{STRICT}\nbox:\n  id_strategy: named\n  persistence: persistent\n  ttl_days: 0\n");
    assert!(Policy::from_yaml(&with_zero_ttl).is_err());
}

#[test]
fn unsupported_reports_hard_lpac_child_block_and_custom_allow() {
    let p_hard = mutate("backend: light", "backend: hard").unwrap();
    assert!(p_hard
        .unsupported_by_current_runner()
        .iter()
        .any(|s| s.contains("hard")));

    let p_lpac = mutate("ultra_strict_lpac: false", "ultra_strict_lpac: true").unwrap();
    assert!(p_lpac
        .unsupported_by_current_runner()
        .iter()
        .any(|s| s.contains("LPAC")));

    let p_no_child = mutate(
        "allow_child_processes: true",
        "allow_child_processes: false",
    )
    .unwrap();
    assert!(p_no_child
        .unsupported_by_current_runner()
        .iter()
        .any(|s| s.contains("blocking child processes")));

    let p_custom_fs = mutate("'${SESSION}/work'", "'${SESSION}/cache'").unwrap();
    assert!(p_custom_fs
        .unsupported_by_current_runner()
        .iter()
        .any(|s| s.contains("custom filesystem.allow")));

    let p_clip_allow = mutate("read: deny", "read: allow").unwrap();
    assert!(p_clip_allow
        .unsupported_by_current_runner()
        .iter()
        .any(|s| s.contains("clipboard allow mode")));
}

#[test]
fn layout_expand_enforces_boundary_and_rejects_traversal() {
    let l = BoxLayout::new(Path::new("/b"), &BoxId::named("x"));
    assert!(l.expand("${SESSION}").is_some());
    assert!(l.expand("${SESSION}/in").is_some());
    assert!(l.expand("${BOX}\\work").is_some());
    assert!(l.expand("${SESSION}_evil/in").is_none());
    assert!(l.expand("${SESSION}/../escape").is_none());
    assert!(l.expand("${SESSION}/in:ads").is_none());
}

#[test]
fn safe_file_name_rejects_windows_reserved_and_trailing_dots() {
    assert!(safe_file_name(Path::new("NUL")).is_none());
    assert!(safe_file_name(Path::new("con.exe")).is_none());
    assert!(safe_file_name(Path::new("COM1.txt")).is_none());
    assert!(safe_file_name(Path::new("setup.exe.")).is_none());
    assert!(safe_file_name(Path::new("setup.exe ")).is_none());
    assert!(safe_file_name(Path::new("أداة.exe")).is_some());
}

#[test]
fn offline_with_allowlist_and_empty_allowlist_are_rejected() {
    assert!(mutate(
        "allowlist: []",
        "allowlist:\n    - { host: 'example.com', ports: [443] }"
    )
    .is_err());
    assert!(mutate("mode: offline", "mode: allowlist").is_err());
}

#[test]
fn metadata_and_lock_paths_live_outside_box_directory() {
    let root = Path::new("/boxes");
    let id = BoxId::named("meta-test");
    let layout = BoxLayout::new(root, &id);
    let hash_path = BoxLayout::policy_hash_path(root, &id);
    let lock_path = BoxLayout::lock_path(root, &id);
    assert!(!hash_path.starts_with(&layout.root));
    assert!(!lock_path.starts_with(&layout.root));
    assert!(hash_path.starts_with(root.join(".meta")));
    assert!(lock_path.starts_with(root.join(".locks")));
}

#[test]
fn report_render_handles_unicode_and_short_hash() {
    let r = cfss_core::SessionReport {
        box_id: "n0123456789abcdef".into(),
        policy_id: "strict".into(),
        policy_hash: "أبجدهوزحطيكلمن".into(),
        target: r"C:\مجلد\أداة.exe".into(),
        exit_code: Some(0),
        timed_out: false,
        total_processes: 1,
        elapsed_ms: 12,
        launch_ms: 3,
        created_files: vec![],
    };
    let rendered = r.render();
    assert!(rendered.contains("أداة.exe"));
    assert!(rendered.contains("strict"));
}
