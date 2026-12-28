//! Windows implementation of the Light backend (foundation doc 2.3, 7.1).
//!
//! Compiles on Windows 11 x64 (MSVC). Launch remains intentionally refused
//! (fail-closed) by `ensure_broker_backed_acl()` until Broker-mediated box
//! ACL ownership is implemented and integration-tested.

use crate::{is_reparse_point_or_symlink, RunRequest, RunnerError};
use cfss_core::policy::{Access, Backend, NetMode};
use cfss_core::{
    boxes::safe_file_name, report::list_files, BoxId, BoxLayout, Policy, SessionReport,
};
use std::ffi::{c_void, OsStr};
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::Instant;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::Isolation::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::Threading::*;

// winbase.h mitigation / child-process creation flags.
const MIT_STRICT_HANDLE_CHECKS: u64 = 1 << 24;
const MIT_EXTENSION_POINT_DISABLE: u64 = 1 << 32;
const MIT_PROHIBIT_DYNAMIC_CODE: u64 = 1 << 36;
const MIT_IMAGE_LOAD_NO_REMOTE: u64 = 1 << 52;
const MIT_IMAGE_LOAD_NO_LOW_LABEL: u64 = 1 << 56;
const CHILD_PROCESS_RESTRICTED: u32 = 0x01;

const HR_ALREADY_EXISTS: i32 = 0x800700B7u32 as i32;
const HR_FILE_NOT_FOUND: i32 = 0x80070002u32 as i32;
const HR_INVALID_ARG: i32 = 0x80070057u32 as i32;
const ERROR_ELEVATION_REQUIRED_CODE: u32 = 740;
const ERROR_FILE_NOT_FOUND_CODE: u32 = 2;
const ERROR_PATH_NOT_FOUND_CODE: u32 = 3;

const BOX_SUBDIRS: [&str; 4] = ["state", "in", "work", "tmp"];

fn w(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}
fn last(call: &'static str) -> RunnerError {
    RunnerError::Win32 {
        call,
        code: unsafe { GetLastError() },
    }
}

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

struct ProcThreadAttributeList(*mut c_void);
impl Drop for ProcThreadAttributeList {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { DeleteProcThreadAttributeList(self.0 as _) };
        }
    }
}

struct Sid(PSID);
impl Drop for Sid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FreeSid(self.0) };
        }
    }
}

/// Exclusive per-box OS lock stored *outside* the box directory.
/// Automatically released by Windows if the process crashes.
#[derive(Debug)]
struct BoxLock {
    _file: File,
}

fn ensure_safe_meta_dir(boxes_root: &Path, name: &str) -> Result<PathBuf, RunnerError> {
    let root_canon = open_and_validate_boxes_root(boxes_root)?;
    let dir = boxes_root.join(name);
    match open_no_reparse(
        &dir,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    ) {
        Ok(Some(h)) => {
            let info = handle_info(h.0, &dir)?;
            if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(RunnerError::Refused(format!(
                    "refusing to use reparse point for metadata directory: {}",
                    dir.display()
                )));
            }
            if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                return Err(RunnerError::Refused(format!(
                    "metadata path is not a directory: {}",
                    dir.display()
                )));
            }
            ensure_under_root(&final_path_of_handle(h.0)?, &root_canon, &dir)?;
        }
        Ok(None) => {
            std::fs::create_dir(&dir)?;
            let h = open_no_reparse(
                &dir,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
            )?
            .ok_or_else(|| {
                RunnerError::Refused(format!("metadata dir vanished: {}", dir.display()))
            })?;
            let info = handle_info(h.0, &dir)?;
            if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
            {
                return Err(RunnerError::Refused(format!(
                    "unsafe metadata directory after create: {}",
                    dir.display()
                )));
            }
            ensure_under_root(&final_path_of_handle(h.0)?, &root_canon, &dir)?;
        }
        Err(e) => return Err(e),
    }
    Ok(dir)
}

fn acquire_box_lock(boxes_root: &Path, id: &BoxId) -> Result<BoxLock, RunnerError> {
    let _locks_dir = ensure_safe_meta_dir(boxes_root, ".locks")?;
    let lock_path = BoxLayout::lock_path(boxes_root, id);
    ensure_not_reparse_point(&lock_path)?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)?;
    // Re-check after open that the opened path is not a reparse point.
    ensure_not_reparse_point(&lock_path)?;
    file.try_lock().map_err(|e| match e {
        std::fs::TryLockError::WouldBlock => RunnerError::Refused(format!(
            "box {} is already locked by another session or operation",
            id.as_str()
        )),
        std::fs::TryLockError::Error(io) => RunnerError::Io(io),
    })?;
    Ok(BoxLock { _file: file })
}

/// Bind a box identity to a policy SHA-256 stored *outside* the box.
/// Refuses reuse if an existing box's recorded policy hash differs.
fn verify_or_record_policy_hash(
    boxes_root: &Path,
    id: &BoxId,
    policy_hash: &str,
) -> Result<(), RunnerError> {
    let _meta_dir = ensure_safe_meta_dir(boxes_root, ".meta")?;
    let path = BoxLayout::policy_hash_path(boxes_root, id);
    ensure_not_reparse_point(&path)?;
    match OpenOptions::new().read(true).open(&path) {
        Ok(mut f) => {
            let mut stored = String::new();
            f.read_to_string(&mut stored)?;
            let stored = stored.trim();
            if stored != policy_hash {
                return Err(RunnerError::Refused(format!(
                    "policy hash mismatch for box {}: stored={stored}, requested={policy_hash}; refusing silent policy change (reset or purge the box first)",
                    id.as_str()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            f.write_all(policy_hash.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            Ok(())
        }
        Err(e) => Err(RunnerError::Io(e)),
    }
}

fn remove_policy_hash(boxes_root: &Path, id: &BoxId) -> Result<(), RunnerError> {
    let path = BoxLayout::policy_hash_path(boxes_root, id);
    let root_canon = match open_and_validate_boxes_root(boxes_root) {
        Ok(c) => c,
        Err(RunnerError::Io(e)) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let meta_dir = boxes_root.join(".meta");
    if let Some(mh) = open_no_reparse(
        &meta_dir,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )? {
        let info = handle_info(mh.0, &meta_dir)?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(RunnerError::Refused(format!(
                "refusing to touch reparse-point metadata dir: {}",
                meta_dir.display()
            )));
        }
        ensure_under_root(&final_path_of_handle(mh.0)?, &root_canon, &meta_dir)?;
        drop(mh);
        if let Some(fh) = open_no_reparse(&path, DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ)? {
            let finfo = handle_info(fh.0, &path)?;
            if (finfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(RunnerError::Refused(format!(
                    "refusing to remove reparse-point policy metadata: {}",
                    path.display()
                )));
            }
            if (finfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                return Err(RunnerError::Refused(format!(
                    "policy metadata path is unexpectedly a directory: {}",
                    path.display()
                )));
            }
            ensure_under_root(&final_path_of_handle(fh.0)?, &root_canon, &path)?;
            dispose_open_handle(fh.0, &path)?;
        }
    }
    Ok(())
}

/// Open a file or directory handle WITHOUT following reparse points / symlinks / junctions.
fn open_no_reparse(
    path: &Path,
    desired_access: u32,
    share_mode: u32,
) -> Result<Option<Handle>, RunnerError> {
    let wp = w(path.as_os_str());
    let h = unsafe {
        CreateFileW(
            wp.as_ptr(),
            desired_access,
            share_mode,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        let code = unsafe { GetLastError() };
        if code == ERROR_FILE_NOT_FOUND_CODE || code == ERROR_PATH_NOT_FOUND_CODE {
            return Ok(None);
        }
        return Err(RunnerError::Win32 {
            call: "CreateFileW(no_reparse)",
            code,
        });
    }
    Ok(Some(Handle(h)))
}

fn handle_info(h: HANDLE, path: &Path) -> Result<BY_HANDLE_FILE_INFORMATION, RunnerError> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(h, &mut info) } == 0 {
        return Err(RunnerError::Win32 {
            call: "GetFileInformationByHandle",
            code: unsafe { GetLastError() },
        });
    }
    let _ = path;
    Ok(info)
}

fn final_path_of_handle(h: HANDLE) -> Result<String, RunnerError> {
    let needed = unsafe { GetFinalPathNameByHandleW(h, null_mut(), 0, VOLUME_NAME_DOS) };
    if needed == 0 {
        return Err(last("GetFinalPathNameByHandleW(size)"));
    }
    let mut buf = vec![0u16; needed as usize + 1];
    let written = unsafe {
        GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS)
    };
    if written == 0 || written as usize >= buf.len() {
        return Err(last("GetFinalPathNameByHandleW"));
    }
    Ok(String::from_utf16_lossy(&buf[..written as usize]))
}

fn normalize_win_path_for_prefix(p: &str) -> String {
    p.trim_end_matches(['\\', '/']).to_ascii_lowercase()
}

fn ensure_under_root(
    candidate_final: &str,
    root_final: &str,
    display_path: &Path,
) -> Result<(), RunnerError> {
    let cand = normalize_win_path_for_prefix(candidate_final);
    let root = normalize_win_path_for_prefix(root_final);
    if cand == root || cand.starts_with(&format!("{root}\\")) {
        Ok(())
    } else {
        Err(RunnerError::Refused(format!(
            "path escaped boxes root via handle check: {} -> {candidate_final} (root={root_final})",
            display_path.display()
        )))
    }
}

fn dispose_open_handle(h: HANDLE, path: &Path) -> Result<(), RunnerError> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    if unsafe {
        SetFileInformationByHandle(
            h,
            FileDispositionInfo,
            &info as *const _ as *const c_void,
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(RunnerError::Win32 {
            call: "SetFileInformationByHandle(FileDispositionInfo)",
            code: unsafe { GetLastError() },
        });
    }
    let _ = path;
    Ok(())
}

/// Validate `boxes_root` by opening a handle without following reparse points
/// and returning its canonical DOS final path.
fn open_and_validate_boxes_root(boxes_root: &Path) -> Result<String, RunnerError> {
    match open_no_reparse(
        boxes_root,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )? {
        Some(h) => {
            let info = handle_info(h.0, boxes_root)?;
            if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(RunnerError::Refused(format!(
                    "refusing to use symlink or reparse-point boxes root: {}",
                    boxes_root.display()
                )));
            }
            if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                return Err(RunnerError::Refused(format!(
                    "boxes root is not a directory: {}",
                    boxes_root.display()
                )));
            }
            final_path_of_handle(h.0)
        }
        None => Err(RunnerError::Io(std::io::Error::new(
            ErrorKind::NotFound,
            format!("boxes root does not exist: {}", boxes_root.display()),
        ))),
    }
}

/// Validate every path component from `boxes_root` down to `target` without
/// following reparse points.
fn validate_chain_no_reparse(boxes_root: &Path, target: &Path) -> Result<String, RunnerError> {
    let root_canon = open_and_validate_boxes_root(boxes_root)?;
    let rel = target.strip_prefix(boxes_root).map_err(|_| {
        RunnerError::Refused(format!(
            "target path {} is outside boxes root {}",
            target.display(),
            boxes_root.display()
        ))
    })?;
    let mut cur = boxes_root.to_path_buf();
    for comp in rel.components() {
        let name = comp.as_os_str();
        if name == "." || name == ".." {
            return Err(RunnerError::Refused(format!(
                "dot path component refused under boxes root: {}",
                target.display()
            )));
        }
        cur.push(name);
        if let Some(h) = open_no_reparse(
            &cur,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        )? {
            let info = handle_info(h.0, &cur)?;
            if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(RunnerError::Refused(format!(
                    "refusing to traverse symlink or reparse point: {}",
                    cur.display()
                )));
            }
            let fp = final_path_of_handle(h.0)?;
            ensure_under_root(&fp, &root_canon, &cur)?;
        }
    }
    Ok(root_canon)
}

/// Handle-based check that a single path (if it exists) is not a reparse point.
fn ensure_not_reparse_point(path: &Path) -> Result<(), RunnerError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if is_reparse_point_or_symlink(&meta) => {
            return Err(RunnerError::Refused(format!(
                "refusing to operate on symlink or reparse point: {}",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(RunnerError::Io(e)),
    }
    if let Some(h) = open_no_reparse(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )? {
        let info = handle_info(h.0, path)?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(RunnerError::Refused(format!(
                "refusing to operate on reparse point handle: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Pre-flight recursive scan (no deletion) verifying a subtree contains no
/// symlinks, junctions, or reparse points and stays strictly under `root_canon`.
fn verify_subtree_no_reparse(root_canon: &str, path: &Path) -> Result<(), RunnerError> {
    let Some(h) = open_no_reparse(
        path,
        FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )?
    else {
        return Ok(());
    };
    let info = handle_info(h.0, path)?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(RunnerError::Refused(format!(
            "refusing to traverse reparse point: {}",
            path.display()
        )));
    }
    let fp = final_path_of_handle(h.0)?;
    ensure_under_root(&fp, root_canon, path)?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        for entry in std::fs::read_dir(&fp)? {
            let entry = entry?;
            verify_subtree_no_reparse(root_canon, &entry.path())?;
        }
    }
    Ok(())
}

/// TOCTOU-resistant recursive delete using handles opened with
/// `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS` and
/// `SetFileInformationByHandle(FileDispositionInfo)` without `FILE_SHARE_DELETE`.
fn safe_remove_tree_no_reparse(root_canon: &str, path: &Path) -> Result<(), RunnerError> {
    let Some(h) = open_no_reparse(
        path,
        DELETE | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )?
    else {
        return Ok(());
    };
    let info = handle_info(h.0, path)?;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(RunnerError::Refused(format!(
            "refusing to delete symlink or reparse point: {}",
            path.display()
        )));
    }
    let fp = final_path_of_handle(h.0)?;
    ensure_under_root(&fp, root_canon, path)?;

    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        for entry in std::fs::read_dir(&fp)? {
            let entry = entry?;
            safe_remove_tree_no_reparse(root_canon, &entry.path())?;
        }
    }

    // Mark *this exact validated handle* for deletion, then close it.
    dispose_open_handle(h.0, path)?;
    drop(h);
    Ok(())
}

fn sid_to_string(sid: PSID) -> Result<String, RunnerError> {
    let mut p: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut p) } == 0 {
        return Err(last("ConvertSidToStringSidW"));
    }
    let mut n = 0;
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
    }
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) });
    unsafe { LocalFree(p as _) };
    Ok(s)
}

fn current_user_sid_string() -> Result<String, RunnerError> {
    unsafe {
        let mut tok: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return Err(last("OpenProcessToken"));
        }
        let _g = Handle(tok);
        let mut len = 0u32;
        GetTokenInformation(tok, TokenUser, null_mut(), 0, &mut len);
        let err = GetLastError();
        if err != ERROR_INSUFFICIENT_BUFFER || (len as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(RunnerError::Win32 {
                call: "GetTokenInformation(size)",
                code: err,
            });
        }
        let words = (len as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        if GetTokenInformation(tok, TokenUser, buf.as_mut_ptr() as _, len, &mut len) == 0 {
            return Err(last("GetTokenInformation"));
        }
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        sid_to_string(tu.User.Sid)
    }
}

/// Create the per-box AppContainer profile, or derive the SID if it exists.
fn profile_sid(id: &BoxId) -> Result<Sid, RunnerError> {
    let name = w(OsStr::new(&id.appcontainer_name()));
    let disp = w(OsStr::new("CFSS box"));
    let mut sid: PSID = null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            disp.as_ptr(),
            disp.as_ptr(),
            null(),
            0,
            &mut sid,
        )
    };
    if hr == 0 {
        return Ok(Sid(sid));
    }
    if hr == HR_ALREADY_EXISTS {
        let hr2 = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
        if hr2 == 0 {
            return Ok(Sid(sid));
        }
        return Err(RunnerError::Win32 {
            call: "DeriveAppContainerSidFromAppContainerName",
            code: hr2 as u32,
        });
    }
    Err(RunnerError::Win32 {
        call: "CreateAppContainerProfile",
        code: hr as u32,
    })
}

/// Replace a directory's DACL with a protected one built from SDDL.
fn set_dacl(dir: &Path, sddl: &str) -> Result<(), RunnerError> {
    ensure_not_reparse_point(dir)?;
    unsafe {
        let s = w(OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            s.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(last("ConvertStringSecurityDescriptorToSecurityDescriptorW"));
        }
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = null_mut();
        let ok = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        if ok == 0 || present == 0 {
            LocalFree(sd as _);
            return Err(last("GetSecurityDescriptorDacl"));
        }
        let path = w(dir.as_os_str());
        let rc = SetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        );
        LocalFree(sd as _);
        if rc != 0 {
            return Err(RunnerError::Win32 {
                call: "SetNamedSecurityInfoW",
                code: rc,
            });
        }
    }
    Ok(())
}

/// Build the per-directory protected DACL plan directly from `policy.filesystem.allow`.
/// Refuses entries that escape the box layout.
///
/// NOTE: currently grants `owner_sid` full access for prototyping; this MUST be
/// switched to the privileged Broker SID before removing `ensure_broker_backed_acl()`.
fn plan_box_acls(
    l: &BoxLayout,
    policy: &Policy,
    box_sid: &str,
    owner_sid: &str,
) -> Result<Vec<(PathBuf, String)>, RunnerError> {
    let owner = format!("(A;OICI;FA;;;{owner_sid})");
    let mut plan = vec![(l.root.clone(), format!("D:PAI{owner}"))];
    for rule in &policy.filesystem.allow {
        let dir = l.expand(&rule.path).ok_or_else(|| {
            RunnerError::Refused(format!(
                "FS-01: allow path failed strict expansion: {}",
                rule.path
            ))
        })?;
        let rights = match rule.access {
            Access::ReadExecute => "FRFX",
            Access::ReadWrite => "FA",
        };
        plan.push((dir, format!("D:PAI{owner}(A;OICI;{rights};;;{box_sid})")));
    }
    for d in [&l.state, &l.tmp] {
        if !plan.iter().any(|(p, _)| p == d) {
            plan.push((d.clone(), format!("D:PAI{owner}(A;OICI;FA;;;{box_sid})")));
        }
    }
    Ok(plan)
}

fn apply_acls(
    l: &BoxLayout,
    policy: &Policy,
    box_sid: &str,
    owner_sid: &str,
) -> Result<(), RunnerError> {
    for (dir, sddl) in plan_box_acls(l, policy, box_sid, owner_sid)? {
        if !dir.exists() {
            std::fs::create_dir_all(&dir)?;
        }
        ensure_not_reparse_point(&dir)?;
        set_dacl(&dir, &sddl)?;
    }
    Ok(())
}

fn ensure_broker_backed_acl() -> Result<(), RunnerError> {
    Err(RunnerError::Refused(
        "secure box-state ACLs require the not-yet-implemented Broker; current runner is not safe for untrusted execution".into(),
    ))
}

fn make_job(p: &Policy) -> Result<Handle, RunnerError> {
    unsafe {
        let job = CreateJobObjectW(null(), null());
        if job.is_null() {
            return Err(last("CreateJobObjectW"));
        }
        let job = Handle(job);

        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        // No JOB_OBJECT_LIMIT_BREAKAWAY_OK / SILENT_BREAKAWAY_OK: OS-03.
        ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        ext.BasicLimitInformation.ActiveProcessLimit = p.resources.max_processes;
        let mem_bytes = p
            .resources
            .max_memory_mb
            .checked_mul(1024 * 1024)
            .and_then(|b| usize::try_from(b).ok())
            .ok_or_else(|| {
                RunnerError::Refused(
                    "RES-01: max_memory_mb overflows platform address space".into(),
                )
            })?;
        ext.JobMemoryLimit = mem_bytes;
        if SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &ext as *const _ as _,
            std::mem::size_of_val(&ext) as u32,
        ) == 0
        {
            return Err(last("SetInformationJobObject(limits)"));
        }

        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS,
        };
        if SetInformationJobObject(
            job.0,
            JobObjectBasicUIRestrictions,
            &ui as *const _ as _,
            std::mem::size_of_val(&ui) as u32,
        ) == 0
        {
            return Err(last("SetInformationJobObject(ui)"));
        }

        let mut cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = std::mem::zeroed();
        cpu.ControlFlags =
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        cpu.Anonymous.CpuRate = p.resources.cpu_rate_percent * 100;
        if SetInformationJobObject(
            job.0,
            JobObjectCpuRateControlInformation,
            &cpu as *const _ as _,
            std::mem::size_of_val(&cpu) as u32,
        ) == 0
        {
            return Err(last("SetInformationJobObject(cpu)"));
        }
        Ok(job)
    }
}

/// Environment block: parent env with TEMP/TMP redirected into the box.
fn env_block(tmp: &Path) -> Vec<u16> {
    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("TEMP") && !k.eq_ignore_ascii_case("TMP"))
        .collect();
    vars.push(("TEMP".into(), tmp.as_os_str().to_owned()));
    vars.push(("TMP".into(), tmp.as_os_str().to_owned()));
    vars.sort_by_key(|(k, _)| k.to_string_lossy().to_uppercase());
    let mut out = Vec::new();
    for (k, v) in vars {
        out.extend(k.encode_wide());
        out.push('=' as u16);
        out.extend(v.encode_wide());
        out.push(0);
    }
    out.push(0);
    out
}

pub fn run(req: RunRequest<'_>) -> Result<SessionReport, RunnerError> {
    let t0 = Instant::now();
    let p = req.policy;

    // The foundation requires box state to be inaccessible to ordinary
    // same-user processes. This CLI-only snapshot has no privileged Broker;
    // its current ACL implementation grants the interactive user access.
    // Do not launch untrusted code until Broker-mediated ACL ownership exists.
    ensure_broker_backed_acl()?;

    let unsupported = p.unsupported_by_current_runner();
    if !unsupported.is_empty() {
        return Err(RunnerError::Refused(format!(
            "policy requests unsupported enforcement: {}",
            unsupported.join("; ")
        )));
    }
    if p.isolation.backend != Backend::Light {
        return Err(RunnerError::Refused(
            "backend 'hard' is not implemented".into(),
        ));
    }
    if p.isolation.ultra_strict_lpac {
        return Err(RunnerError::Refused(
            "LPAC (ultra_strict_lpac) is not implemented".into(),
        ));
    }
    if p.network.mode != NetMode::Offline {
        return Err(RunnerError::Refused(
            "only network.mode=offline is accepted; WFP allowlist and monitor are not implemented"
                .into(),
        ));
    }
    let name = safe_file_name(req.target)
        .ok_or_else(|| RunnerError::Refused("unsafe file name".into()))?;
    if !name.to_ascii_lowercase().ends_with(".exe") {
        return Err(RunnerError::Refused(
            "this runner currently accepts .exe files only".into(),
        ));
    }

    // ---- Concurrency lock & policy-hash binding (outside the box) ----
    if !req.boxes_root.exists() {
        std::fs::create_dir_all(req.boxes_root)?;
    }
    let _lock = acquire_box_lock(req.boxes_root, &req.box_id)?;
    let policy_hash = p.hash();
    verify_or_record_policy_hash(req.boxes_root, &req.box_id, &policy_hash)?;

    // ---- Box layout, chain validation, FS-03 copy ----
    let layout = BoxLayout::new(req.boxes_root, &req.box_id);
    validate_chain_no_reparse(req.boxes_root, &layout.root)?;
    layout.create_dirs()?;
    for d in [&layout.state, &layout.input, &layout.work, &layout.tmp] {
        validate_chain_no_reparse(req.boxes_root, d)?;
    }
    let copy = layout.input.join(&name);
    ensure_not_reparse_point(&copy)?;
    std::fs::copy(req.target, &copy)?;

    // ---- Identity + ACLs ----
    let sid = profile_sid(&req.box_id)?;
    let sid_str = sid_to_string(sid.0)?;
    let user = current_user_sid_string()?;
    apply_acls(&layout, p, &sid_str, &user)?;

    // ---- Job ----
    let job = make_job(p)?;

    // ---- Launch suspended inside the AppContainer ----
    let mut caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let mut mit: u64 = MIT_IMAGE_LOAD_NO_REMOTE
        | MIT_IMAGE_LOAD_NO_LOW_LABEL
        | MIT_EXTENSION_POINT_DISABLE
        | MIT_STRICT_HANDLE_CHECKS;
    if !p.os.allow_dynamic_code {
        mit |= MIT_PROHIBIT_DYNAMIC_CODE;
    }
    let mut child_policy: u32 = CHILD_PROCESS_RESTRICTED;
    let attr_count: u32 = if p.os.allow_child_processes { 2 } else { 3 };

    let launched;
    let pi = unsafe {
        let mut size = 0usize;
        InitializeProcThreadAttributeList(null_mut(), attr_count, 0, &mut size);
        let err = GetLastError();
        if err != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return Err(RunnerError::Win32 {
                call: "InitializeProcThreadAttributeList(size)",
                code: err,
            });
        }
        let words = size.div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        let list = buf.as_mut_ptr() as *mut c_void;
        if InitializeProcThreadAttributeList(list, attr_count, 0, &mut size) == 0 {
            return Err(last("InitializeProcThreadAttributeList"));
        }
        let _attribute_list = ProcThreadAttributeList(list);
        if UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            &mut caps as *mut _ as _,
            std::mem::size_of_val(&caps),
            null_mut(),
            null(),
        ) == 0
        {
            return Err(last("UpdateProcThreadAttribute(caps)"));
        }
        if UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
            &mut mit as *mut _ as _,
            std::mem::size_of_val(&mit),
            null_mut(),
            null(),
        ) == 0
        {
            return Err(last("UpdateProcThreadAttribute(mitigation)"));
        }
        if !p.os.allow_child_processes
            && UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                &mut child_policy as *mut _ as _,
                std::mem::size_of_val(&child_policy),
                null_mut(),
                null(),
            ) == 0
        {
            return Err(last("UpdateProcThreadAttribute(child_process_policy)"));
        }

        let mut si: STARTUPINFOEXW = std::mem::zeroed();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.lpAttributeList = list;

        let app = w(copy.as_os_str());
        let mut cmd = w(OsStr::new(&format!("\"{}\"", copy.display())));
        let env = env_block(&layout.tmp);
        let cwd = w(layout.work.as_os_str());
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            null(),
            null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr() as _,
            cwd.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        );
        let err = GetLastError();
        if ok == 0 {
            if err == ERROR_ELEVATION_REQUIRED_CODE {
                return Err(RunnerError::Refused(
                    "OS-01: the program requires administrator rights; refusing to elevate".into(),
                ));
            }
            return Err(RunnerError::Win32 {
                call: "CreateProcessW",
                code: err,
            });
        }
        launched = Handle(pi.hThread);
        pi
    };
    let proc_h = Handle(pi.hProcess);

    if unsafe { AssignProcessToJobObject(job.0, proc_h.0) } == 0 {
        let e = last("AssignProcessToJobObject");
        unsafe {
            TerminateProcess(proc_h.0, 1);
            WaitForSingleObject(proc_h.0, 5_000);
        }
        return Err(e);
    }
    if unsafe { ResumeThread(launched.0) } == u32::MAX {
        let error = last("ResumeThread");
        unsafe {
            TerminateJobObject(job.0, 1);
            WaitForSingleObject(proc_h.0, 5_000);
        }
        return Err(error);
    }
    let launch_ms = t0.elapsed().as_millis();

    let limit_ms = p
        .resources
        .max_runtime_minutes
        .checked_mul(60_000)
        .filter(|ms| *ms < u32::MAX as u64)
        .ok_or_else(|| {
            unsafe {
                TerminateJobObject(job.0, 1);
                WaitForSingleObject(proc_h.0, 5_000);
            }
            RunnerError::Refused(
                "RES-01: max_runtime_minutes exceeds supported WaitForSingleObject limit".into(),
            )
        })? as u32;
    let t1 = Instant::now();
    let wr = unsafe { WaitForSingleObject(proc_h.0, limit_ms) };
    if wr == WAIT_FAILED {
        let error = last("WaitForSingleObject");
        unsafe { TerminateJobObject(job.0, 1) };
        return Err(error);
    }
    let timed_out = wr == WAIT_TIMEOUT;
    if timed_out {
        unsafe { TerminateJobObject(job.0, 1) };
        unsafe { WaitForSingleObject(proc_h.0, 5_000) };
    }
    let mut code = 0u32;
    let have_code = unsafe { GetExitCodeProcess(proc_h.0, &mut code) } != 0;

    let mut acct: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
    let queried_acct = unsafe {
        QueryInformationJobObject(
            job.0,
            JobObjectBasicAccountingInformation,
            &mut acct as *mut _ as _,
            std::mem::size_of_val(&acct) as u32,
            null_mut(),
        )
    } != 0;
    if unsafe { TerminateJobObject(job.0, 0) } == 0 {
        return Err(last("TerminateJobObject"));
    }

    let report = SessionReport {
        box_id: req.box_id.as_str().into(),
        policy_id: p.policy_id.clone(),
        policy_hash,
        target: req.target.display().to_string(),
        exit_code: have_code.then_some(code),
        timed_out,
        total_processes: if queried_acct { acct.TotalProcesses } else { 0 },
        elapsed_ms: t1.elapsed().as_millis(),
        launch_ms,
        created_files: list_files(&layout.work),
    };

    drop(job);
    drop(proc_h);
    drop(sid);
    drop(_lock);
    if !req.persist {
        purge_box(req.boxes_root, &req.box_id)?;
    }
    Ok(report)
}

/// Safely reset a box's directories (`state`, `in`, `work`, `tmp`) while
/// preserving its identity and validating every handle against reparse points.
pub fn reset_box(boxes_root: &Path, id: &BoxId) -> Result<(), RunnerError> {
    if !boxes_root.exists() {
        std::fs::create_dir_all(boxes_root)?;
    }
    let _lock = acquire_box_lock(boxes_root, id)?;
    let layout = BoxLayout::new(boxes_root, id);
    let root_canon = validate_chain_no_reparse(boxes_root, &layout.root)?;

    // Reject if the box root exists as a non-directory.
    if let Some(rh) = open_no_reparse(
        &layout.root,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )? {
        let info = handle_info(rh.0, &layout.root)?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(RunnerError::Refused(format!(
                "refusing to reset reparse-point box root: {}",
                layout.root.display()
            )));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(RunnerError::Refused(format!(
                "refusing to reset non-directory box root: {}",
                layout.root.display()
            )));
        }
        // Pre-flight verify all four subdirs before deleting anything.
        for sub in BOX_SUBDIRS {
            verify_subtree_no_reparse(&root_canon, &layout.root.join(sub))?;
        }
        for sub in BOX_SUBDIRS {
            safe_remove_tree_no_reparse(&root_canon, &layout.root.join(sub))?;
        }
    }

    layout.create_dirs()?;
    Ok(())
}

/// Delete the AppContainer profile, box folder (via handle-based validation),
/// and external policy-hash metadata (section 7.1: Purge Box).
pub fn purge_box(boxes_root: &Path, id: &BoxId) -> Result<(), RunnerError> {
    let root_canon = match open_and_validate_boxes_root(boxes_root) {
        Ok(c) => c,
        Err(RunnerError::Io(e)) if e.kind() == ErrorKind::NotFound => {
            // Boxes root missing: still remove any orphaned AppContainer profile.
            return delete_appcontainer_profile(id);
        }
        Err(e) => return Err(e),
    };
    let _lock = acquire_box_lock(boxes_root, id)?;
    let box_root = boxes_root.join(id.as_str());

    if let Some(rh) = open_no_reparse(
        &box_root,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
    )? {
        let info = handle_info(rh.0, &box_root)?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(RunnerError::Refused(format!(
                "refusing to purge symlink or reparse point: {}",
                box_root.display()
            )));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(RunnerError::Refused(format!(
                "refusing to purge non-directory box path: {}",
                box_root.display()
            )));
        }
        ensure_under_root(&final_path_of_handle(rh.0)?, &root_canon, &box_root)?;
        verify_subtree_no_reparse(&root_canon, &box_root)?;
    }

    delete_appcontainer_profile(id)?;
    safe_remove_tree_no_reparse(&root_canon, &box_root)?;
    remove_policy_hash(boxes_root, id)?;
    Ok(())
}

fn delete_appcontainer_profile(id: &BoxId) -> Result<(), RunnerError> {
    let name = w(OsStr::new(&id.appcontainer_name()));
    let hr = unsafe { DeleteAppContainerProfile(name.as_ptr()) };
    if hr != 0 && hr != HR_FILE_NOT_FOUND && hr != HR_INVALID_ARG {
        return Err(RunnerError::Win32 {
            call: "DeleteAppContainerProfile",
            code: hr as u32,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn unique_dir(tag: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("cfss-win-test-{tag}-{pid}-{nonce}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn env_block_redirects_temp_and_tmp_with_unicode() {
        let tmp = PathBuf::from(r"C:\CFSS\مجلد\tmp");
        let block = env_block(&tmp);
        assert!(block.ends_with(&[0, 0]));
        let text = String::from_utf16_lossy(&block);
        let entries: Vec<&str> = text.split('\0').filter(|s| !s.is_empty()).collect();
        let temp = entries.iter().find(|e| e.starts_with("TEMP=")).unwrap();
        let tmp_var = entries.iter().find(|e| e.starts_with("TMP=")).unwrap();
        assert_eq!(*temp, r"TEMP=C:\CFSS\مجلد\tmp");
        assert_eq!(*tmp_var, r"TMP=C:\CFSS\مجلد\tmp");
    }

    #[test]
    fn run_fails_closed_without_broker() {
        let yaml = include_str!("../../../policies/strict-exe.yaml");
        let policy = Policy::from_yaml(yaml).unwrap();
        let req = RunRequest {
            target: Path::new(r"C:\nonexistent\probe.exe"),
            policy: &policy,
            boxes_root: Path::new(r"C:\nonexistent\Boxes"),
            box_id: BoxId::named("test-fail-closed"),
            persist: false,
        };
        let err = run(req).unwrap_err();
        assert!(
            matches!(err, RunnerError::Refused(ref msg) if msg.contains("Broker")),
            "expected Broker refusal, got: {err}"
        );
    }

    #[test]
    fn plan_box_acls_uses_policy_allow_entries() {
        let yaml = include_str!("../../../policies/strict-exe.yaml");
        let policy = Policy::from_yaml(yaml).unwrap();
        let layout = BoxLayout::new(Path::new(r"C:\Boxes"), &BoxId::named("acl-plan"));
        let plan = plan_box_acls(&layout, &policy, "S-1-15-2-1", "S-1-5-21-1").unwrap();
        assert!(plan
            .iter()
            .any(|(p, s)| *p == layout.input && s.contains("FRFX;;;S-1-15-2-1")));
        assert!(plan
            .iter()
            .any(|(p, s)| *p == layout.work && s.contains("FA;;;S-1-15-2-1")));
        assert!(plan
            .iter()
            .any(|(p, s)| *p == layout.state && s.contains("FA;;;S-1-15-2-1")));
    }

    #[test]
    fn box_lock_blocks_concurrent_access_and_releases_on_drop() {
        let root = unique_dir("lock");
        let id = BoxId::named("lock-box");
        let lock1 = acquire_box_lock(&root, &id).unwrap();
        let err = acquire_box_lock(&root, &id).unwrap_err();
        assert!(matches!(err, RunnerError::Refused(ref m) if m.contains("locked")));
        drop(lock1);
        let _lock2 = acquire_box_lock(&root, &id).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn policy_hash_records_verifies_and_refuses_mismatch() {
        let root = unique_dir("phash");
        let id = BoxId::named("hash-box");
        verify_or_record_policy_hash(&root, &id, "aaaa").unwrap();
        verify_or_record_policy_hash(&root, &id, "aaaa").unwrap();
        let err = verify_or_record_policy_hash(&root, &id, "bbbb").unwrap_err();
        assert!(matches!(err, RunnerError::Refused(ref m) if m.contains("mismatch")));
        remove_policy_hash(&root, &id).unwrap();
        verify_or_record_policy_hash(&root, &id, "bbbb").unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn reset_and_purge_preserve_outside_sentinel_and_remove_nested_tree() {
        let parent = unique_dir("tree");
        let root = parent.join("Boxes");
        let outside = parent.join("outside.txt");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&outside, b"KEEP OUTSIDE").unwrap();

        let id = BoxId::named("nested-box");
        let layout = BoxLayout::new(&root, &id);
        layout.create_dirs().unwrap();
        let nested = layout.work.join("sub").join("deep");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("file.txt"), b"data").unwrap();
        verify_or_record_policy_hash(&root, &id, "hash1").unwrap();

        reset_box(&root, &id).unwrap();
        assert!(!nested.exists());
        assert!(layout.work.exists());
        assert!(outside.exists());

        purge_box(&root, &id).unwrap();
        assert!(!layout.root.exists());
        assert!(!BoxLayout::policy_hash_path(&root, &id).exists());
        assert!(outside.exists());
        assert_eq!(std::fs::read(&outside).unwrap(), b"KEEP OUTSIDE");

        std::fs::remove_dir_all(&parent).unwrap();
    }

    #[test]
    fn purge_box_refuses_non_directory_file() {
        let root = unique_dir("purge-file");
        let id = BoxId::named("file-not-dir");
        let box_path = root.join(id.as_str());
        std::fs::write(&box_path, b"not a directory").unwrap();

        let err = purge_box(&root, &id).unwrap_err();
        assert!(matches!(err, RunnerError::Refused(_)));
        assert!(box_path.exists());

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn reset_box_refuses_non_directory_root() {
        let root = unique_dir("reset-file");
        let id = BoxId::named("reset-not-dir");
        let box_path = root.join(id.as_str());
        std::fs::write(&box_path, b"not a directory").unwrap();

        let err = reset_box(&root, &id).unwrap_err();
        assert!(matches!(err, RunnerError::Refused(_)));
        assert!(box_path.exists());

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn purge_box_handles_missing_box_and_missing_root() {
        let root = unique_dir("purge-missing");
        let id = BoxId::named("missing-box");
        purge_box(&root, &id).unwrap();
        let nonexistent_root = root.join("does-not-exist");
        purge_box(&nonexistent_root, &id).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    #[ignore = "requires NTFS junction creation permission (run with --ignored on unrestricted Windows hosts)"]
    fn purge_box_refuses_reparse_point_junction() {
        let root = unique_dir("junc-root");
        let outside = unique_dir("junc-outside");
        let sentinel = outside.join("keep.txt");
        std::fs::write(&sentinel, b"do not delete").unwrap();

        let id = BoxId::named("junction-box");
        let link = root.join(id.as_str());
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J failed");

        let err = purge_box(&root, &id).unwrap_err();
        assert!(matches!(err, RunnerError::Refused(_)));
        assert!(sentinel.exists(), "outside sentinel must remain intact");

        let _ = std::fs::remove_dir(&link);
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }
}
