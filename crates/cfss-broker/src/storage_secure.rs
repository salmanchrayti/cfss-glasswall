//! Create and verify the protected storage directories.
//!
//! `%ProgramData%` lets ordinary users create folders, so an existing
//! directory is trusted only if its owner and DACL are exactly acceptable.
//! Nothing is repaired: an unexpected directory stops the service.

use crate::auth::{self, wide, Sid};
use crate::{BrokerError, BrokerResult, StorageRoot};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

/// Open handles to the verified directories. While held without delete
/// sharing they are meant to stop the directories being renamed or replaced.
pub(crate) struct SecuredStorage {
    _handles: Vec<OwnedHandle>,
}

struct LocalMemory(*mut std::ffi::c_void);

impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: LocalAlloc'd by a security API, freed once.
        unsafe { LocalFree(self.0) };
    }
}

fn refused(path: &Path, why: &str) -> BrokerError {
    BrokerError::Storage(format!("{}: {why}", path.display()))
}

fn last_error() -> u32 {
    // SAFETY: reads the calling thread's last-error value.
    unsafe { GetLastError() }
}

/// The SDDL new directories are created with.
pub(crate) fn directory_sddl(service: &Sid) -> BrokerResult<String> {
    let s = service.to_sddl_string()?;
    Ok(format!(
        "O:{s}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{s})"
    ))
}

pub(crate) fn secure(storage: &StorageRoot, service: &Sid) -> BrokerResult<SecuredStorage> {
    let sddl = wide(&directory_sddl(service)?);
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: NUL-terminated input and a valid out pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(refused(
            &storage.root,
            "cannot build the security descriptor",
        ));
    }
    let descriptor = LocalMemory(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let trusted = [
        service.clone(),
        Sid::from_sddl_string("S-1-5-18")?,
        Sid::from_sddl_string("S-1-5-32-544")?,
    ];

    let mut handles = Vec::new();
    for dir in storage.directories() {
        let path: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        // Born protected: there is no moment with an inherited DACL.
        // SAFETY: NUL-terminated path and live attributes.
        if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0
            && last_error() != ERROR_ALREADY_EXISTS
        {
            return Err(refused(dir, "cannot create the directory"));
        }
        // SAFETY: NUL-terminated path; a reparse point is opened, not followed.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        let handle = auth::owned(handle, "CreateFileW(storage)")?;
        verify(dir, handle.as_raw_handle(), &trusted)?;
        handles.push(handle);
    }
    Ok(SecuredStorage { _handles: handles })
}

/// `trusted[0]` is the service SID.
fn verify(dir: &Path, handle: HANDLE, trusted: &[Sid; 3]) -> BrokerResult<()> {
    // SAFETY: plain data, filled by the call below.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: open handle and valid out pointer.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(refused(dir, "cannot query attributes"));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
    {
        return Err(refused(dir, "not a plain directory"));
    }

    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: out pointers; `owner` and `dacl` point into `descriptor`.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(refused(dir, "cannot read the security descriptor"));
    }
    let descriptor = LocalMemory(descriptor);

    // SAFETY: `owner` is null or a SID inside the live descriptor.
    let owner = unsafe { Sid::copy_from(owner) }?;
    if !trusted.iter().any(|sid| sid.equals(&owner)) {
        return Err(refused(dir, "owned by an untrusted account"));
    }

    let (mut control, mut revision) = (0, 0);
    // SAFETY: live descriptor and valid out pointers.
    if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0
        || control & SE_DACL_PROTECTED == 0
        || dacl.is_null()
    {
        return Err(refused(dir, "the DACL is missing or not protected"));
    }

    let mut service_has_full = false;
    // SAFETY: `dacl` is a valid ACL inside the live descriptor.
    let count = unsafe { (*dacl).AceCount };
    for index in 0..u32::from(count) {
        let mut ace: *mut std::ffi::c_void = null_mut();
        // SAFETY: index is below AceCount.
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return Err(refused(dir, "unreadable ACE"));
        }
        // SAFETY: every ACE starts with a header.
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
            return Err(refused(dir, "unexpected ACE type"));
        }
        // SAFETY: the type says this is an ACCESS_ALLOWED_ACE.
        let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        // SAFETY: the SID begins at `SidStart` and lies within the ACE.
        let sid =
            unsafe { Sid::copy_from(std::ptr::addr_of!(allowed.SidStart).cast_mut().cast()) }?;
        if !trusted.iter().any(|t| t.equals(&sid)) {
            return Err(refused(dir, "grants access to an untrusted account"));
        }
        let flags = u32::from(header.AceFlags);
        if sid.equals(&trusted[0])
            && allowed.Mask & FILE_ALL_ACCESS == FILE_ALL_ACCESS
            && flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
                == OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
            && flags & INHERIT_ONLY_ACE == 0
        {
            service_has_full = true;
        }
    }
    if !service_has_full {
        return Err(refused(dir, "the service SID lacks inherited full access"));
    }
    Ok(())
}

/// Real directories and ACLs; the current user stands in for the service SID.
#[cfg(test)]
mod tests {
    use super::*;

    fn layout(dir: &tempfile::TempDir) -> StorageRoot {
        StorageRoot::layout(dir.path().join("CFSS"))
    }

    fn me() -> Sid {
        crate::security::process_user().unwrap()
    }

    #[test]
    fn creates_protected_directories_and_accepts_them_again() {
        let dir = tempfile::tempdir().unwrap();
        let storage = layout(&dir);
        let held = secure(&storage, &me()).unwrap();
        assert!(storage.directories().iter().all(|d| d.is_dir()));
        assert!(std::fs::rename(&storage.audit_dir, dir.path().join("moved")).is_err());
        drop(held);
        secure(&storage, &me()).unwrap();
    }

    #[test]
    fn a_pre_created_directory_with_an_inherited_dacl_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let storage = layout(&dir);
        std::fs::create_dir(&storage.root).unwrap();
        assert!(secure(&storage, &me()).is_err());
    }

    #[test]
    fn a_junction_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let storage = layout(&dir);
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&storage.root)
            .arg(&target)
            .status()
            .unwrap();
        assert!(made.success(), "mklink /J is required for this test");
        assert!(secure(&storage, &me()).is_err());
        assert!(std::fs::read_dir(&target).unwrap().next().is_none());
    }
}
