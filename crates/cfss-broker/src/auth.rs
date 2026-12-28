//! Real Windows token inspection for Named Pipe clients.
//!
//! Identity used at this stage: the **thread impersonation token** of the
//! pipe client. It is opened while impersonating, the service identity is
//! restored immediately, and every query then runs as the service against the
//! owned token handle. The client PID is recorded for diagnostics only and is
//! never used as proof of identity.
//!
//! Windows requires that data has been read from a pipe before
//! `ImpersonateNamedPipeClient` can succeed. The server therefore reads the
//! (bounded, unparsed) message first and authenticates before parsing it.

use crate::impersonation::{RevertGuard, Reverter};
use crate::{BrokerError, BrokerResult, ClientIdentity};
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient};
use windows_sys::Win32::System::Threading::*;

/// Upper bound for a variable-size token information class.
const MAX_TOKEN_INFO: u32 = 64 * 1024;

fn auth_error(api: &str) -> BrokerError {
    // SAFETY: reads the calling thread's last-error value.
    let code = unsafe { GetLastError() };
    BrokerError::Authentication(format!("{api} failed: {code}"))
}

/// An owned binary SID. Comparisons use `EqualSid`, never strings.
#[derive(Clone)]
pub(crate) struct Sid(Vec<u32>);

impl Sid {
    /// Copy a SID out of memory owned by someone else.
    ///
    /// # Safety
    /// `ptr` must be null or point to a readable SID.
    pub(crate) unsafe fn copy_from(ptr: PSID) -> BrokerResult<Self> {
        if ptr.is_null() || IsValidSid(ptr) == 0 {
            return Err(BrokerError::Authentication("invalid SID".into()));
        }
        let len = GetLengthSid(ptr);
        let mut words = vec![0u32; (len as usize).div_ceil(4)];
        if CopySid(len, words.as_mut_ptr().cast(), ptr) == 0 {
            return Err(auth_error("CopySid"));
        }
        Ok(Self(words))
    }

    pub(crate) fn as_psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    pub(crate) fn equals(&self, other: &Sid) -> bool {
        // SAFETY: both values hold SIDs validated by `copy_from`.
        unsafe { EqualSid(self.as_psid(), other.as_psid()) != 0 }
    }

    /// String form, for SDDL construction and records only.
    pub(crate) fn to_sddl_string(&self) -> BrokerResult<String> {
        let mut text: *mut u16 = null_mut();
        // SAFETY: valid SID in, LocalAlloc'd NUL-terminated string out.
        if unsafe { ConvertSidToStringSidW(self.as_psid(), &mut text) } == 0 {
            return Err(auth_error("ConvertSidToStringSidW"));
        }
        // SAFETY: `text` is NUL-terminated and freed exactly once below.
        unsafe {
            let mut n = 0;
            while *text.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
            LocalFree(text.cast());
            Ok(s)
        }
    }
}

/// Take ownership of a handle returned by a Win32 call.
pub(crate) fn owned(handle: HANDLE, api: &str) -> BrokerResult<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(auth_error(api));
    }
    // SAFETY: a fresh, valid handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// The Win32 half of [`RevertGuard`].
struct Win32Reverter;

impl Reverter for Win32Reverter {
    fn revert(&self) -> Result<(), u32> {
        // SAFETY: no arguments; failure is checked and the code read at once.
        if unsafe { RevertToSelf() } == 0 {
            return Err(unsafe { GetLastError() });
        }
        Ok(())
    }

    fn fail_stop(&self) {
        // A thread stuck with a client identity must not run any further code.
        std::process::abort();
    }
}

fn impersonate(pipe: HANDLE) -> BrokerResult<RevertGuard<Win32Reverter>> {
    // SAFETY: `pipe` is a server pipe handle; failure is checked.
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        return Err(auth_error("ImpersonateNamedPipeClient"));
    }
    Ok(RevertGuard::armed(Win32Reverter))
}

/// Open the current thread's impersonation token.
pub(crate) fn open_thread_token() -> BrokerResult<OwnedHandle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: pseudo-handle input, out pointer to a local. `OpenAsSelf = 1`
    // is required for identification-level client tokens.
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
        return Err(auth_error("OpenThreadToken"));
    }
    owned(token, "OpenThreadToken")
}

/// Obtain the pipe client's token and return to the service identity.
pub(crate) fn client_token(pipe: HANDLE) -> BrokerResult<OwnedHandle> {
    let impersonation = impersonate(pipe)?;
    let token = open_thread_token();
    impersonation.revert().map_err(BrokerError::RevertFailed)?;
    token
}

pub(crate) fn client_pid(pipe: HANDLE) -> BrokerResult<u32> {
    let mut pid = 0;
    // SAFETY: valid out pointer.
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 {
        return Err(auth_error("GetNamedPipeClientProcessId"));
    }
    if pid == 0 {
        return Err(BrokerError::Authentication(
            "GetNamedPipeClientProcessId returned PID 0".into(),
        ));
    }
    Ok(pid)
}

/// Variable-size token information in an 8-byte aligned buffer.
struct TokenBuffer {
    words: Vec<u64>,
    len: usize,
}

impl TokenBuffer {
    fn query(token: HANDLE, class: TOKEN_INFORMATION_CLASS, min: usize) -> BrokerResult<Self> {
        let mut len = 0u32;
        // SAFETY: size probe with a null buffer of length 0.
        let ok = unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut len) };
        // SAFETY: reads the last-error value.
        if ok != 0 {
            return Err(BrokerError::Authentication(
                "GetTokenInformation size probe unexpectedly succeeded".into(),
            ));
        }
        // SAFETY: read the failure code immediately after the failed probe.
        let code = unsafe { GetLastError() };
        if code != ERROR_INSUFFICIENT_BUFFER {
            return Err(BrokerError::Authentication(format!(
                "GetTokenInformation size probe failed: {code}"
            )));
        }
        if (len as usize) < min || len > MAX_TOKEN_INFO {
            return Err(BrokerError::Authentication(
                "implausible token information length".into(),
            ));
        }
        let mut words = vec![0u64; (len as usize).div_ceil(8)];
        let capacity = len;
        // SAFETY: the buffer is at least `capacity` bytes and aligned.
        let ok = unsafe {
            GetTokenInformation(token, class, words.as_mut_ptr().cast(), capacity, &mut len)
        };
        if ok == 0 {
            return Err(auth_error("GetTokenInformation"));
        }
        if (len as usize) < min || len > capacity {
            return Err(BrokerError::Authentication(
                "truncated token information".into(),
            ));
        }
        Ok(Self {
            words,
            len: len as usize,
        })
    }

    /// Copy a SID that must lie entirely inside this buffer.
    fn sid(&self, ptr: PSID) -> BrokerResult<Sid> {
        let start = self.words.as_ptr() as usize;
        let end = start + self.len;
        let at = ptr as usize;
        // 8 bytes is the smallest possible SID header.
        if at < start || at.saturating_add(8) > end {
            return Err(BrokerError::Authentication("SID outside buffer".into()));
        }
        // SAFETY: the header is inside the buffer; byte 1 is the count.
        let count = unsafe { *(ptr as *const u8).add(1) } as usize;
        if at + 8 + 4 * count > end {
            return Err(BrokerError::Authentication("SID outside buffer".into()));
        }
        // SAFETY: the whole SID is inside the live buffer.
        unsafe { Sid::copy_from(ptr) }
    }
}

pub(crate) fn token_user(token: HANDLE) -> BrokerResult<Sid> {
    let buf = TokenBuffer::query(token, TokenUser, size_of::<TOKEN_USER>())?;
    // SAFETY: aligned and at least `size_of::<TOKEN_USER>()` bytes.
    let info = unsafe { &*buf.words.as_ptr().cast::<TOKEN_USER>() };
    buf.sid(info.User.Sid)
}

/// The integrity level RID (e.g. 0x2000 for Medium).
pub(crate) fn token_integrity_rid(token: HANDLE) -> BrokerResult<u32> {
    let buf = TokenBuffer::query(
        token,
        TokenIntegrityLevel,
        size_of::<TOKEN_MANDATORY_LABEL>(),
    )?;
    // SAFETY: aligned and large enough for the structure.
    let info = unsafe { &*buf.words.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    let sid = buf.sid(info.Label.Sid)?;
    // SAFETY: `sid` is a validated owned copy; the index is bounds-checked.
    unsafe {
        let count = *GetSidSubAuthorityCount(sid.as_psid());
        if count == 0 {
            return Err(BrokerError::Authentication("empty integrity SID".into()));
        }
        Ok(*GetSidSubAuthority(sid.as_psid(), u32::from(count) - 1))
    }
}

pub(crate) fn token_is_app_container(token: HANDLE) -> BrokerResult<bool> {
    let mut value = 0u32;
    let mut len = 0u32;
    // Fixed-size class: query directly into a DWORD.
    // SAFETY: valid out pointers with the stated size.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenIsAppContainer,
            (&mut value as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut len,
        )
    };
    if ok == 0 {
        return Err(auth_error("GetTokenInformation(TokenIsAppContainer)"));
    }
    if len as usize != size_of::<u32>() {
        return Err(BrokerError::Authentication(
            "unexpected TokenIsAppContainer length".into(),
        ));
    }
    Ok(value != 0)
}

/// Whether the token carries a restricting SID list.
///
/// This deliberately does not detect tokens that only had privileges removed
/// or groups made deny-only: those are treated as the user (see
/// `docs/BACKEND-SECURITY.md`). Deny-only groups still do not count for
/// membership, and AppContainer and integrity are checked separately.
pub(crate) fn token_is_restricted(token: HANDLE) -> BrokerResult<bool> {
    // FALSE means both "not restricted" and "failed", so the last error is
    // cleared first and an unexplained FALSE with an error is a refusal.
    // SAFETY: sets the calling thread's last-error value.
    unsafe { SetLastError(0) };
    // SAFETY: a token handle with TOKEN_QUERY.
    if unsafe { IsTokenRestricted(token) } != 0 {
        return Ok(true);
    }
    // SAFETY: reads the value immediately after the call.
    if unsafe { GetLastError() } != 0 {
        return Err(auth_error("IsTokenRestricted"));
    }
    Ok(false)
}

/// Whether `sid` is enabled in the token (deny-only groups do not count).
pub(crate) fn token_has_sid(token: HANDLE, sid: &Sid) -> BrokerResult<bool> {
    let mut member = 0;
    // SAFETY: impersonation token with TOKEN_QUERY, valid SID and out pointer.
    if unsafe { CheckTokenMembership(token, sid.as_psid(), &mut member) } == 0 {
        return Err(auth_error("CheckTokenMembership"));
    }
    Ok(member != 0)
}

/// Integrity policy: Medium (0x2000) up to, but excluding, System (0x4000).
/// This admits Medium, Medium Plus and High; it rejects Untrusted, Low and
/// System. Process protection level is not inspected by this policy.
const MIN_INTEGRITY_RID: u32 = 0x2000;
const INTEGRITY_RID_LIMIT: u32 = 0x4000;

/// Everything the authorization decision depends on.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TokenFacts {
    pub integrity_rid: u32,
    pub app_container: bool,
    pub restricted: bool,
    pub network: bool,
    pub authorized_member: bool,
}

/// Default deny: every condition must hold.
pub(crate) fn evaluate(facts: &TokenFacts) -> Result<(), &'static str> {
    if facts.app_container {
        Err("AppContainer clients are not allowed")
    } else if facts.restricted {
        Err("restricted tokens are not allowed")
    } else if facts.network {
        Err("network logons are not allowed")
    } else if facts.integrity_rid < MIN_INTEGRITY_RID {
        Err("integrity level below Medium")
    } else if facts.integrity_rid >= INTEGRITY_RID_LIMIT {
        Err("System or higher integrity is not a CFSS client")
    } else if !facts.authorized_member {
        Err("caller is not a member of the authorized principal")
    } else {
        Ok(())
    }
}

fn integrity_name(rid: u32) -> &'static str {
    match rid {
        0x2000..=0x20ff => "Medium",
        0x2100..=0x2fff => "MediumPlus",
        0x3000..=0x3fff => "High",
        _ => "Other",
    }
}

/// Inspect an already captured client token and apply the policy.
pub(crate) fn authorize_token(
    token: HANDLE,
    pid: u32,
    authorized: &Sid,
) -> BrokerResult<ClientIdentity> {
    let user = token_user(token)?;
    let network = Sid::from_sddl_string("S-1-5-2")?;
    let facts = TokenFacts {
        integrity_rid: token_integrity_rid(token)?,
        app_container: token_is_app_container(token)?,
        restricted: token_is_restricted(token)?,
        network: token_has_sid(token, &network)?,
        authorized_member: token_has_sid(token, authorized)?,
    };
    evaluate(&facts).map_err(|why| BrokerError::Authentication(why.into()))?;
    Ok(ClientIdentity {
        pid,
        user_sid: user.to_sddl_string()?,
        integrity_level: integrity_name(facts.integrity_rid).into(),
        is_app_container: facts.app_container,
    })
}

/// Authenticate and authorize the client of a connected pipe instance. The
/// server must already have read from the pipe.
pub(crate) fn authenticate_pipe_client(
    pipe: HANDLE,
    authorized: &Sid,
) -> BrokerResult<ClientIdentity> {
    let pid = client_pid(pipe)?;
    let token = client_token(pipe)?;
    authorize_token(token.as_raw_handle(), pid, authorized)
}

impl Sid {
    pub(crate) fn from_sddl_string(text: &str) -> BrokerResult<Self> {
        let wide = wide(text);
        let mut sid: PSID = null_mut();
        // SAFETY: NUL-terminated input, LocalAlloc'd SID output.
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) } == 0 {
            return Err(auth_error("ConvertStringSidToSidW"));
        }
        // SAFETY: `sid` is valid until the LocalFree below.
        unsafe {
            let copy = Sid::copy_from(sid);
            LocalFree(sid.cast());
            copy
        }
    }

    /// Resolve an account name to its SID and account type.
    pub(crate) fn lookup(account: &str) -> BrokerResult<(Self, SID_NAME_USE)> {
        let name = wide(account);
        let (mut sid_len, mut domain_len, mut usage) = (0u32, 0u32, 0);
        // SAFETY: size probe with null output buffers.
        unsafe {
            LookupAccountNameW(
                null(),
                name.as_ptr(),
                null_mut(),
                &mut sid_len,
                null_mut(),
                &mut domain_len,
                &mut usage,
            );
            if GetLastError() != ERROR_INSUFFICIENT_BUFFER || sid_len > 1024 {
                return Err(auth_error("LookupAccountNameW(size)"));
            }
        }
        let mut sid = vec![0u32; (sid_len as usize).div_ceil(4)];
        let mut domain = vec![0u16; domain_len as usize];
        // SAFETY: both buffers have the sizes reported by the probe.
        let ok = unsafe {
            LookupAccountNameW(
                null(),
                name.as_ptr(),
                sid.as_mut_ptr().cast(),
                &mut sid_len,
                domain.as_mut_ptr(),
                &mut domain_len,
                &mut usage,
            )
        };
        if ok == 0 {
            return Err(auth_error("LookupAccountNameW"));
        }
        Ok((Self(sid), usage))
    }
}

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// Pure policy tests (no Windows tokens involved).
#[cfg(test)]
mod policy_tests {
    use super::*;

    const GOOD: TokenFacts = TokenFacts {
        integrity_rid: 0x2000,
        app_container: false,
        restricted: false,
        network: false,
        authorized_member: true,
    };

    #[test]
    fn accepts_medium_through_high_only() {
        for rid in [0x2000, 0x2100, 0x3000] {
            assert!(evaluate(&TokenFacts {
                integrity_rid: rid,
                ..GOOD
            })
            .is_ok());
        }
        for rid in [0, 0x1000, 0x1fff, 0x4000, 0x5000] {
            assert!(evaluate(&TokenFacts {
                integrity_rid: rid,
                ..GOOD
            })
            .is_err());
        }
    }

    #[test]
    fn every_other_condition_denies_on_its_own() {
        for facts in [
            TokenFacts {
                app_container: true,
                ..GOOD
            },
            TokenFacts {
                restricted: true,
                ..GOOD
            },
            TokenFacts {
                network: true,
                ..GOOD
            },
            TokenFacts {
                authorized_member: false,
                ..GOOD
            },
        ] {
            assert!(evaluate(&facts).is_err());
        }
    }
}
