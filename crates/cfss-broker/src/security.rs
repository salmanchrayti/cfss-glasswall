//! Service identity, authorized client principal and the pipe descriptor.
//!
//! Identities used here:
//! - **Service logon account**: `NT SERVICE\CFSSBroker` (virtual account).
//! - **Service SID**: the SID of that name. For the virtual account it is also
//!   the user SID of the **process token**, which startup verifies.
//! - **Authorized client principal**: the local group `CFSS Users`. Membership
//!   is evaluated against the client's **thread impersonation token**.

use crate::auth::{self, wide, Sid};
use crate::{BrokerError, BrokerResult};
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Local group whose members may connect. Created by the installer or an
/// administrator; the broker refuses to start if it does not exist.
pub const CLIENT_GROUP_NAME: &str = "CFSS Users";

fn config_error(what: &str) -> BrokerError {
    // SAFETY: reads the last-error value.
    let code = unsafe { GetLastError() };
    BrokerError::Internal(format!("{what}: {code}"))
}

/// The pipe security descriptor.
///
/// - owner: the service SID (clients verify it to detect a squatted name);
/// - deny everything to network logons;
/// - full access for the service SID;
/// - connect/read/write for the client principal, **without**
///   `FILE_CREATE_PIPE_INSTANCE`, `WRITE_DAC` or `WRITE_OWNER`;
/// - mandatory label: no write-up from below Medium integrity.
pub(crate) fn pipe_sddl(server: &Sid, client: &Sid) -> BrokerResult<String> {
    let server = server.to_sddl_string()?;
    let client = client.to_sddl_string()?;
    let access = cfss_ipc::CLIENT_PIPE_ACCESS;
    Ok(format!(
        "O:{server}D:P(D;;GA;;;NU)(A;;GA;;;{server})(A;;0x{access:08x};;;{client})S:(ML;;NW;;;ME)"
    ))
}

/// SID of the user in the current process token.
pub(crate) fn process_user() -> BrokerResult<Sid> {
    let mut token: HANDLE = null_mut();
    // SAFETY: pseudo-handle input, out pointer to a local.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(config_error("OpenProcessToken failed"));
    }
    let token = auth::owned(token, "OpenProcessToken")?;
    auth::token_user(token.as_raw_handle())
}

/// Resolve the service SID and prove that this process runs as it.
pub(crate) fn verified_service_sid(service_name: &str) -> BrokerResult<Sid> {
    let (service, _) = Sid::lookup(&format!("NT SERVICE\\{service_name}"))?;
    if !process_user()?.equals(&service) {
        return Err(BrokerError::Internal(
            "the broker must run as its virtual service account".into(),
        ));
    }
    require_unrestricted_sid_type(service_name)?;
    Ok(service)
}

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: a handle returned by the SCM, closed exactly once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn require_unrestricted_sid_type(service_name: &str) -> BrokerResult<()> {
    let name = wide(service_name);
    // SAFETY: null machine/database select the local SCM.
    let manager = ScHandle(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) });
    if manager.0.is_null() {
        return Err(config_error("OpenSCManagerW failed"));
    }
    // SAFETY: valid manager handle and NUL-terminated name.
    let service = ScHandle(unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_CONFIG) });
    if service.0.is_null() {
        return Err(config_error("OpenServiceW failed"));
    }
    let mut info = SERVICE_SID_INFO {
        dwServiceSidType: 0,
    };
    let mut needed = 0;
    // SAFETY: the buffer is exactly one SERVICE_SID_INFO.
    let ok = unsafe {
        QueryServiceConfig2W(
            service.0,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            (&mut info as *mut SERVICE_SID_INFO).cast(),
            size_of::<SERVICE_SID_INFO>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(config_error("QueryServiceConfig2W failed"));
    }
    if info.dwServiceSidType != SERVICE_SID_TYPE_UNRESTRICTED {
        return Err(BrokerError::Internal(
            "service SID type must be SERVICE_SID_TYPE_UNRESTRICTED".into(),
        ));
    }
    Ok(())
}

/// Resolve `<this computer>\CFSS Users`; only a local group is accepted.
pub(crate) fn client_group_sid() -> BrokerResult<Sid> {
    let mut name = [0u16; 256];
    let mut len = name.len() as u32;
    // SAFETY: buffer and its length in characters.
    if unsafe { GetComputerNameExW(ComputerNameNetBIOS, name.as_mut_ptr(), &mut len) } == 0 {
        return Err(config_error("GetComputerNameExW failed"));
    }
    let computer = String::from_utf16_lossy(&name[..len as usize]);
    let (sid, usage) = Sid::lookup(&format!("{computer}\\{CLIENT_GROUP_NAME}"))?;
    if usage != SidTypeAlias {
        return Err(BrokerError::Internal(format!(
            "{CLIENT_GROUP_NAME} is not a local group"
        )));
    }
    Ok(sid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_denies_network_and_limits_the_client() {
        let service = Sid::from_sddl_string("S-1-5-80-1-2-3-4-5").unwrap();
        let group = Sid::from_sddl_string("S-1-5-21-1-2-3-1001").unwrap();
        assert_eq!(
            pipe_sddl(&service, &group).unwrap(),
            "O:S-1-5-80-1-2-3-4-5D:P(D;;GA;;;NU)(A;;GA;;;S-1-5-80-1-2-3-4-5)\
             (A;;0x0012019b;;;S-1-5-21-1-2-3-1001)S:(ML;;NW;;;ME)"
        );
    }
}
