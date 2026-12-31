//! The Windows facts and calls behind a Private Desktop (`private_desktop`).

use std::ptr::null_mut;
use std::time::Duration;

use anyhow::Context;
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NONE_MAPPED, ERROR_SUCCESS};
use windows::Win32::Security::{GetLengthSid, LookupAccountNameW, SidTypeUser, PSID, SID_NAME_USE};
use windows::Win32::System::Registry::{
    RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
};
use windows::Win32::System::RemoteDesktop::*;
use windows::Win32::System::SystemInformation::{
    ComputerNameNetBIOS, GetComputerNameExW, GetVersionExW, OSVERSIONINFOEXW, OSVERSIONINFOW,
};
use windows::Win32::System::SystemServices::VER_SUITE_SINGLEUSERTS;

use crate::private_desktop::{Account, Session, System, Windows};

const SERVER_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";

/// A registry value's bytes, `None` where it is not set.
fn value(
    key: &str,
    name: &str,
    flags: windows::Win32::System::Registry::REG_ROUTINE_FLAGS,
) -> anyhow::Result<Option<Vec<u8>>> {
    let mut data = [0u8; 512];
    let mut size = data.len() as u32;
    // SAFETY: the buffer's size goes with it.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(key),
            &HSTRING::from(name),
            flags,
            None,
            Some(data.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    match status {
        ERROR_SUCCESS => Ok(Some(data[..size as usize].to_vec())),
        ERROR_FILE_NOT_FOUND => Ok(None),
        e => Err(windows::core::Error::from(e)).with_context(|| format!("{key}\\{name}")),
    }
}

fn dword(key: &str, name: &str) -> anyhow::Result<Option<u32>> {
    value(key, name, RRF_RT_REG_DWORD)?
        .map(|bytes| Ok(u32::from_le_bytes(bytes[..].try_into()?)))
        .transpose()
}

fn text(key: &str, name: &str) -> anyhow::Result<String> {
    let bytes = value(key, name, RRF_RT_REG_SZ)?.with_context(|| format!("no {name}"))?;
    let (units, _) = bytes.as_chunks::<2>();
    let wide: Vec<u16> = units
        .iter()
        .map(|&unit| u16::from_le_bytes(unit))
        .take_while(|&c| c != 0)
        .collect();
    Ok(String::from_utf16(&wide)?)
}

/// `InstallationType` (`Client`, `Server` or `Server Core`) and the build.
pub fn installation() -> anyhow::Result<(String, u32)> {
    let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let build = text(key, "CurrentBuildNumber")?;
    Ok((text(key, "InstallationType")?, build.parse()?))
}

/// Whether this is a server product, and its build.
pub fn version() -> anyhow::Result<(bool, u32)> {
    let product = text(
        r"SYSTEM\CurrentControlSet\Control\ProductOptions",
        "ProductType",
    )?;
    let build = text(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    )?;
    // A domain controller is `LanmanNT`, any other server `ServerNT`.
    let server = matches!(product.as_str(), "ServerNT" | "LanmanNT");
    Ok((server, build.parse()?))
}

fn computer_name() -> anyhow::Result<String> {
    let mut name = [0u16; 256];
    let mut length = name.len() as u32;
    // SAFETY: the buffer's length goes with it.
    unsafe {
        GetComputerNameExW(
            ComputerNameNetBIOS,
            Some(PWSTR(name.as_mut_ptr())),
            &mut length,
        )?;
    }
    Ok(String::from_utf16(&name[..length as usize])?)
}

fn account(name: &str) -> anyhow::Result<Option<Account>> {
    // `LookupAccountNameW` does not know `.\` for this computer.
    let name = match name.strip_prefix(r".\") {
        Some(local) => format!(r"{}\{local}", computer_name()?),
        None => name.to_owned(),
    };
    // A SID is at most 68 bytes, a domain name at most 255 characters.
    let mut sid = [0u64; 16];
    let mut domain = [0u16; 256];
    let mut sid_size = size_of_val(&sid) as u32;
    let mut domain_length = domain.len() as u32;
    let mut kind = SID_NAME_USE::default();
    let sid_pointer = PSID(sid.as_mut_ptr().cast());
    // SAFETY: the buffers' sizes go with them.
    let found = unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            &HSTRING::from(name),
            Some(sid_pointer),
            &mut sid_size,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_length,
            &mut kind,
        )
    };
    match found {
        Ok(()) => {}
        Err(e) if e.code() == ERROR_NONE_MAPPED.to_hresult() => return Ok(None),
        Err(e) => return Err(e).context("looking up the account"),
    }
    // SAFETY: the call succeeded, so the buffer holds a SID of that length.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            sid.as_ptr().cast::<u8>(),
            GetLengthSid(sid_pointer) as usize,
        )
    };
    Ok(Some(Account {
        sid: hex::encode(bytes),
        user: kind == SidTypeUser,
    }))
}

/// What Windows keeps of a session, `None` once it has ended.
fn information(session: u32) -> anyhow::Result<Option<WTSINFOW>> {
    let mut buffer = PWSTR::null();
    let mut size = 0;
    // SAFETY: both out pointers are valid; on success `buffer` holds a WTSINFOW until freed.
    unsafe {
        let read = WTSQuerySessionInformationW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            session,
            WTSSessionInfo,
            &mut buffer,
            &mut size,
        );
        match read {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => return Ok(None),
            Err(e) => return Err(e).context("a session's information"),
        }
        let information = (size as usize >= size_of::<WTSINFOW>())
            .then(|| buffer.0.cast::<WTSINFOW>().read_unaligned());
        WTSFreeMemory(buffer.0.cast());
        information
            .context("a session's information is too short")
            .map(Some)
    }
}

fn wide(text: &[u16]) -> String {
    let length = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    String::from_utf16_lossy(&text[..length])
}

/// The time from `then` to `now`, both in 100 ns; `None` where Windows has no `then`.
fn since(then: i64, now: i64) -> Option<Duration> {
    (then > 0).then(|| Duration::from_secs(u64::try_from(now - then).unwrap_or(0) / 10_000_000))
}

fn sessions() -> anyhow::Result<Vec<Session>> {
    let mut list = null_mut();
    let mut count = 0;
    // SAFETY: both out pointers are valid; on success `list` has `count` entries until freed.
    let ids: Vec<u32> = unsafe {
        WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut list, &mut count)?;
        let ids = std::slice::from_raw_parts(list, count as usize)
            .iter()
            .map(|s| s.SessionId)
            .collect();
        WTSFreeMemory(list.cast());
        ids
    };
    // SAFETY: takes nothing.
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    let mut sessions = Vec::new();
    for id in ids {
        let Some(info) = information(id)? else {
            continue;
        };
        let user = wide(&info.UserName);
        // The services' session, listeners and a sign-in screen have no user.
        if user.is_empty() {
            continue;
        }
        let sid = match account(&format!(r"{}\{user}", wide(&info.Domain))) {
            Ok(account) => account.map(|a| a.sid),
            Err(e) => {
                eprintln!("cannot tell whose session {id} is: {e:#}");
                None
            }
        };
        let disconnected = info.State == WTSDisconnected;
        sessions.push(Session {
            id,
            signed_in: info.LogonTime,
            connected_at: info.ConnectTime,
            sid,
            console: id == console,
            connected: !disconnected,
            disconnected_for: disconnected
                .then(|| since(info.DisconnectTime, info.CurrentTime))
                .flatten(),
            idle_for: since(info.LastInputTime, info.CurrentTime),
        });
    }
    Ok(sessions)
}

impl Windows for System {
    fn deny_connections(&self) -> anyhow::Result<(Option<u32>, Option<u32>)> {
        const NAME: &str = "fDenyTSConnections";
        let policy = dword(
            r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services",
            NAME,
        )?;
        Ok((policy, dword(SERVER_KEY, NAME)?))
    }

    fn lookup(&self, name: &str) -> anyhow::Result<Option<Account>> {
        account(name)
    }

    fn sessions(&self) -> anyhow::Result<Vec<Session>> {
        sessions()
    }

    fn session_host(&self) -> anyhow::Result<bool> {
        let mut version = OSVERSIONINFOEXW {
            dwOSVersionInfoSize: size_of::<OSVERSIONINFOEXW>() as u32,
            ..Default::default()
        };
        // SAFETY: the size says that it is the longer structure.
        unsafe { GetVersionExW((&raw mut version).cast::<OSVERSIONINFOW>())? };
        // Set unless the RD Session Host role has the computer in application server mode.
        Ok(u32::from(version.wSuiteMask) & VER_SUITE_SINGLEUSERTS == 0)
    }

    fn rdp_port(&self) -> anyhow::Result<u16> {
        let key = format!(r"{SERVER_KEY}\WinStations\RDP-Tcp");
        let port = dword(&key, "PortNumber")?.context("no Remote Desktop port")?;
        Ok(port.try_into()?)
    }

    fn disconnect(&self, session: u32) -> anyhow::Result<()> {
        // SAFETY: takes no pointer.
        unsafe { WTSDisconnectSession(Some(WTS_CURRENT_SERVER_HANDLE), session, false)? };
        Ok(())
    }

    fn sign_out(&self, session: u32) -> anyhow::Result<()> {
        // SAFETY: takes no pointer. Waits until the session is signed out.
        unsafe { WTSLogoffSession(Some(WTS_CURRENT_SERVER_HANDLE), session, true)? };
        Ok(())
    }
}
