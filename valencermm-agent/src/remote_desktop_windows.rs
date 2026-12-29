//! Starts the helper of a Console Takeover on the desktop of the person at the screen.

use std::ffi::c_void;
use std::fs::File;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use anyhow::Context;
use windows::core::{w, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::JobObjects::*;
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::*;

use crate::notices::Person;
use crate::remote_desktop::{Desktop, Helper, Process, System};

impl Desktop for System {
    type Process = Running;

    async fn at_screen(&self, people: Vec<Person>) -> anyhow::Result<Option<Person>> {
        // SAFETY: takes nothing.
        let session = unsafe { WTSGetActiveConsoleSessionId() }.to_string();
        Ok(people.into_iter().find(|p| p.session == session))
    }

    async fn start(&self, person: &Person) -> anyhow::Result<Helper<Running>> {
        let session: u32 = person.session.parse()?;
        tokio::task::spawn_blocking(move || {
            let mut token = HANDLE::default();
            // Their normal rights, also when they are an administrator.
            // SAFETY: `token` is valid, and ours to close on success.
            let token = unsafe {
                WTSQueryUserToken(session, &mut token).context("the person's token")?;
                OwnedHandle::from_raw_handle(token.0)
            };
            spawn(&std::env::current_exe()?, Some(&token))
        })
        .await?
    }
}

/// The helper's process, in a job that ends it when the last handle to the job closes: also when
/// the Agent dies.
pub struct Running {
    process: OwnedHandle,
    job: OwnedHandle,
}

impl Running {
    /// The helper's process id.
    pub fn id(&self) -> u32 {
        // SAFETY: the handle is open for as long as `self` is.
        unsafe { GetProcessId(HANDLE(self.process.as_raw_handle())) }
    }
}

impl Process for Running {
    fn end(self) -> Option<u32> {
        let process = HANDLE(self.process.as_raw_handle());
        let mut code = 0;
        // SAFETY: `process` is open and `code` valid.
        let ended = unsafe {
            WaitForSingleObject(process, 2000) == WAIT_OBJECT_0
                && GetExitCodeProcess(process, &mut code).is_ok()
        };
        if !ended {
            // It must not touch the desktop any more when this returns.
            // SAFETY: both handles are open.
            unsafe {
                let _ = TerminateJobObject(HANDLE(self.job.as_raw_handle()), 1);
                WaitForSingleObject(process, 2000);
            }
        }
        ended.then_some(code)
    }
}

/// Two ends of a pipe, neither inherited.
fn pipe() -> anyhow::Result<(OwnedHandle, OwnedHandle)> {
    let (mut read, mut write) = (HANDLE::default(), HANDLE::default());
    // SAFETY: both are valid, and ours to close on success.
    unsafe {
        CreatePipe(&mut read, &mut write, None, 64 * 1024).context("pipe")?;
        Ok((
            OwnedHandle::from_raw_handle(read.0),
            OwnedHandle::from_raw_handle(write.0),
        ))
    }
}

fn job() -> anyhow::Result<OwnedHandle> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: the job is ours to close, and the pointer and size are those of `limits`.
    unsafe {
        let job = OwnedHandle::from_raw_handle(CreateJobObjectW(None, None).context("job")?.0);
        SetInformationJobObject(
            HANDLE(job.as_raw_handle()),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .context("job limits")?;
        Ok(job)
    }
}

/// A process's list of attributes, freed on drop.
struct Attributes(Vec<usize>);

impl Attributes {
    /// Inherit `handles` and nothing else. They must outlive the list.
    fn inherit(handles: &[HANDLE]) -> anyhow::Result<Self> {
        let mut size = 0;
        // SAFETY: the first call only gives the size; the second gets a buffer of that size,
        // aligned for pointers, which the list keeps.
        unsafe {
            let _ = InitializeProcThreadAttributeList(None, 1, None, &mut size);
            let mut list = Self(vec![0; size.div_ceil(size_of::<usize>())]);
            InitializeProcThreadAttributeList(Some(list.get()), 1, None, &mut size)
                .context("attributes")?;
            UpdateProcThreadAttribute(
                list.get(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(handles.as_ptr().cast()),
                size_of_val(handles),
                None,
                None,
            )
            .context("the handles to inherit")?;
            Ok(list)
        }
    }

    fn get(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        LPPROC_THREAD_ATTRIBUTE_LIST(self.0.as_mut_ptr().cast())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: only a list that was initialized is kept.
        unsafe { DeleteProcThreadAttributeList(self.get()) }
    }
}

/// Starts `exe desktop-helper` as the owner of `token`, or as this process's own user.
///
/// Microsoft's documentation says that handles are not inherited across sessions. From the service
/// to the person's session it works all the same: tried on Windows 11 with the prototype.
pub fn spawn(exe: &Path, token: Option<&OwnedHandle>) -> anyhow::Result<Helper<Running>> {
    let (helper_in, to) = pipe()?;
    let (from, helper_out) = pipe()?;
    let job = job()?;
    let inherited = [&helper_in, &helper_out].map(|h| HANDLE(h.as_raw_handle()));
    for handle in inherited {
        // SAFETY: it is open.
        unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)? };
    }
    let mut attributes = Attributes::inherit(&inherited)?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = inherited[0];
    startup.StartupInfo.hStdOutput = inherited[1];
    if token.is_some() {
        startup.StartupInfo.lpDesktop = PWSTR(w!("winsta0\\default").0.cast_mut());
    }
    startup.lpAttributeList = attributes.get();

    let path: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
    let mut command: Vec<u16> = "\""
        .encode_utf16()
        .chain(exe.as_os_str().encode_wide())
        .chain("\" desktop-helper\0".encode_utf16())
        .collect();
    let mut directory = [0; 260];
    // SAFETY: the buffer's length goes with it.
    let length = unsafe { GetSystemDirectoryW(Some(&mut directory)) } as usize;
    let directory = HSTRING::from_wide(directory.get(..length).context("system directory")?);
    let flags = CREATE_SUSPENDED
        | CREATE_NO_WINDOW
        | CREATE_UNICODE_ENVIRONMENT
        | EXTENDED_STARTUPINFO_PRESENT;
    let command = Some(PWSTR(command.as_mut_ptr()));
    let info = &raw const startup.StartupInfo;
    let mut started = PROCESS_INFORMATION::default();
    // SAFETY: every string ends in NUL, and every pointer outlives its call.
    unsafe {
        match token {
            Some(token) => {
                let token = HANDLE(token.as_raw_handle());
                let mut environment: *mut c_void = std::ptr::null_mut();
                CreateEnvironmentBlock(&mut environment, Some(token), false)
                    .context("the person's environment")?;
                let result = CreateProcessAsUserW(
                    Some(token),
                    PCWSTR(path.as_ptr()),
                    command,
                    None::<*const SECURITY_ATTRIBUTES>,
                    None,
                    true,
                    flags,
                    Some(environment),
                    &directory,
                    info,
                    &mut started,
                );
                let _ = DestroyEnvironmentBlock(environment);
                result
            }
            None => CreateProcessW(
                PCWSTR(path.as_ptr()),
                command,
                None::<*const SECURITY_ATTRIBUTES>,
                None,
                true,
                flags,
                None,
                &directory,
                info,
                &mut started,
            ),
        }
        .context("starting the helper")?;
        let process = OwnedHandle::from_raw_handle(started.hProcess.0);
        let thread = OwnedHandle::from_raw_handle(started.hThread.0);
        // Before it runs, so that it cannot start anything outside the job.
        if let Err(e) = AssignProcessToJobObject(HANDLE(job.as_raw_handle()), started.hProcess) {
            let _ = TerminateProcess(started.hProcess, 1);
            return Err(e).context("the helper's job");
        }
        anyhow::ensure!(
            ResumeThread(HANDLE(thread.as_raw_handle())) != u32::MAX,
            "the helper did not run: {}",
            std::io::Error::last_os_error()
        );
        Ok(Helper::new(
            File::from(from),
            File::from(to),
            Running { process, job },
        ))
    }
}
