use std::ffi::{c_void, OsString};
use std::fs::File;
use std::io::Write;
use std::mem::{size_of, size_of_val};
use std::net::TcpStream;
use std::os::windows::io::FromRawHandle;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::JobObjects::*;
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::RemoteDesktop::*;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows_service::service::*;
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::{read_frame, write_frame};

const NAME: &str = "TakeoverProto";
define_windows_service!(ffi_main, service_main);

pub fn dispatch() -> anyhow::Result<()> {
    Ok(service_dispatcher::start(NAME, ffi_main)?)
}

fn service_main(_: Vec<OsString>) {
    let _ = run();
}

type Out = Arc<Mutex<TcpStream>>;

fn log(out: &Out, text: impl AsRef<str>) {
    let _ = write_frame(&mut *out.lock().unwrap(), b'L', text.as_ref().as_bytes());
}

fn run() -> anyhow::Result<()> {
    let current: Arc<Mutex<Option<Out>>> = Arc::default();
    let seen = current.clone();
    let status = service_control_handler::register(NAME, move |e| match e {
        // The job object must end the helper without help from us.
        ServiceControl::Stop | ServiceControl::Shutdown => std::process::exit(0),
        ServiceControl::SessionChange(c) => {
            if let Some(out) = &*seen.lock().unwrap() {
                log(out, format!("session change: {:?} session {}", c.reason, c.notification.session_id));
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    status.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP
            | ServiceControlAccept::SHUTDOWN
            | ServiceControlAccept::SESSION_CHANGE,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;
    let address = std::env::args().nth(2).context("no address")?;
    loop {
        // Outwards only, like the Agent: nothing listens on this computer.
        if let Ok(stream) = TcpStream::connect(&address) {
            let _ = stream.set_nodelay(true);
            let out: Out = Arc::new(Mutex::new(stream.try_clone()?));
            *current.lock().unwrap() = Some(out.clone());
            let _ = serve(stream, &out);
            *current.lock().unwrap() = None;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// S: start; s: start after a Prompt; P: only the Prompt; I: RFB input; X: end; W: who.
fn serve(mut inbound: TcpStream, out: &Out) -> anyhow::Result<()> {
    log(out, format!("service connected; {}", who()));
    let mut helper: Option<Helper> = None;
    loop {
        let (kind, data) = read_frame(&mut inbound)?;
        match kind {
            b'W' => log(out, who()),
            b'P' => {
                let out = out.clone();
                std::thread::spawn(move || log(&out, prompt()));
            }
            b'S' | b's' => {
                if kind == b's' {
                    let answer = prompt();
                    log(out, &answer);
                    if !answer.contains("Yes") {
                        continue;
                    }
                }
                helper = None;
                let began = Instant::now();
                match unsafe { Helper::start(out.clone()) } {
                    Ok(h) => {
                        log(out, format!("helper pid {} started in {:?}", h.pid, began.elapsed()));
                        helper = Some(h);
                    }
                    Err(e) => log(out, format!("helper did not start: {e:#}")),
                }
            }
            b'I' => {
                if let Some(h) = &mut helper {
                    if let Err(e) = write_frame(&mut h.input, b'I', &data) {
                        log(out, format!("helper gone: {e}"));
                        helper = None;
                    }
                }
            }
            b'X' => helper = None,
            _ => {}
        }
    }
}

fn who() -> String {
    unsafe {
        let console = WTSGetActiveConsoleSessionId();
        let (mut list, mut n) = (std::ptr::null_mut(), 0);
        if let Err(e) = WTSEnumerateSessionsW(None, 0, 1, &mut list, &mut n) {
            return format!("cannot list sessions: {e}");
        }
        let mut text = format!("console session {console}:");
        for s in std::slice::from_raw_parts(list, n as usize) {
            let (mut p, mut bytes) = (PWSTR::null(), 0);
            let mut flags = "?".to_string();
            if WTSQuerySessionInformationW(None, s.SessionId, WTSSessionInfoEx, &mut p, &mut bytes).is_ok() {
                let info = &*(p.0 as *const WTSINFOEXW);
                flags = info.Data.WTSInfoExLevel1.SessionFlags.to_string();
                WTSFreeMemory(p.0.cast());
            }
            text += &format!(" [{} state {} lock-flag {flags}]", s.SessionId, s.State.0);
        }
        WTSFreeMemory(list.cast());
        text
    }
}

fn prompt() -> String {
    let began = Instant::now();
    let title: Vec<u16> = "ValenceRMM prototype".encode_utf16().collect();
    let text: Vec<u16> = "Allow the test Operator to see and control this screen?\n\n\
        They will see everything on it. You can stop them at any time."
        .encode_utf16()
        .collect();
    let mut answer = MESSAGEBOX_RESULT(0);
    let result = unsafe {
        WTSSendMessageW(
            None,
            WTSGetActiveConsoleSessionId(),
            PCWSTR(title.as_ptr()),
            size_of_val(&title[..]) as u32,
            PCWSTR(text.as_ptr()),
            size_of_val(&text[..]) as u32,
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST,
            30,
            &mut answer,
            true,
        )
    };
    let word = match answer.0 {
        6 => "Yes",
        7 => "No",
        32000 => "no answer",
        _ => "other",
    };
    format!("Prompt: {word} ({}) after {:?}; {result:?}", answer.0, began.elapsed())
}

struct Helper {
    pid: u32,
    input: File,
    job: HANDLE,
    process: HANDLE,
}

// SAFETY: the handles are owned and used from one thread at a time.
unsafe impl Send for Helper {}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = write_frame(&mut self.input, b'X', &[]);
        unsafe {
            WaitForSingleObject(self.process, 2000);
            let _ = CloseHandle(self.job);
            let _ = CloseHandle(self.process);
        }
    }
}

impl Helper {
    unsafe fn start(out: Out) -> anyhow::Result<Self> {
        let session = WTSGetActiveConsoleSessionId();
        let mut token = HANDLE::default();
        WTSQueryUserToken(session, &mut token).context("nobody signed in at the screen")?;
        let mut env: *mut c_void = std::ptr::null_mut();
        CreateEnvironmentBlock(&mut env, Some(token), false).context("environment")?;

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: true.into(),
        };
        let mut pipes = [HANDLE::default(); 4];
        let [in_read, in_write, out_read, out_write] = &mut pipes;
        CreatePipe(in_read, in_write, Some(&sa), 0)?;
        CreatePipe(out_read, out_write, Some(&sa), 0)?;
        SetHandleInformation(*in_write, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0))?;
        SetHandleInformation(*out_read, HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0))?;

        // Only these two handles reach the helper.
        let inherit = [*in_read, *out_write];
        let mut size = 0;
        let _ = InitializeProcThreadAttributeList(None, 1, None, &mut size);
        let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = LPPROC_THREAD_ATTRIBUTE_LIST(buffer.as_mut_ptr().cast());
        InitializeProcThreadAttributeList(Some(list), 1, None, &mut size)?;
        UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            Some(inherit.as_ptr().cast()),
            size_of_val(&inherit),
            None,
            None,
        )?;

        let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.lpDesktop = PWSTR(desktop.as_mut_ptr());
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = *in_read;
        si.StartupInfo.hStdOutput = *out_write;
        si.lpAttributeList = list;

        let exe = std::env::current_exe()?;
        let mut line: Vec<u16> = format!("\"{}\" helper\0", exe.display()).encode_utf16().collect();
        let mut pi = PROCESS_INFORMATION::default();
        CreateProcessAsUserW(
            Some(token),
            PCWSTR::null(),
            Some(PWSTR(line.as_mut_ptr())),
            None,
            None,
            true,
            CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | EXTENDED_STARTUPINFO_PRESENT
                | CREATE_UNICODE_ENVIRONMENT,
            Some(env),
            w!("C:\\Windows\\System32"),
            &si.StartupInfo,
            &mut pi,
        )
        .context("CreateProcessAsUserW")?;

        let job = CreateJobObjectW(None, PCWSTR::null())?;
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        )?;
        AssignProcessToJobObject(job, pi.hProcess).context("job object")?;
        ResumeThread(pi.hThread);

        DeleteProcThreadAttributeList(list);
        let _ = DestroyEnvironmentBlock(env);
        for h in [token, pi.hThread, *in_read, *out_write] {
            let _ = CloseHandle(h);
        }
        let mut from_helper = File::from_raw_handle(out_read.0);
        std::thread::spawn(move || {
            while let Ok((kind, data)) = read_frame(&mut from_helper) {
                if write_frame(&mut *out.lock().unwrap(), kind, &data).is_err() {
                    break;
                }
            }
            log(&out, "helper's pipe closed");
            let _ = write_frame(&mut *out.lock().unwrap(), b'E', &[]);
        });
        let mut input = File::from_raw_handle(in_write.0);
        input.flush()?;
        Ok(Self { pid: pi.dwProcessId, input, job, process: pi.hProcess })
    }
}
