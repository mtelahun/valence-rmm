//! The Windows side of the helper. The threads: the banner's, which must never wait for anything
//! or Stop would not work; one that reads what the service sends; one that captures the screen;
//! one that sees that the banner's still runs, and tells the service.

mod banner;
mod capture;
mod desk;

use std::fs::File;
use std::mem::ManuallyDrop;
use std::os::windows::io::FromRawHandle;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{mpsc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Context;
use valencermm_proto::agent::v1::remote_desktop_from_agent::state::Pause;
use windows::core::{s, w, BOOL, HRESULT, HSTRING, PCSTR, PCWSTR};
use windows::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, PROCESS_DPI_AWARENESS,
    PROCESS_PER_MONITOR_DPI_AWARE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, MB_DEFBUTTON2, MB_ICONQUESTION, MB_OKCANCEL, MB_SETFOREGROUND, MB_TOPMOST,
};

use super::input::Input;
use super::rfb::{self, Event, Parser};
use crate::remote_desktop::{exit, FromHelper, ToHelper};
use desk::Desk;

/// How long the Operator may do nothing.
const IDLE: Duration = Duration::from_secs(30 * 60);
/// How long the Operator's pointer waits after the person moved theirs.
const PERSON_FIRST: Duration = Duration::from_secs(1);
/// Pictures on their way to the browser at once.
const AHEAD: u32 = 3;

/// What the browser wants and can do.
#[derive(Default)]
struct Viewer {
    ready: bool,
    encodings: Vec<i32>,
    /// It asked for a picture, or for all of the screen.
    requested: bool,
    full: bool,
    /// It takes pictures without asking for each.
    continuous: bool,
    /// Pictures that it has yet to handle.
    ahead: u32,
    monitor: usize,
}

struct Shared {
    output: Mutex<ManuallyDrop<File>>,
    input: OnceLock<Mutex<Input<Desk>>>,
    viewer: Mutex<Viewer>,
    /// Something in `viewer` changed.
    changed: Condvar,
    /// Input and capture end at once, though the process takes a moment.
    ending: AtomicBool,
    began: Instant,
    /// In milliseconds since `began`: when the person last moved the mouse, the Operator last did
    /// anything and the banner's thread last ran.
    person: AtomicU64,
    operator: AtomicU64,
    banner: AtomicU64,
}

static SHARED: OnceLock<Shared> = OnceLock::new();

fn shared() -> &'static Shared {
    SHARED.get().expect("set first")
}

impl Shared {
    fn now(&self) -> u64 {
        self.began.elapsed().as_millis() as u64
    }

    fn since(&self, then: &AtomicU64) -> Duration {
        Duration::from_millis(self.now().saturating_sub(then.load(SeqCst)))
    }

    /// Waits while the service takes nothing, so never from the banner's thread.
    fn send(&self, message: &FromHelper) {
        let mut output = self.output.lock().unwrap_or_else(|e| e.into_inner());
        if message.write(&mut **output).is_err() {
            drop(output);
            end(0); // The service is gone.
        }
    }
}

/// Lets go of every key and exits. Returns at once: the banner's thread calls it too.
fn end(code: u32) {
    let shared = shared();
    if shared.ending.swap(true, SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        if let Some(input) = shared.input.get() {
            // The thread that holds it sees `ending` before its next key.
            for _ in 0..50 {
                match input.try_lock() {
                    Ok(mut input) => {
                        input.release_all();
                        break;
                    }
                    Err(std::sync::TryLockError::Poisoned(e)) => {
                        e.into_inner().release_all();
                        break;
                    }
                    Err(std::sync::TryLockError::WouldBlock) => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        }
        std::process::exit(code as i32);
    });
}

/// A function that some supported Windows may lack, such as Server 2016 or Server Core. Linked in
/// the ordinary way, a missing one would stop the whole Agent from starting there.
///
/// # Safety
/// `F` must be the function's type.
unsafe fn function<F: Copy>(dll: PCWSTR, name: PCSTR) -> anyhow::Result<F> {
    const { assert!(size_of::<F>() == size_of::<usize>()) };
    let dll = LoadLibraryExW(dll, None, LOAD_LIBRARY_SEARCH_SYSTEM32)?;
    let found = GetProcAddress(dll, name).context("this Windows lacks a function")?;
    Ok(std::mem::transmute_copy(&found))
}

/// Otherwise Windows gives this process scaled sizes and places.
fn see_real_pixels() -> anyhow::Result<()> {
    type Newer = unsafe extern "system" fn(DPI_AWARENESS_CONTEXT) -> BOOL;
    type Older = unsafe extern "system" fn(PROCESS_DPI_AWARENESS) -> HRESULT;
    // SAFETY: these are the functions' types.
    unsafe {
        // Since Windows 10 1703.
        if let Ok(set) = function::<Newer>(w!("user32.dll"), s!("SetProcessDpiAwarenessContext")) {
            return Ok(set(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2).ok()?);
        }
        let set: Older = function(w!("shcore.dll"), s!("SetProcessDpiAwareness"))?;
        Ok(set(PROCESS_PER_MONITOR_DPI_AWARE).ok()?)
    }
}

/// Runs until the service closes the input, the person presses Stop or something fails.
pub fn run() -> anyhow::Result<()> {
    // SAFETY: the service gave both handles to this process alone, for as long as it runs.
    let (mut from_service, output) = unsafe {
        see_real_pixels()?;
        (
            File::from_raw_handle(GetStdHandle(STD_INPUT_HANDLE)?.0),
            File::from_raw_handle(GetStdHandle(STD_OUTPUT_HANDLE)?.0),
        )
    };
    let operator = match ToHelper::read(&mut from_service)? {
        ToHelper::Name(operator) => operator,
        ToHelper::Prompt(question) => return prompt(&question),
        _ => anyhow::bail!("the first message must be the name or a question"),
    };
    let _ = SHARED.set(Shared {
        output: Mutex::new(ManuallyDrop::new(output)),
        input: OnceLock::new(),
        viewer: Mutex::default(),
        changed: Condvar::new(),
        ending: AtomicBool::new(false),
        began: Instant::now(),
        person: AtomicU64::new(0),
        operator: AtomicU64::new(0),
        banner: AtomicU64::new(0),
    });
    let shared = shared();
    let _ = shared.input.set(Mutex::new(Input::new(Desk::default())));
    // A thread that fails must not leave the others, or a held key, behind.
    std::panic::set_hook(Box::new(|_| end(1)));

    let (shown_tx, shown) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = banner::run(&operator, shown_tx);
        end(exit::NO_BANNER);
    });
    // Nothing is captured, and nothing done, before the person can see it.
    if shown.recv().is_err() {
        std::thread::sleep(Duration::from_secs(5)); // `end` is on its way.
        anyhow::bail!("no banner");
    }
    shared.send(&FromHelper::Shown);
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_secs(1));
        // One that hangs leaves nobody able to press Stop, while pictures would go on.
        if shared.since(&shared.banner) > Duration::from_secs(5) {
            end(exit::NO_BANNER);
        }
        shared.send(&FromHelper::Alive);
    });
    // Not left to the capture, which waits while the browser is slow.
    std::thread::spawn(|| loop {
        let hidden = matches!(desk::pause(), Pause::Locked | Pause::SecureScreen);
        if let Some(input) = shared.input.get() {
            let mut input = input.lock().unwrap();
            match hidden {
                true => input.release_all(),
                false => input.desk.catch_up(),
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    });
    std::thread::spawn(|| {
        capture::run();
        end(exit::NO_CAPTURE);
    });
    let result = serve(&mut from_service);
    end(0);
    std::thread::sleep(Duration::from_secs(5));
    result
}

/// Shows the Prompt's box, and returns once it is closed.
fn prompt(question: &str) -> anyhow::Result<()> {
    let text = HSTRING::from(format!("{question}\n\nOK allows it. Cancel refuses."));
    let style = MB_OKCANCEL | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST;
    // SAFETY: both strings end in NUL and outlive the call.
    let pressed = unsafe { MessageBoxW(None, &text, w!("ValenceRMM"), style) };
    anyhow::ensure!(pressed.0 != 0, std::io::Error::last_os_error());
    Ok(())
}

fn serve(from_service: &mut File) -> anyhow::Result<()> {
    let shared = shared();
    let input = shared.input.get().context("no input")?;
    let mut parser = Parser::default();
    shared.send(&FromHelper::Output(rfb::VERSION.to_vec()));
    loop {
        match ToHelper::read(from_service)? {
            ToHelper::Input(bytes) => {
                let events = parser.push(&bytes).map_err(anyhow::Error::msg)?;
                events.into_iter().for_each(|e| handle(e, input));
            }
            ToHelper::Monitor(index) => {
                shared.viewer.lock().unwrap().monitor = index as usize;
                shared.changed.notify_one();
            }
            ToHelper::ByCharacter(on) => input.lock().unwrap().by_character = on,
            ToHelper::Name(_) => anyhow::bail!("a second name"),
            ToHelper::Prompt(_) => anyhow::bail!("a question during a takeover"),
        }
    }
}

fn handle(event: Event, input: &Mutex<Input<Desk>>) {
    let shared = shared();
    match event {
        Event::Reply(bytes) => return shared.send(&FromHelper::Output(bytes.to_vec())),
        Event::Key { keysym, code, down } => {
            shared.operator.store(shared.now(), SeqCst);
            let mut input = input.lock().unwrap();
            let blocked = shared.ending.load(SeqCst) || desk::pause() != Pause::None;
            return input.key(keysym, code, down, blocked);
        }
        Event::Pointer { buttons, x, y } => {
            shared.operator.store(shared.now(), SeqCst);
            let mut input = input.lock().unwrap();
            let blocked = shared.ending.load(SeqCst)
                || desk::pause() != Pause::None
                || input.desk.on_our_message(x, y)
                || shared.person.load(SeqCst) > 0 && shared.since(&shared.person) < PERSON_FIRST;
            return input.pointer(buttons, x, y, blocked);
        }
        _ => {}
    }
    let mut viewer = shared.viewer.lock().unwrap();
    match event {
        Event::Ready => viewer.ready = true,
        Event::Encodings(encodings) => {
            let offer = encodings.contains(&rfb::CONTINUOUS_UPDATES)
                && encodings.contains(&rfb::FENCE)
                && !viewer.encodings.contains(&rfb::CONTINUOUS_UPDATES);
            viewer.encodings = encodings;
            if offer {
                drop(viewer);
                shared.send(&FromHelper::Output(rfb::OFFER_CONTINUOUS.to_vec()));
            }
        }
        Event::Request { full } => {
            viewer.requested = true;
            viewer.full |= full;
        }
        Event::Continuous(on) => {
            viewer.continuous = on;
            viewer.ahead = 0;
        }
        Event::PictureHandled => viewer.ahead = viewer.ahead.saturating_sub(1),
        Event::Reply(_) | Event::Key { .. } | Event::Pointer { .. } => {}
    }
    shared.changed.notify_one();
}
