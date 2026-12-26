use std::io::{self, Read};
use std::mem::{size_of, size_of_val};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicIsize, AtomicU64, Ordering::SeqCst};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use windows::core::{w, Interface, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::RemoteDesktop::*;
use windows::Win32::System::StationsAndDesktops::*;
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
use windows::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;

use crate::{read_frame, write_frame, MAX};

static OUT: Mutex<()> = Mutex::new(());
/// Milliseconds since START of the person's last mouse movement.
static LOCAL_MOUSE: AtomicU64 = AtomicU64::new(0);
static BANNER: AtomicIsize = AtomicIsize::new(0);
static READ_US: AtomicU64 = AtomicU64::new(0);
/// Pictures the viewer has not confirmed; -1 until it accepts being sent pictures unasked.
static AHEAD: AtomicI32 = AtomicI32::new(-1);
static SECURE: AtomicBool = AtomicBool::new(false);
/// The captured screen's place on the virtual desktop.
static LEFT: AtomicI32 = AtomicI32::new(0);
static TOP: AtomicI32 = AtomicI32::new(0);

fn since_start() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 10_000
}

fn send(kind: u8, data: &[u8]) {
    let _one = OUT.lock().unwrap();
    for part in data.chunks(MAX) {
        if write_frame(&mut io::stdout().lock(), kind, part).is_err() {
            std::process::exit(0); // The service is gone.
        }
    }
}

fn log(text: impl AsRef<str>) {
    send(b'L', format!("[helper {} ms] {}", since_start() - 10_000, text.as_ref()).as_bytes());
}

pub fn run() -> anyhow::Result<()> {
    since_start();
    unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)? };
    // Nothing is captured before the banner is up.
    let (shown, wait) = channel();
    std::thread::spawn(move || {
        if let Err(e) = unsafe { banner(shown) } {
            log(format!("banner failed: {e:#}"));
        }
        std::process::exit(0);
    });
    wait.recv().context("no banner")?;
    log("banner shown");

    let (tx, rx) = channel();
    std::thread::spawn(move || loop {
        match read_frame(&mut io::stdin().lock()) {
            Ok((b'I', data)) => {
                let _ = tx.send(data);
            }
            _ => {
                release_all();
                std::process::exit(0);
            }
        }
    });
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_secs(5));
        log(format!("cpu {} ms", cpu_ms()));
    });
    let r = rfb(Bytes { rx, left: Vec::new() });
    log(format!("rfb ended: {r:?}"));
    release_all();
    Ok(())
}

fn cpu_ms() -> u64 {
    let mut t = [FILETIME::default(); 4];
    let [a, b, kernel, user] = &mut t;
    let _ = unsafe { GetProcessTimes(GetCurrentProcess(), a, b, kernel, user) };
    let ms = |f: &FILETIME| ((f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64) / 10_000;
    ms(kernel) + ms(user)
}

// ---- Banner ----

unsafe fn banner(shown: std::sync::mpsc::Sender<()>) -> anyhow::Result<()> {
    let module = GetModuleHandleW(None)?;
    let class = w!("TakeoverProtoBanner");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(window),
        hInstance: module.into(),
        lpszClassName: class,
        hCursor: LoadCursorW(None, IDC_ARROW)?,
        hbrBackground: CreateSolidBrush(COLORREF(0x0020_60e0)),
        ..Default::default()
    };
    anyhow::ensure!(RegisterClassW(&wc) != 0, "class");
    let (width, height) = (760, 44);
    let x = (GetSystemMetrics(SM_CXSCREEN) - width) / 2;
    let style = WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW;
    let text = w!("Test Operator can see and control this screen (stop: Ctrl+Alt+Shift+F12)");
    let hwnd = CreateWindowExW(
        style, class, text, WS_POPUP | WS_VISIBLE, x, 0, width, height, None, None,
        Some(module.into()), None,
    )?;
    let child = WS_CHILD | WS_VISIBLE;
    CreateWindowExW(
        Default::default(), w!("STATIC"), text, child, 12, 12, 620, 22, Some(hwnd), None,
        Some(module.into()), None,
    )?;
    CreateWindowExW(
        Default::default(), w!("BUTTON"), w!("Stop"), child, 660, 6, 88, 32, Some(hwnd),
        Some(HMENU(1 as _)), Some(module.into()), None,
    )?;
    BANNER.store(hwnd.0 as isize, SeqCst);
    let key = RegisterHotKey(Some(hwnd), 1, MOD_CONTROL | MOD_ALT | MOD_SHIFT, VK_F12.0 as u32);
    let hook = SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook), Some(module.into()), 0);
    log(format!("hot key {:?}, mouse hook {}", key.is_ok(), hook.is_ok()));
    SetTimer(Some(hwnd), 1, 1000, None);
    let _ = UpdateWindow(hwnd);
    anyhow::ensure!(IsWindowVisible(hwnd).as_bool(), "not visible");
    shown.send(())?;
    let mut msg = MSG::default();
    while GetMessageW(&mut msg, None, 0, 0).as_bool() {
        let _ = TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    Ok(())
}

unsafe extern "system" fn window(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_COMMAND | WM_HOTKEY => {
            release_all();
            log("stopped by the person");
            std::process::exit(0);
        }
        WM_TIMER => {
            let flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW;
            let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), 0, 0, 0, 0, flags);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

unsafe extern "system" fn mouse_hook(code: i32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if code >= 0 && (*(lp.0 as *const MSLLHOOKSTRUCT)).flags & LLMHF_INJECTED == 0 {
        LOCAL_MOUSE.store(since_start(), SeqCst);
    }
    CallNextHookEx(None, code, wp, lp)
}

// ---- Input ----

static HELD: Mutex<Vec<INPUT>> = Mutex::new(Vec::new());

fn inject(input: INPUT) {
    if unsafe { SendInput(&[input], size_of::<INPUT>() as i32) } != 1 {
        log(format!("input refused: {:?}", unsafe { GetLastError() }));
    }
}

fn key_input(scan: u16, flags: KEYBD_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 { ki: KEYBDINPUT { wScan: scan, dwFlags: flags, ..Default::default() } },
    }
}

fn mouse_input(dx: i32, dy: i32, data: i32, flags: MOUSE_EVENT_FLAGS) -> INPUT {
    let mi = MOUSEINPUT { dx, dy, mouseData: data as u32, dwFlags: flags, ..Default::default() };
    INPUT { r#type: INPUT_MOUSE, Anonymous: INPUT_0 { mi } }
}

/// Each held key or button is kept as the event that releases it.
fn hold(release: INPUT, down: bool) {
    let id = |i: &INPUT| unsafe {
        match i.r#type {
            INPUT_KEYBOARD => (1, i.Anonymous.ki.wScan as u32, i.Anonymous.ki.dwFlags.0),
            _ => (0, 0, i.Anonymous.mi.dwFlags.0),
        }
    };
    let mut held = HELD.lock().unwrap();
    held.retain(|h| id(h) != id(&release));
    if down {
        held.push(release);
    }
}

fn release_all() {
    let held = std::mem::take(&mut *HELD.lock().unwrap());
    if !held.is_empty() {
        log(format!("releasing {} keys or buttons", held.len()));
    }
    held.into_iter().for_each(inject);
}

fn key(keysym: u32, code: u32, down: bool) {
    if SECURE.load(SeqCst) {
        return; // The lock screen would accept it.
    }
    let mut flags = KEYBD_EVENT_FLAGS(0);
    let scan = if code != 0 {
        flags |= KEYEVENTF_SCANCODE;
        if code & 0x80 != 0 {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        (code & 0x7f) as u16
    } else {
        flags |= KEYEVENTF_UNICODE;
        // Latin-1 keysyms are the character; others are offset by 0x01000000.
        (keysym & 0xffff) as u16
    };
    let up = key_input(scan, flags | KEYEVENTF_KEYUP);
    hold(up, down);
    inject(if down { key_input(scan, flags) } else { up });
}

fn pointer(before: u8, buttons: u8, x: u16, y: u16) {
    if SECURE.load(SeqCst) || since_start() - LOCAL_MOUSE.load(SeqCst) < 1000 {
        return; // The person's own movement comes first.
    }
    let metric = |m| unsafe { GetSystemMetrics(m) };
    let scale = |v: i32, origin: i32, size: i32| {
        (((v - origin) as i64 * 65535 + (size as i64 - 1) / 2) / (size as i64 - 1).max(1)) as i32
    };
    let dx = scale(x as i32 + LEFT.load(SeqCst), metric(SM_XVIRTUALSCREEN), metric(SM_CXVIRTUALSCREEN));
    let dy = scale(y as i32 + TOP.load(SeqCst), metric(SM_YVIRTUALSCREEN), metric(SM_CYVIRTUALSCREEN));
    let place = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE;
    inject(mouse_input(dx, dy, 0, place));
    for (bit, press, release) in [
        (1, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
        (2, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
        (4, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
    ] {
        if (before ^ buttons) & bit != 0 {
            let down = buttons & bit != 0;
            hold(mouse_input(0, 0, 0, release), down);
            inject(mouse_input(0, 0, 0, if down { press } else { release }));
        }
    }
    for (bit, by) in [(8, 120), (16, -120)] {
        if buttons & bit != 0 && before & bit == 0 {
            inject(mouse_input(0, 0, by, MOUSEEVENTF_WHEEL));
        }
    }
}

// ---- RFB ----

struct Bytes {
    rx: Receiver<Vec<u8>>,
    left: Vec<u8>,
}

impl Read for Bytes {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.left.is_empty() {
            self.left = self.rx.recv().map_err(io::Error::other)?;
        }
        let n = out.len().min(self.left.len());
        out[..n].copy_from_slice(&self.left[..n]);
        self.left.drain(..n);
        Ok(n)
    }
}

fn take<const N: usize>(r: &mut impl Read) -> io::Result<[u8; N]> {
    let mut b = [0; N];
    r.read_exact(&mut b)?;
    Ok(b)
}

/// Whether the viewer waits for a picture, and for a complete one.
#[derive(Default)]
struct Wanted(Mutex<(bool, bool)>, Condvar);

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn rfb(mut r: Bytes) -> anyhow::Result<()> {
    send(b'O', b"RFB 003.008\n");
    take::<12>(&mut r)?;
    send(b'O', &[1, 1]);
    take::<1>(&mut r)?;
    send(b'O', &[0; 4]);
    take::<1>(&mut r)?;

    let wanted = Arc::new(Wanted::default());
    let (tx, size) = channel();
    let w2 = wanted.clone();
    std::thread::spawn(move || unsafe { capture(w2, tx) });
    let (width, height): (u16, u16) = size.recv().context("no capture")?;
    let mut init = [width.to_be_bytes(), height.to_be_bytes()].concat();
    init.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 5]);
    init.extend(b"proto");
    send(b'O', &init);
    send(b'O', &[150]);

    let mut buttons = 0;
    loop {
        match take::<1>(&mut r)?[0] {
            0 => drop(take::<19>(&mut r)?),
            2 => {
                let n = be16(&take::<3>(&mut r)?[1..]);
                for _ in 0..n {
                    take::<4>(&mut r)?;
                }
            }
            3 => {
                let full = take::<9>(&mut r)?[0] == 0;
                let mut w = wanted.0.lock().unwrap();
                *w = (true, w.1 || full);
                wanted.1.notify_one();
            }
            4 => {
                let b = take::<7>(&mut r)?;
                key(be32(&b[3..]), 0, b[0] != 0);
            }
            5 => {
                let b = take::<5>(&mut r)?;
                pointer(buttons, b[0], be16(&b[1..]), be16(&b[3..]));
                buttons = b[0];
            }
            150 => {
                let on = take::<9>(&mut r)?[0] != 0;
                log(format!("sending ahead: {on}"));
                AHEAD.store(if on { 0 } else { -1 }, SeqCst);
            }
            248 => {
                let b = take::<8>(&mut r)?;
                io::copy(&mut (&mut r).take(b[7] as u64), &mut io::sink())?;
                AHEAD.fetch_sub(1, SeqCst);
            }
            6 => {
                let n = be32(&take::<7>(&mut r)?[3..]) as i32;
                anyhow::ensure!(n.unsigned_abs() < 1 << 20, "clipboard");
                io::copy(&mut (&mut r).take(n.unsigned_abs() as u64), &mut io::sink())?;
            }
            255 => {
                let b = take::<11>(&mut r)?;
                key(be32(&b[3..]), be32(&b[7..]), be16(&b[1..]) != 0);
            }
            other => anyhow::bail!("message {other}"),
        }
    }
}

// ---- Capture ----

struct Screen {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    copy: IDXGIOutputDuplication,
    staging: ID3D11Texture2D,
    width: u32,
    height: u32,
}

impl Screen {
    unsafe fn open() -> anyhow::Result<Self> {
        let factory: IDXGIFactory1 = CreateDXGIFactory1()?;
        let mut last = anyhow::anyhow!("no screen");
        let mut a = 0;
        while let Ok(adapter) = factory.EnumAdapters1(a) {
            a += 1;
            let Ok(output) = adapter.EnumOutputs(0) else { continue };
            match Self::on(&adapter, &output) {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    unsafe fn on(adapter: &IDXGIAdapter1, output: &IDXGIOutput) -> anyhow::Result<Self> {
        let (mut device, mut context) = (None, None);
        D3D11CreateDevice(
            adapter, D3D_DRIVER_TYPE_UNKNOWN, HMODULE::default(), D3D11_CREATE_DEVICE_FLAG(0), None,
            D3D11_SDK_VERSION, Some(&mut device), None, Some(&mut context),
        )
        .context("D3D11")?;
        let (device, context) = (device.unwrap(), context.unwrap());
        let copy = output.cast::<IDXGIOutput1>()?.DuplicateOutput(&device).context("DuplicateOutput")?;
        let at = output.GetDesc()?.DesktopCoordinates;
        LEFT.store(at.left, SeqCst);
        TOP.store(at.top, SeqCst);
        let mode = copy.GetDesc().ModeDesc;
        let desc = D3D11_TEXTURE2D_DESC {
            Width: mode.Width,
            Height: mode.Height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
            Usage: D3D11_USAGE_STAGING,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            ..Default::default()
        };
        let mut staging = None;
        device.CreateTexture2D(&desc, None, Some(&mut staging))?;
        let (width, height) = (mode.Width, mode.Height);
        Ok(Self { device, context, copy, staging: staging.unwrap(), width, height })
    }

    /// Waits for a change; `None` when nothing but the pointer changed.
    unsafe fn next(&self, wait: u32) -> windows::core::Result<Option<Vec<RECT>>> {
        let (mut info, mut resource) = (DXGI_OUTDUPL_FRAME_INFO::default(), None);
        match self.copy.AcquireNextFrame(wait, &mut info, &mut resource) {
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(None),
            r => r?,
        }
        let mut areas = Vec::new();
        let result = (|| {
            if info.LastPresentTime != 0 && info.TotalMetadataBufferSize != 0 {
                let mut moves = vec![DXGI_OUTDUPL_MOVE_RECT::default(); 1024];
                let mut bytes = 0;
                self.copy.GetFrameMoveRects(
                    size_of_val(&moves[..]) as u32, moves.as_mut_ptr(), &mut bytes)?;
                moves.truncate(bytes as usize / size_of::<DXGI_OUTDUPL_MOVE_RECT>());
                areas.extend(moves.iter().map(|m| m.DestinationRect));
                let mut dirty = vec![RECT::default(); 4096];
                self.copy.GetFrameDirtyRects(
                    size_of_val(&dirty[..]) as u32, dirty.as_mut_ptr(), &mut bytes)?;
                dirty.truncate(bytes as usize / size_of::<RECT>());
                areas.extend(dirty);
            }
            if !areas.is_empty() {
                let texture: ID3D11Texture2D = resource.as_ref().unwrap().cast()?;
                self.context.CopyResource(&self.staging, &texture);
            }
            Ok(())
        })();
        self.copy.ReleaseFrame()?;
        result.map(|()| (!areas.is_empty()).then_some(areas))
    }

    /// The areas as one RFB picture.
    unsafe fn picture(&self, areas: &[RECT], first: bool) -> anyhow::Result<Vec<u8>> {
        let mut map = D3D11_MAPPED_SUBRESOURCE::default();
        self.context.Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut map))?;
        let pitch = map.RowPitch as usize;
        let screen = std::slice::from_raw_parts(map.pData as *const u8, pitch * self.height as usize);
        let extra: &[i32] = if first { &[-258] } else { &[] };
        // Read the mapped memory once, in one pass, then encode from ordinary memory.
        let began = Instant::now();
        let screen = screen.to_vec();
        self.context.Unmap(&self.staging, 0);
        READ_US.fetch_add(began.elapsed().as_micros() as u64, SeqCst);
        let mut out = vec![0, 0];
        out.extend(((areas.len() + extra.len()) as u16).to_be_bytes());
        for e in extra {
            out.extend([0; 8]);
            out.extend(e.to_be_bytes());
        }
        let half = areas.len().div_ceil(2).max(1);
        let parts = std::thread::scope(|t| {
            let work: Vec<_> = areas
                .chunks(half)
                .map(|c| t.spawn(|| encode(&screen, pitch, c)))
                .collect();
            work.into_iter().map(|w| w.join().unwrap()).collect::<Vec<_>>()
        });
        for p in parts {
            out.extend(p?);
        }
        Ok(out)
    }

    fn whole(&self) -> RECT {
        RECT { left: 0, top: 0, right: self.width as i32, bottom: self.height as i32 }
    }
}

fn encode(screen: &[u8], pitch: usize, areas: &[RECT]) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    for a in areas {
        let (w, h) = ((a.right - a.left) as usize, (a.bottom - a.top) as usize);
        for v in [a.left as u16, a.top as u16, w as u16, h as u16] {
            out.extend(v.to_be_bytes());
        }
        out.extend(7i32.to_be_bytes());
        let mut pixels = Vec::with_capacity(w * h * 4);
        for y in a.top as usize..a.bottom as usize {
            let from = y * pitch + a.left as usize * 4;
            pixels.extend_from_slice(&screen[from..from + w * 4]);
        }
        let c = [pixels[0], pixels[1], pixels[2]];
        if pixels.chunks_exact(4).all(|p| p[..3] == c) {
            out.extend([0x80, c[2], c[1], c[0]]);
            continue;
        }
        let mut jpeg = Vec::new();
        let mut enc = jpeg_encoder::Encoder::new(&mut jpeg, 80);
        enc.set_sampling_factor(jpeg_encoder::SamplingFactor::F_1_1);
        enc.encode(&pixels, w as u16, h as u16, jpeg_encoder::ColorType::Bgra)?;
        out.push(0x90);
        let n = jpeg.len();
        if n < 1 << 7 {
            out.push(n as u8);
        } else if n < 1 << 14 {
            out.extend([n as u8 | 0x80, (n >> 7) as u8]);
        } else {
            out.extend([n as u8 | 0x80, (n >> 7) as u8 | 0x80, (n >> 14) as u8]);
        }
        out.extend(jpeg);
    }
    Ok(out)
}

/// Joins what overlaps, then cuts to what one Tight area can hold.
fn tidy(mut areas: Vec<RECT>, whole: RECT) -> Vec<RECT> {
    if areas.len() > 24 {
        let u = areas.iter().fold(areas[0], |a, b| join(&a, b));
        areas = vec![u];
    }
    let mut done: Vec<RECT> = Vec::new();
    while let Some(mut a) = areas.pop() {
        while let Some(i) = done.iter().position(|b| {
            a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom
        }) {
            a = join(&a, &done.swap_remove(i));
        }
        done.push(a);
    }
    let mut cut = Vec::new();
    for a in done {
        let (top, bottom) = (a.top.max(0), a.bottom.min(whole.bottom));
        let (mut x, right) = (a.left.max(0), a.right.min(whole.right));
        while x < right && top < bottom {
            let to = right.min(x + 320);
            let mut y = top;
            while y < bottom {
                let end = bottom.min(y + 128);
                cut.push(RECT { left: x, top: y, right: to, bottom: end });
                y = end;
            }
            x = to;
        }
    }
    cut
}

fn join(a: &RECT, b: &RECT) -> RECT {
    RECT {
        left: a.left.min(b.left),
        top: a.top.min(b.top),
        right: a.right.max(b.right),
        bottom: a.bottom.max(b.bottom),
    }
}

/// Whether this session is unlocked. Windows 11 draws the lock screen on the ordinary desktop,
/// so the desktop's name alone does not show it.
fn unlocked() -> bool {
    unsafe {
        let (mut p, mut bytes) = (PWSTR::null(), 0);
        if WTSQuerySessionInformationW(
            None, WTS_CURRENT_SESSION, WTSSessionInfoEx, &mut p, &mut bytes).is_err() {
            return false;
        }
        let flags = (*(p.0 as *const WTSINFOEXW)).Data.WTSInfoExLevel1.SessionFlags;
        WTSFreeMemory(p.0.cast());
        flags == 1
    }
}

/// Whether the desktop that shows is one this program may see.
fn own_desktop() -> bool {
    if !unlocked() {
        return false;
    }
    unsafe {
        let Ok(d) = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS) else {
            return false;
        };
        let mut name = [0u16; 64];
        let ok = GetUserObjectInformationW(
            HANDLE(d.0), UOI_NAME, Some(name.as_mut_ptr().cast()), size_of_val(&name) as u32, None);
        let _ = CloseDesktop(d);
        ok.is_ok() && String::from_utf16_lossy(&name).trim_end_matches('\0').eq_ignore_ascii_case("default")
    }
}

unsafe fn capture(wanted: Arc<Wanted>, size: std::sync::mpsc::Sender<(u16, u16)>) {
    let mut screen: Option<Screen> = None;
    let mut changed: Vec<RECT> = Vec::new();
    let (mut told, mut first) = (None, true);
    let (mut hidden, mut pictures, mut bytes) = (None::<Instant>, 0u32, 0usize);
    let (mut last, mut report, mut spent) = (Instant::now(), Instant::now(), Duration::ZERO);
    loop {
        let visible = own_desktop();
        if visible == SECURE.load(SeqCst) {
            SECURE.store(!visible, SeqCst);
            log(if visible { "own desktop is back" } else { "secure screen in front: pausing" });
            send(b'T', if visible { b"open" } else { b"paused" });
            if !visible {
                release_all();
                hidden = Some(Instant::now());
            }
        }
        if !visible {
            screen = None;
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        let Some(s) = &screen else {
            match Screen::open() {
                Ok(s) => {
                    log(format!("capturing {}x{} on {:?}", s.width, s.height, s.device.GetFeatureLevel()));
                    let now = (s.width as u16, s.height as u16);
                    if told.is_some_and(|t| t != now) {
                        log("size changed: ending");
                        std::process::exit(0);
                    }
                    told.get_or_insert_with(|| {
                        let _ = size.send(now);
                        now
                    });
                    changed = vec![s.whole()];
                    screen = Some(s);
                }
                Err(e) => {
                    log(format!("capture not available: {e:#}"));
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
            continue;
        };
        match s.next(50) {
            Ok(Some(areas)) => changed.extend(areas),
            Ok(None) => {}
            Err(e) => {
                log(format!("capture lost: {e}"));
                screen = None;
                continue;
            }
        }
        let mut w = wanted.0.lock().unwrap();
        if w.1 {
            changed = vec![s.whole()];
        }
        let ahead = AHEAD.load(SeqCst);
        if !(w.0 || (0..3).contains(&ahead)) || changed.is_empty() || last.elapsed() < Duration::from_millis(50) {
            continue;
        }
        *w = (false, false);
        drop(w);
        last = Instant::now();
        // The desktop may have switched since the check above.
        if !own_desktop() {
            wanted.0.lock().unwrap().0 = true;
            continue;
        }
        match s.picture(&tidy(std::mem::take(&mut changed), s.whole()), first) {
            Ok(mut p) => {
                if ahead >= 0 {
                    p.extend([248, 0, 0, 0, 0x80, 0, 0, 1, 1, 0]);
                    AHEAD.fetch_add(1, SeqCst);
                }
                send(b'O', &p);
                if let Some(t) = hidden.take() {
                    log(format!("picture back; screen was hidden {:?}", t.elapsed()));
                }
                first = false;
                pictures += 1;
                bytes += p.len();
                spent += last.elapsed();
            }
            Err(e) => log(format!("picture failed: {e:#}")),
        }
        if report.elapsed() > Duration::from_secs(5) {
            log(format!(
                "{pictures} pictures, {} KiB, read {} us each, {:?} each, in {:?}",
                bytes / 1024, READ_US.swap(0, SeqCst) / pictures.max(1) as u64, spent / pictures.max(1), report.elapsed()
            ));
            (pictures, bytes, spent, report) = (0, 0, Duration::ZERO, Instant::now());
        }
    }
}

pub fn selftest() -> anyhow::Result<()> {
    unsafe {
        let s = Screen::open()?;
        println!("capturing {}x{}, own desktop {}", s.width, s.height, own_desktop());
        for _ in 0..20 {
            if let Some(a) = s.next(500)? {
                let p = s.picture(&tidy(a.clone(), s.whole()), true)?;
                println!("{} changed areas, {} bytes", a.len(), p.len());
                return Ok(());
            }
            let _ = SetCursorPos(100, 100);
        }
        anyhow::bail!("no picture; {:?}", PCWSTR::null())
    }
}
