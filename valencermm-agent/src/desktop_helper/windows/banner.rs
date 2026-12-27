//! The banner: who sees the screen, and a Stop button that needs neither the network nor the
//! service.

use std::sync::atomic::{AtomicIsize, Ordering::SeqCst};
use std::sync::mpsc::Sender;

use windows::core::{s, w, HRESULT, HSTRING};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::SystemServices::SS_NOPREFIX;
use windows::Win32::UI::Accessibility::NotifyWinEvent;
use windows::Win32::UI::HiDpi::MONITOR_DPI_TYPE;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, VK_F12,
};
use windows::Win32::UI::WindowsAndMessaging::*;

use super::{end, function, shared, IDLE};
use crate::remote_desktop::exit;

static WINDOW: AtomicIsize = AtomicIsize::new(0);
/// Asks the window to go to the monitor whose top left corner is in the message.
const GO_TO: u32 = WM_APP;
const STOP: usize = 1;

/// Moves the banner to the monitor that the Operator sees.
pub fn go_to(monitor: RECT) {
    let window = HWND(WINDOW.load(SeqCst) as _);
    if !window.is_invalid() {
        let (x, y) = (WPARAM(monitor.left as usize), LPARAM(monitor.top as isize));
        // SAFETY: posts plain values.
        let _ = unsafe { PostMessageW(Some(window), GO_TO, x, y) };
    }
}

/// Shows the banner, says so on `shown` and runs until it is gone.
pub fn run(operator: &str, shown: Sender<()>) -> anyhow::Result<()> {
    // SAFETY: the class, the strings and `window_proc` live as long as the process does; all
    // windows belong to this thread.
    unsafe {
        let module = GetModuleHandleW(None)?.into();
        let class = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: module,
            lpszClassName: w!("ValenceRMMBanner"),
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            hbrBackground: GetSysColorBrush(COLOR_INFOBK),
            ..Default::default()
        };
        anyhow::ensure!(RegisterClassW(&class) != 0, "no window class");
        let window = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
            class.lpszClassName,
            w!("ValenceRMM"),
            WS_POPUP | WS_BORDER,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(module),
            None,
        )?;
        let keys = MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT;
        let hot_key = RegisterHotKey(Some(window), 1, keys, VK_F12.0.into()).is_ok();
        let mut text = format!("{operator} can see and control this screen");
        if hot_key {
            text += "  (stop: Ctrl+Alt+Shift+F12)";
        }
        let child = |class, text: &HSTRING, id: usize| {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class,
                text,
                WS_CHILD | WS_VISIBLE | WINDOW_STYLE(if id == 0 { SS_NOPREFIX.0 } else { 0 }),
                0,
                0,
                0,
                0,
                Some(window),
                Some(HMENU(id as _)),
                Some(module),
                None,
            )
        };
        child(w!("STATIC"), &HSTRING::from(text.as_str()), 0)?;
        child(w!("BUTTON"), &HSTRING::from("Stop"), STOP)?;
        let _ = SetWindowTextW(window, &HSTRING::from(text));
        WINDOW.store(window.0 as isize, SeqCst);
        place(window, 0, 0);
        // Without it the Operator's pointer would not wait for the person's.
        SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook), Some(module), 0)?;
        anyhow::ensure!(SetTimer(Some(window), 1, 1000, None) != 0, "no timer");
        let _ = UpdateWindow(window);
        anyhow::ensure!(
            IsWindowVisible(window).as_bool(),
            "the banner is not visible"
        );
        // Screen readers read it.
        NotifyWinEvent(
            EVENT_SYSTEM_ALERT,
            window,
            OBJID_WINDOW.0,
            CHILDID_SELF as i32,
        );
        shared().banner.store(shared().now(), SeqCst);
        shown.send(())?;
        let mut message = MSG::default();
        while GetMessageW(&mut message, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    Ok(())
}

/// Sizes the banner for its text and puts it at the top centre of the monitor at `x`, `y`.
unsafe fn place(window: HWND, x: i32, y: i32) {
    // First onto that monitor, whose scale then counts.
    let still = SWP_NOSIZE | SWP_NOACTIVATE;
    let _ = SetWindowPos(window, Some(HWND_TOPMOST), x, y, 0, 0, still);
    type GetDpi =
        unsafe extern "system" fn(HMONITOR, MONITOR_DPI_TYPE, *mut u32, *mut u32) -> HRESULT;
    let (mut dpi, mut same) = (96, 96);
    if let Ok(get) = function::<GetDpi>(w!("shcore.dll"), s!("GetDpiForMonitor")) {
        let on = MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST);
        let _ = get(on, MONITOR_DPI_TYPE(0), &mut dpi, &mut same);
    }
    let dpi = dpi.max(96) as i32;
    let scaled = |v: i32| v * dpi / 96;
    let font = CreateFontW(
        -scaled(16),
        0,
        0,
        0,
        FW_SEMIBOLD.0 as i32,
        0,
        0,
        0,
        DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS,
        CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY,
        0,
        w!("Segoe UI"),
    );
    let Ok(label) = GetDlgItem(Some(window), 0) else {
        return;
    };
    let Ok(button) = GetDlgItem(Some(window), STOP as i32) else {
        return;
    };
    let mut text = [0; 256];
    let length = GetWindowTextW(label, &mut text) as usize;
    let mut size = SIZE::default();
    let screen = GetDC(Some(window));
    let before = SelectObject(screen, font.into());
    let _ = GetTextExtentPoint32W(screen, &text[..length], &mut size);
    SelectObject(screen, before);
    ReleaseDC(Some(window), screen);
    let (edge, stop, high) = (scaled(12), scaled(80), scaled(44));
    let monitor = monitor(window);
    let most = monitor.right - monitor.left;
    let wide = (size.cx + stop + 3 * edge).min(most);
    for (child, x, width, height) in [
        (label, edge, wide - stop - 3 * edge, size.cy),
        (button, wide - stop - edge, stop, scaled(30)),
    ] {
        // For this thread's own children.
        let font = WPARAM(font.0 as usize);
        let old = SendMessageW(child, WM_GETFONT, None, None);
        SendMessageW(child, WM_SETFONT, Some(font), Some(LPARAM(1)));
        if child == button && old.0 != 0 {
            let _ = DeleteObject(HGDIOBJ(old.0 as _)); // Both had the one before.
        }
        let _ = MoveWindow(child, x, (high - height) / 2, width, height, true);
    }
    let _ = SetWindowPos(
        window,
        Some(HWND_TOPMOST),
        monitor.left + (most - wide) / 2,
        monitor.top,
        wide,
        high,
        SWP_NOACTIVATE | SWP_SHOWWINDOW,
    );
}

unsafe fn monitor(window: HWND) -> RECT {
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    let _ = GetMonitorInfoW(
        MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST),
        &mut info,
    );
    info.rcMonitor
}

unsafe extern "system" fn window_proc(window: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_COMMAND if wp.0 & 0xffff == STOP => end(exit::STOPPED),
        WM_HOTKEY => end(exit::STOPPED),
        WM_TIMER => {
            let shared = shared();
            shared.banner.store(shared.now(), SeqCst);
            let keep = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW;
            let back = SetWindowPos(window, Some(HWND_TOPMOST), 0, 0, 0, 0, keep);
            if back.is_err() || !IsWindowVisible(window).as_bool() || IsIconic(window).as_bool() {
                end(exit::NO_BANNER);
            } else if shared.since(&shared.operator) >= IDLE {
                end(exit::IDLE);
            }
        }
        GO_TO => place(window, wp.0 as i32, lp.0 as i32),
        // It moves by any part of it but the button.
        WM_NCHITTEST => return LRESULT(HTCAPTION as isize),
        // But not off the screen.
        WM_WINDOWPOSCHANGING => {
            let to = &mut *(lp.0 as *mut WINDOWPOS);
            if !to.flags.contains(SWP_NOMOVE) {
                let mut current = RECT::default();
                let _ = GetWindowRect(window, &mut current);
                let (wide, high) = if to.flags.contains(SWP_NOSIZE) {
                    (current.right - current.left, current.bottom - current.top)
                } else {
                    (to.cx, to.cy)
                };
                let wanted = RECT {
                    left: to.x,
                    top: to.y,
                    right: to.x + wide.max(1),
                    bottom: to.y + high.max(1),
                };
                let mut info = MONITORINFO {
                    cbSize: size_of::<MONITORINFO>() as u32,
                    ..Default::default()
                };
                let nearest = MonitorFromRect(&wanted, MONITOR_DEFAULTTONEAREST);
                if GetMonitorInfoW(nearest, &mut info).as_bool() {
                    let on = info.rcMonitor;
                    to.x = to.x.min(on.right - wide).max(on.left);
                    to.y = to.y.min(on.bottom - high).max(on.top);
                }
            }
        }
        // Nobody closes it, the person's other programs included.
        WM_CLOSE => {}
        WM_DESTROY => end(exit::NO_BANNER),
        _ => return DefWindowProcW(window, msg, wp, lp),
    }
    LRESULT(0)
}

/// Notes when the person moves the mouse. The Operator's movement is marked as injected.
unsafe extern "system" fn mouse_hook(code: i32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if code >= 0 && (*(lp.0 as *const MSLLHOOKSTRUCT)).flags & LLMHF_INJECTED == 0 {
        shared().person.store(shared().now().max(1), SeqCst);
    }
    CallNextHookEx(None, code, wp, lp)
}
