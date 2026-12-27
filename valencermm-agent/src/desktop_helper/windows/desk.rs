//! What this program may see and do on the desktop, and doing it.

use std::mem::{size_of, size_of_val};
use std::sync::atomic::{AtomicI32, Ordering::SeqCst};

use valencermm_proto::agent::v1::remote_desktop_from_agent::state::Pause;
use windows::core::PWSTR;
use windows::Win32::Foundation::*;
use windows::Win32::Security::*;
use windows::Win32::System::RemoteDesktop::*;
use windows::Win32::System::StationsAndDesktops::*;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::Input::KeyboardAndMouse::*;
use windows::Win32::UI::WindowsAndMessaging::*;

use crate::desktop_helper::input::{Act, Button, Desk as DeskTrait, KeyFor};

/// Why the Operator can see or do nothing now.
pub fn pause() -> Pause {
    if locked() {
        Pause::Locked
    } else if !own_desktop() {
        Pause::SecureScreen
    } else if in_front(is_our_message) {
        Pause::OurMessage
    } else {
        Pause::None
    }
}

/// Windows 11 draws the lock screen on the ordinary desktop, so the desktop's name does not show
/// it. Locked when Windows does not say.
fn locked() -> bool {
    let (mut info, mut bytes) = (PWSTR::null(), 0);
    // SAFETY: on success `info` has a WTSINFOEXW until it is freed.
    unsafe {
        let asked = WTSQuerySessionInformationW(
            None,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut info,
            &mut bytes,
        );
        if asked.is_err() || info.is_null() {
            return true;
        }
        let known = bytes as usize >= size_of::<WTSINFOEXW>();
        let unlocked = known
            && (*info.0.cast::<WTSINFOEXW>())
                .Data
                .WTSInfoExLevel1
                .SessionFlags
                == WTS_SESSIONSTATE_UNLOCK as i32;
        WTSFreeMemory(info.0.cast());
        !unlocked
    }
}

/// Whether the desktop on screen is the person's: not a UAC prompt or Ctrl+Alt+Del.
fn own_desktop() -> bool {
    // SAFETY: the desktop is closed, and the name's size goes with it.
    unsafe {
        let Ok(desktop) = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS)
        else {
            return false;
        };
        let mut name = [0u16; 64];
        let named = GetUserObjectInformationW(
            HANDLE(desktop.0),
            UOI_NAME,
            Some(name.as_mut_ptr().cast()),
            size_of_val(&name) as u32,
            None,
        );
        let _ = CloseDesktop(desktop);
        let name = String::from_utf16_lossy(&name);
        named.is_ok() && name.trim_end_matches('\0').eq_ignore_ascii_case("default")
    }
}

fn in_front(is: fn(HWND) -> bool) -> bool {
    // SAFETY: takes nothing.
    let window = unsafe { GetForegroundWindow() };
    !window.is_invalid() && is(window)
}

/// Whether a window is one of the service's notices or Prompts. Windows shows those itself, so
/// only the kind of window and the title tell; another program that uses both only keeps the
/// Operator out.
fn is_our_message(window: HWND) -> bool {
    let (mut class, mut title) = ([0; 32], [0; 32]);
    // SAFETY: the buffers' lengths go with them.
    let (class_length, title_length) = unsafe {
        (
            GetClassNameW(window, &mut class),
            GetWindowTextW(window, &mut title),
        )
    };
    let text = |b: &[u16], n: i32| String::from_utf16_lossy(&b[..n as usize]);
    text(&class, class_length) == "#32770" && text(&title, title_length) == "ValenceRMM"
}

/// Whether the window in front has more rights than this program, so that Windows drops the
/// Operator's input without a word.
pub fn admin_window() -> bool {
    in_front(|window| {
        let mut process = 0;
        // SAFETY: both handles are closed.
        unsafe {
            GetWindowThreadProcessId(window, Some(&mut process));
            let process = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process) {
                Ok(process) => process,
                // Another account's, which has more rights or is as good as out of reach.
                Err(e) => return e.code() == ERROR_ACCESS_DENIED.to_hresult(),
            };
            let theirs = rights(process);
            let _ = CloseHandle(process);
            match (theirs, rights(GetCurrentProcess())) {
                (Ok(theirs), Ok(ours)) => theirs > ours,
                (Err(e), _) => e.code() == ERROR_ACCESS_DENIED.to_hresult(),
                _ => false,
            }
        }
    })
}

/// A process's integrity level.
///
/// # Safety
/// `process` must be open.
unsafe fn rights(process: HANDLE) -> windows::core::Result<u32> {
    let mut token = HANDLE::default();
    OpenProcessToken(process, TOKEN_QUERY, &mut token)?;
    // Aligned for the label, which its SID follows.
    let mut label = [0u64; 16];
    let mut length = 0;
    let read = GetTokenInformation(
        token,
        TokenIntegrityLevel,
        Some(label.as_mut_ptr().cast()),
        size_of_val(&label) as u32,
        &mut length,
    );
    let _ = CloseHandle(token);
    read?;
    let sid = (*label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
    let last = u32::from(*GetSidSubAuthorityCount(sid)) - 1;
    Ok(*GetSidSubAuthority(sid, last))
}

/// The monitor shown: its place on the whole desktop, and its size.
static PLACE: [AtomicI32; 4] = [const { AtomicI32::new(0) }; 4];

pub fn set_place(place: RECT) {
    let size = [place.right - place.left, place.bottom - place.top];
    for (to, v) in PLACE.iter().zip([place.left, place.top, size[0], size[1]]) {
        to.store(v, SeqCst);
    }
}

/// From the monitor shown to the whole desktop.
fn on_desktop(x: u16, y: u16) -> POINT {
    let [left, top, width, height] = [0, 1, 2, 3].map(|i| PLACE[i].load(SeqCst));
    POINT {
        x: left + i32::from(x).min((width - 1).max(0)),
        y: top + i32::from(y).min((height - 1).max(0)),
    }
}

#[derive(Default)]
pub struct Desk {
    /// What could not be let go because another desktop, such as a UAC prompt's, was on screen.
    // shortcut: with an administrator's window in front Windows drops input without saying so, so
    // a key let go there stays down until it is pressed again. The Operator sees `admin_window`.
    missed: Vec<Act>,
}

impl Desk {
    /// Lets go of what was missed. For when the person's own desktop is back.
    pub fn catch_up(&mut self) {
        std::mem::take(&mut self.missed)
            .into_iter()
            .for_each(|a| self.act(a));
    }

    /// Whether the pointer would be on one of our messages, in front or not.
    pub fn on_our_message(&self, x: u16, y: u16) -> bool {
        // SAFETY: takes a plain point.
        let window = unsafe { GetAncestor(WindowFromPoint(on_desktop(x, y)), GA_ROOT) };
        !window.is_invalid() && is_our_message(window)
    }
}

fn mouse(dx: i32, dy: i32, data: i32, flags: MOUSE_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: data as u32,
                dwFlags: flags,
                ..Default::default()
            },
        },
    }
}

fn key(code: u16, flags: KEYBD_EVENT_FLAGS, down: bool) -> INPUT {
    let up = if down {
        KEYBD_EVENT_FLAGS(0)
    } else {
        KEYEVENTF_KEYUP
    };
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wScan: code,
                dwFlags: flags | up,
                ..Default::default()
            },
        },
    }
}

impl DeskTrait for Desk {
    fn act(&mut self, act: Act) {
        let input = match act {
            Act::Key {
                scan,
                extended,
                down,
            } => {
                let extended = if extended {
                    KEYEVENTF_EXTENDEDKEY
                } else {
                    KEYBD_EVENT_FLAGS(0)
                };
                key(scan.into(), KEYEVENTF_SCANCODE | extended, down)
            }
            Act::Text { unit, down } => key(unit, KEYEVENTF_UNICODE, down),
            Act::Move { x, y } => {
                let at = on_desktop(x, y);
                // SAFETY: takes a constant.
                let metric = |m| unsafe { GetSystemMetrics(m) };
                // To the middle of the pixel, in parts of 65536 of the whole desktop.
                let part = |v: i32, origin: i32, size: i32| {
                    let size = i64::from(size.max(1));
                    ((i64::from(v - origin) * 65536 + 32768) / size) as i32
                };
                let flags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE;
                mouse(
                    part(at.x, metric(SM_XVIRTUALSCREEN), metric(SM_CXVIRTUALSCREEN)),
                    part(at.y, metric(SM_YVIRTUALSCREEN), metric(SM_CYVIRTUALSCREEN)),
                    0,
                    flags,
                )
            }
            Act::Button { button, down } => {
                let flags = match (button, down) {
                    (Button::Left, true) => MOUSEEVENTF_LEFTDOWN,
                    (Button::Left, false) => MOUSEEVENTF_LEFTUP,
                    (Button::Middle, true) => MOUSEEVENTF_MIDDLEDOWN,
                    (Button::Middle, false) => MOUSEEVENTF_MIDDLEUP,
                    (Button::Right, true) => MOUSEEVENTF_RIGHTDOWN,
                    (Button::Right, false) => MOUSEEVENTF_RIGHTUP,
                };
                mouse(0, 0, 0, flags)
            }
            Act::Wheel { horizontal, steps } => {
                let flags = if horizontal {
                    MOUSEEVENTF_HWHEEL
                } else {
                    MOUSEEVENTF_WHEEL
                };
                mouse(0, 0, steps * WHEEL_DELTA as i32, flags)
            }
        };
        // SAFETY: the size is that of the one input.
        let sent = unsafe { SendInput(&[input], size_of::<INPUT>() as i32) };
        let release = matches!(
            act,
            Act::Key { down: false, .. }
                | Act::Text { down: false, .. }
                | Act::Button { down: false, .. }
        );
        if sent == 0 && release {
            self.missed.push(act);
        }
    }

    fn key_for(&self, c: char) -> Option<KeyFor> {
        let unit = u16::try_from(u32::from(c)).ok()?;
        // SAFETY: these take and return plain values.
        unsafe {
            // Caps Lock would turn a letter around.
            if GetKeyState(VK_CAPITAL.0.into()) & 1 != 0 {
                return None;
            }
            let layout = GetKeyboardLayout(GetWindowThreadProcessId(GetForegroundWindow(), None));
            let found = VkKeyScanExW(unit, layout);
            if found == -1 {
                return None;
            }
            let [key, with] = found.to_le_bytes();
            // A key that waits for the next one, such as ^ on a French keyboard.
            if MapVirtualKeyExW(key.into(), MAPVK_VK_TO_CHAR, Some(layout)) >> 31 != 0 {
                return None;
            }
            let scan = MapVirtualKeyExW(key.into(), MAPVK_VK_TO_VSC_EX, Some(layout));
            let scan = u8::try_from(scan).ok().filter(|s| *s != 0)?;
            Some(KeyFor { scan, with })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::core::w;

    #[test]
    fn a_message_of_ours_is_recognized() {
        use windows::Win32::System::RemoteDesktop::WTSSendMessageW;
        let title: Vec<u16> = "ValenceRMM".encode_utf16().collect();
        let mut answer = MESSAGEBOX_RESULT(0);
        // As the service sends its notices.
        // SAFETY: the lengths are the strings' sizes in bytes.
        let sent = unsafe {
            let session = WTSGetActiveConsoleSessionId();
            let text = windows::core::PCWSTR(title.as_ptr());
            let bytes = size_of_val(&title[..]) as u32;
            let style = MB_ICONINFORMATION | MB_SETFOREGROUND;
            WTSSendMessageW(
                None,
                session,
                text,
                bytes,
                text,
                bytes,
                style,
                5,
                &mut answer,
                false,
            )
        };
        if let Err(e) = sent {
            eprintln!("cannot send a message here: {e}");
            return;
        }
        for _ in 0..40 {
            // SAFETY: both strings end in NUL.
            if let Ok(found) = unsafe { FindWindowW(w!("#32770"), w!("ValenceRMM")) } {
                assert!(is_our_message(found));
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("the message was not found");
    }

    #[test]
    fn letters_have_keys() {
        // Whatever the layout, one of the two needs Shift, or Caps Lock is on.
        let keys = ['a', 'A'].map(|c| Desk::default().key_for(c));
        if let [Some(small), Some(capital)] = keys {
            assert_eq!(small.scan, capital.scan);
            assert_eq!([small.with, capital.with], [0, 1]);
        }
    }
}
