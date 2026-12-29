//! The box of a Prompt, shown by the real helper on the desktop that runs the tests.
#![cfg(windows)]

use std::path::Path;
use std::time::Duration;

use valencermm_agent::notices::{Notices, Person, System};
use valencermm_agent::remote_desktop::ToHelper;
use valencermm_agent::remote_desktop_windows::spawn;
use windows::core::BOOL;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::UI::WindowsAndMessaging::*;

unsafe extern "system" fn add(window: HWND, list: LPARAM) -> BOOL {
    (*(list.0 as *mut Vec<HWND>)).push(window);
    true.into()
}

/// The top-level windows, the one in front first.
fn windows_in_order() -> Vec<HWND> {
    let mut list = Vec::<HWND>::new();
    // SAFETY: `add` gets the list, which outlives the call.
    unsafe { EnumWindows(Some(add), LPARAM(&raw mut list as isize)) }.expect("the windows");
    list
}

/// A window's class and title.
fn names(window: HWND) -> (String, String) {
    let (mut class, mut title) = ([0; 64], [0; 64]);
    // SAFETY: the buffers' lengths go with them.
    let (class_length, title_length) = unsafe {
        (
            GetClassNameW(window, &mut class),
            GetWindowTextW(window, &mut title),
        )
    };
    let text = |b: &[u16], n: i32| String::from_utf16_lossy(&b[..n as usize]);
    (text(&class, class_length), text(&title, title_length))
}

fn process(window: HWND) -> u32 {
    let mut id = 0;
    // SAFETY: the out pointer is valid.
    unsafe { GetWindowThreadProcessId(window, Some(&mut id)) };
    id
}

fn visible(window: HWND) -> bool {
    // SAFETY: takes any handle.
    unsafe { IsWindowVisible(window) }.as_bool()
}

fn topmost(window: HWND) -> bool {
    // SAFETY: takes any handle.
    let style = unsafe { GetWindowLongPtrW(window, GWL_EXSTYLE) };
    style as u32 & WS_EX_TOPMOST.0 != 0
}

fn boxes() -> Vec<HWND> {
    let ours = ("#32770".to_owned(), "ValenceRMM".to_owned());
    let mut found = windows_in_order();
    found.retain(|&w| visible(w) && names(w) == ours);
    found
}

async fn wait_for_box(wanted: impl Fn(HWND) -> bool, what: &str) -> HWND {
    for _ in 0..100 {
        if let Some(found) = boxes().into_iter().find(|&w| wanted(w)) {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    print_order();
    panic!("{what} was not found");
}

fn print_order() {
    // SAFETY: takes nothing.
    let foreground = unsafe { GetForegroundWindow() };
    println!(
        "foreground: {:?} {:?} of process {}",
        foreground.0,
        names(foreground),
        process(foreground)
    );
    println!("visible windows, the one in front first:");
    for (i, w) in windows_in_order()
        .into_iter()
        .filter(|&w| visible(w))
        .enumerate()
    {
        println!(
            "  {i}: {:?} {:?} process {} topmost {}",
            w.0,
            names(w),
            process(w),
            topmost(w)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_box_is_in_front_of_an_open_notice() {
    let mut session = 0;
    // SAFETY: the out pointer is valid.
    unsafe { ProcessIdToSessionId(std::process::id(), &mut session) }.expect("a session");
    let person = Person {
        session: session.to_string(),
        user: "test".into(),
        desktop: true,
    };
    let before = boxes();
    System
        .notify(&[person], "A Notice that stays open.")
        .await
        .expect("the Notice is sent");
    let notice = wait_for_box(|w| !before.contains(&w), "the Notice").await;
    println!(
        "session {session}, Notice {:?} of process {}",
        notice.0,
        process(notice)
    );

    let helper = spawn(Path::new(env!("CARGO_BIN_EXE_valencermm-agent")), None).unwrap();
    let id = helper.process().id();
    let question = ToHelper::Prompt("Allow the test?".into());
    helper.to.send(question).await.unwrap();
    let prompt = wait_for_box(|w| process(w) == id, "the helper's box").await;
    println!("helper's box {:?} of process {id}", prompt.0);
    // Both have had the time to settle.
    tokio::time::sleep(Duration::from_secs(2)).await;

    print_order();
    let order = windows_in_order();
    let place = |window| order.iter().position(|&w| w == window);
    let (of_prompt, of_notice) = (place(prompt), place(notice));
    // SAFETY: takes nothing.
    let foreground = unsafe { GetForegroundWindow() } == prompt;
    println!(
        "box: visible {}, foreground {foreground}, topmost {}, place {of_prompt:?}; \
         Notice: visible {}, topmost {}, place {of_notice:?}",
        visible(prompt),
        topmost(prompt),
        visible(notice),
        topmost(notice)
    );
    let ours = ("#32770".to_owned(), "ValenceRMM".to_owned());
    assert_eq!(names(prompt), ours);
    assert!(visible(prompt), "the box is visible");
    assert!(visible(notice), "the Notice is still open");
    assert!(foreground || topmost(prompt), "foreground or topmost");
    assert!(
        of_prompt.expect("the box in the order") < of_notice.expect("the Notice in the order"),
        "the box comes before the Notice"
    );

    drop(helper);
    // SAFETY: posts what closing the Notice does; Windows may refuse.
    let closed = unsafe { PostMessageW(Some(notice), WM_CLOSE, WPARAM(0), LPARAM(0)) };
    println!("closing the Notice: {closed:?}");
}
