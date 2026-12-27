//! The real helper of a Console Takeover, on the desktop that runs the tests.
#![cfg(windows)]

use std::path::Path;
use std::time::{Duration, Instant};

use tokio::time::timeout;
use valencermm_agent::desktop_helper::rfb;
use valencermm_agent::remote_desktop::{exit, FromHelper, Helper, ToHelper};
use valencermm_agent::remote_desktop_windows::{spawn, Running};
use valencermm_proto::agent::v1::remote_desktop_from_agent::{state::Pause, State};
use windows::core::w;
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_SHIFT};
use windows::Win32::UI::WindowsAndMessaging::*;

const LONG: Duration = Duration::from_secs(30);

fn start() -> Helper<Running> {
    spawn(Path::new(env!("CARGO_BIN_EXE_valencermm-agent")), None).unwrap()
}

async fn next(helper: &mut Helper<Running>) -> Option<FromHelper> {
    timeout(LONG, helper.from.recv()).await.expect("in time")
}

/// Collects RFB until there are `length` bytes, and the states meanwhile.
async fn read(
    helper: &mut Helper<Running>,
    bytes: &mut Vec<u8>,
    states: &mut Vec<State>,
    length: usize,
) {
    while bytes.len() < length {
        match next(helper).await.expect("it still runs") {
            FromHelper::Output(more) => bytes.extend(more),
            FromHelper::State(state) => states.push(state),
            FromHelper::Alive | FromHelper::Shown => {}
        }
    }
}

async fn send(helper: &Helper<Running>, bytes: &[u8]) {
    let input = ToHelper::Input(bytes.to_vec());
    helper.to.send(input).await.unwrap();
}

async fn shift_becomes(down: bool) -> bool {
    for _ in 0..50 {
        // SAFETY: takes a plain value.
        if (unsafe { GetAsyncKeyState(VK_SHIFT.0.into()) } < 0) == down {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn shows_captures_and_stops() {
    let mut helper = start();
    let name = ToHelper::Name("ada".into());
    helper.to.send(name).await.unwrap();
    assert!(matches!(next(&mut helper).await, Some(FromHelper::Shown)));
    // SAFETY: strings that end in NUL.
    let banner = unsafe { FindWindowW(w!("ValenceRMMBanner"), None) }.expect("a banner");
    let mut title = [0; 200];
    // SAFETY: the window belongs to another process, and the buffer's length goes with it.
    let (length, visible) =
        unsafe { (GetWindowTextW(banner, &mut title), IsWindowVisible(banner)) };
    let title = String::from_utf16_lossy(&title[..length as usize]);
    assert!(
        title.starts_with("ada can see and control this screen"),
        "{title}"
    );
    assert!(visible.as_bool());

    let (mut bytes, mut states) = (Vec::new(), Vec::new());
    send(&helper, &[rfb::VERSION, &[1, 1]].concat()).await;
    // Version, security, result; then the size, the format and the name.
    read(&mut helper, &mut bytes, &mut states, 12 + 2 + 4 + 24 + 10).await;
    assert_eq!(&bytes[..12], rfb::VERSION);
    let size = [bytes[18], bytes[19], bytes[20], bytes[21]];
    let mut encodings = vec![2, 0, 0, 3];
    for e in [rfb::TIGHT, rfb::CURSOR, rfb::DESKTOP_SIZE] {
        encodings.extend(e.to_be_bytes());
    }
    let request = [3, 0, 0, 0, 0, 0, size[0], size[1], size[2], size[3]];
    let before = Instant::now();
    send(&helper, &[&encodings[..], &request].concat()).await;
    bytes.clear();
    read(&mut helper, &mut bytes, &mut states, 1000).await;
    println!(
        "size {size:?}, first picture after {:?}, {states:?}",
        before.elapsed()
    );
    assert_eq!(bytes[..2], [0, 0], "an update");
    assert!(states
        .last()
        .is_some_and(|s| s.monitors > 0 && s.pause() == Pause::None));

    // The person presses Stop, while the Operator holds a key.
    send(&helper, &[255, 0, 0, 1, 0, 0, 0xff, 0xe1, 0, 0, 0, 0x2a]).await;
    assert!(shift_becomes(true).await, "Shift is down");
    // SAFETY: posts what a click on the button does.
    unsafe { PostMessageW(Some(banner), WM_COMMAND, WPARAM(1), LPARAM(0)) }.unwrap();
    while next(&mut helper).await.is_some() {}
    assert_eq!(helper.end().await, Some(exit::STOPPED));
    assert!(shift_becomes(false).await, "Shift is up again");
    // SAFETY: as above.
    assert!(unsafe { FindWindowW(w!("ValenceRMMBanner"), None) }.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn ends_with_the_service() {
    let helper = start();
    // It waits for the name; closing its input is all that the service does.
    let began = Instant::now();
    assert!(helper.end().await.is_some());
    assert!(began.elapsed() < Duration::from_secs(2));
}
