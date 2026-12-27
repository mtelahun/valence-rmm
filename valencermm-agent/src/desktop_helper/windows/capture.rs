//! Pictures of one monitor, with Desktop Duplication.

use std::cell::Cell;
use std::ffi::c_void;
use std::mem::{size_of, size_of_val};
use std::sync::atomic::Ordering::SeqCst;
use std::time::{Duration, Instant};

use anyhow::Context;
use valencermm_proto::agent::v1::remote_desktop_from_agent::{state::Pause, State};
use windows::core::{s, w, Interface, GUID, HRESULT};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE, D3D_DRIVER_TYPE_UNKNOWN};
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;

use super::{banner, desk, function, shared, AHEAD};
use crate::desktop_helper::rfb::{self, Area, Picture, Shape, ShapeKind, Turn};
use crate::remote_desktop::FromHelper;

/// At most 20 pictures a second.
const EVERY: Duration = Duration::from_millis(50);
/// How long the screen may be there but not be captured.
const GIVE_UP: Duration = Duration::from_secs(15);

type CreateFactory = unsafe extern "system" fn(*const GUID, *mut *mut c_void) -> HRESULT;

type CreateDevice = unsafe extern "system" fn(
    adapter: *mut c_void,
    kind: D3D_DRIVER_TYPE,
    software: HMODULE,
    flags: u32,
    levels: *const c_void,
    level_count: u32,
    sdk: u32,
    device: *mut Option<ID3D11Device>,
    level: *mut c_void,
    context: *mut Option<ID3D11DeviceContext>,
) -> HRESULT;

/// A monitor, and the adapter that draws it.
struct Monitor {
    adapter: IDXGIAdapter1,
    output: IDXGIOutput,
    place: RECT,
    turn: Turn,
}

impl Monitor {
    /// All of them, the primary one first.
    fn all() -> anyhow::Result<Vec<Self>> {
        let mut all = Vec::new();
        // SAFETY: COM calls on objects that live as long as they are used.
        unsafe {
            let create: CreateFactory = function(w!("dxgi.dll"), s!("CreateDXGIFactory1"))?;
            let mut factory = std::ptr::null_mut();
            create(&IDXGIFactory1::IID, &mut factory).ok()?;
            let factory = IDXGIFactory1::from_raw(factory);
            for a in 0.. {
                let Ok(adapter) = factory.EnumAdapters1(a) else {
                    break;
                };
                for o in 0.. {
                    let Ok(output) = adapter.EnumOutputs(o) else {
                        break;
                    };
                    let about = output.GetDesc()?;
                    if !about.AttachedToDesktop.as_bool() {
                        continue;
                    }
                    all.push(Self {
                        adapter: adapter.clone(),
                        output,
                        place: about.DesktopCoordinates,
                        turn: match about.Rotation {
                            DXGI_MODE_ROTATION_ROTATE90 => Turn::Quarter,
                            DXGI_MODE_ROTATION_ROTATE180 => Turn::Half,
                            DXGI_MODE_ROTATION_ROTATE270 => Turn::ThreeQuarters,
                            _ => Turn::None,
                        },
                    });
                }
            }
        }
        all.sort_by_key(|m| {
            (
                m.place.left != 0 || m.place.top != 0,
                m.place.left,
                m.place.top,
            )
        });
        Ok(all)
    }

    fn size(&self) -> (u32, u32) {
        let (w, h) = (
            self.place.right - self.place.left,
            self.place.bottom - self.place.top,
        );
        // RFB has 16 bits for each.
        (w.clamp(1, 0xffff) as u32, h.clamp(1, 0xffff) as u32)
    }
}

/// A monitor being captured.
struct Capture {
    context: ID3D11DeviceContext,
    copy: IDXGIOutputDuplication,
    /// The last picture, where this program can read it.
    readable: ID3D11Texture2D,
    /// Before the monitor's turn.
    width: u32,
    height: u32,
    turn: Turn,
    /// Whether `readable` has a picture yet.
    filled: Cell<bool>,
}

/// What changed since the last look.
#[derive(Default)]
struct Change {
    areas: Vec<Area>,
    pointer: Option<Vec<u8>>,
}

impl Capture {
    fn open(monitor: &Monitor) -> anyhow::Result<Self> {
        let (mut device, mut context, mut readable) = (None, None, None);
        // SAFETY: the out pointers are valid, and COM keeps what it returns alive.
        unsafe {
            let create: CreateDevice = function(w!("d3d11.dll"), s!("D3D11CreateDevice"))?;
            create(
                monitor.adapter.as_raw(),
                D3D_DRIVER_TYPE_UNKNOWN,
                HMODULE::default(),
                0,
                std::ptr::null(),
                0,
                D3D11_SDK_VERSION,
                &mut device,
                std::ptr::null_mut(),
                &mut context,
            )
            .ok()
            .context("Direct3D")?;
            let device = device.context("no device")?;
            let output: IDXGIOutput1 = monitor.output.cast()?;
            let copy = output.DuplicateOutput(&device).context("duplication")?;
            let mode = copy.GetDesc().ModeDesc;
            let texture = D3D11_TEXTURE2D_DESC {
                Width: mode.Width,
                Height: mode.Height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                ..Default::default()
            };
            device.CreateTexture2D(&texture, None, Some(&mut readable))?;
            Ok(Self {
                context: context.context("no context")?,
                copy,
                readable: readable.context("no texture")?,
                width: mode.Width,
                height: mode.Height,
                turn: monitor.turn,
                filled: Cell::new(false),
            })
        }
    }

    /// Waits a moment for a change. An error means that the capture is lost.
    fn next(&self) -> windows::core::Result<Change> {
        let (mut info, mut resource) = (DXGI_OUTDUPL_FRAME_INFO::default(), None);
        // SAFETY: both are valid; what was acquired is released below.
        match unsafe { self.copy.AcquireNextFrame(50, &mut info, &mut resource) } {
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(Change::default()),
            acquired => acquired?,
        }
        let change = self.changed(&info, resource.as_ref());
        // SAFETY: a picture is held.
        unsafe { self.copy.ReleaseFrame()? };
        change
    }

    fn changed(
        &self,
        info: &DXGI_OUTDUPL_FRAME_INFO,
        resource: Option<&IDXGIResource>,
    ) -> windows::core::Result<Change> {
        let mut change = Change::default();
        if info.PointerShapeBufferSize > 0 {
            change.pointer = self.pointer(info.PointerShapeBufferSize)?;
        }
        let Some(resource) = resource.filter(|_| info.LastPresentTime != 0) else {
            return Ok(change);
        };
        let to_monitor = |r: RECT| {
            let [left, top, right, bottom] =
                [r.left, r.top, r.right, r.bottom].map(|v| v.max(0) as u32);
            let area = Area {
                left,
                top,
                right,
                bottom,
            };
            self.turn.area(area, self.width, self.height)
        };
        if info.TotalMetadataBufferSize > 0 {
            // Both lists fit in this, whatever their split.
            let bytes = info.TotalMetadataBufferSize;
            let count = |size: usize| (bytes as usize).div_ceil(size);
            let mut moves =
                vec![DXGI_OUTDUPL_MOVE_RECT::default(); count(size_of::<DXGI_OUTDUPL_MOVE_RECT>())];
            let mut dirty = vec![RECT::default(); count(size_of::<RECT>())];
            let mut used = 0;
            // SAFETY: the sizes are those of the buffers.
            unsafe {
                self.copy.GetFrameMoveRects(
                    size_of_val(&moves[..]) as u32,
                    moves.as_mut_ptr(),
                    &mut used,
                )?;
                moves.truncate(used as usize / size_of::<DXGI_OUTDUPL_MOVE_RECT>());
                self.copy.GetFrameDirtyRects(
                    size_of_val(&dirty[..]) as u32,
                    dirty.as_mut_ptr(),
                    &mut used,
                )?;
                dirty.truncate(used as usize / size_of::<RECT>());
            }
            let moved = moves.iter().map(|m| m.DestinationRect);
            change.areas = moved.chain(dirty).map(to_monitor).collect();
        }
        if change.areas.is_empty() {
            // It says that there is a picture but not where it changed.
            change.areas = vec![to_monitor(RECT {
                left: 0,
                top: 0,
                right: self.width as i32,
                bottom: self.height as i32,
            })];
        }
        let texture: ID3D11Texture2D = resource.cast()?;
        // SAFETY: both textures have the same size and format.
        unsafe { self.context.CopyResource(&self.readable, &texture) };
        self.filled.set(true);
        Ok(change)
    }

    fn pointer(&self, size: u32) -> windows::core::Result<Option<Vec<u8>>> {
        let mut bytes = vec![0; size as usize];
        let (mut used, mut about) = (0, DXGI_OUTDUPL_POINTER_SHAPE_INFO::default());
        // SAFETY: the size is that of the buffer.
        unsafe {
            self.copy.GetFramePointerShape(
                size,
                bytes.as_mut_ptr().cast(),
                &mut used,
                &mut about,
            )?
        };
        let kind = match DXGI_OUTDUPL_POINTER_SHAPE_TYPE(about.Type as i32) {
            DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME => ShapeKind::Monochrome,
            DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR => ShapeKind::Colour,
            DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR => ShapeKind::MaskedColour,
            _ => return Ok(None),
        };
        Ok(rfb::pointer(&Shape {
            kind,
            width: about.Width,
            height: match kind {
                ShapeKind::Monochrome => about.Height / 2,
                _ => about.Height,
            },
            pitch: about.Pitch as usize,
            hot: (about.HotSpot.x.max(0) as u32, about.HotSpot.y.max(0) as u32),
            bytes: &bytes,
        }))
    }

    fn picture(&self) -> windows::core::Result<Picture> {
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        // SAFETY: while it is mapped, the texture has `RowPitch` bytes for each of its rows.
        unsafe {
            self.context
                .Map(&self.readable, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
            let pitch = mapped.RowPitch as usize;
            let rows =
                std::slice::from_raw_parts(mapped.pData.cast::<u8>(), pitch * self.height as usize);
            let picture = Picture::new(rows, pitch, self.width, self.height, self.turn);
            self.context.Unmap(&self.readable, 0);
            Ok(picture)
        }
    }
}

/// What the browser has been told.
#[derive(Default)]
struct Told {
    size: Option<(u32, u32)>,
    key_positions: bool,
    state: Option<State>,
}

/// Captures until it is no longer possible.
pub fn run() {
    let shared = shared();
    let mut told = Told::default();
    let mut capture: Option<(Capture, usize)> = None;
    let (mut changed, mut pointer) = (Vec::new(), None);
    let (mut monitors, mut looked, mut admin_window) = (0, None::<Instant>, false);
    let mut last = Instant::now();
    let mut captured = Instant::now();
    while !shared.ending.load(SeqCst) {
        let pause = desk::pause();
        // What is slower to find out, a few times a second.
        if looked.is_none_or(|l| l.elapsed() > Duration::from_millis(250)) {
            looked = Some(Instant::now());
            admin_window = pause == Pause::None && desk::admin_window();
        }
        let wanted = shared.viewer.lock().unwrap().monitor;
        let hidden = matches!(pause, Pause::Locked | Pause::SecureScreen);
        if hidden {
            capture = None;
            captured = Instant::now();
        }
        if capture.as_ref().is_some_and(|(_, shown)| *shown != wanted) {
            capture = None;
        }
        let mut shown = told.state.as_ref().map_or(0, |s| s.monitor as usize);
        if capture.is_none() && (!hidden || told.size.is_none()) {
            let all = Monitor::all().unwrap_or_default();
            monitors = all.len();
            // One that was unplugged, or never was.
            shown = if wanted < all.len() { wanted } else { 0 };
            if let Some(monitor) = all.get(shown) {
                desk::set_place(monitor.place);
                banner::go_to(monitor.place);
                if told.size.is_none() {
                    // The browser can open its page, also while the computer is locked.
                    let mut viewer = shared.viewer.lock().unwrap();
                    while !viewer.ready {
                        viewer = shared.changed.wait(viewer).unwrap();
                    }
                    drop(viewer);
                    let (w, h) = monitor.size();
                    shared.send(&FromHelper::Output(rfb::init(w as u16, h as u16)));
                    told.size = Some((w, h));
                }
                if !hidden {
                    if let Ok(opened) = Capture::open(monitor) {
                        capture = Some((opened, wanted));
                        let (w, h) = monitor.size();
                        changed = vec![Area::of(w, h)];
                    }
                }
            }
        }
        let state = State {
            monitors: monitors as u32,
            monitor: shown as u32,
            pause: pause.into(),
            admin_window,
        };
        if told.state != Some(state) {
            shared.send(&FromHelper::State(state));
            told.state = Some(state);
        }
        let Some((screen, _)) = &capture else {
            if captured.elapsed() > GIVE_UP {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        captured = Instant::now();
        match screen.next() {
            Ok(change) => {
                changed.extend(change.areas);
                changed = rfb::few(changed);
                pointer = change.pointer.or(pointer);
            }
            // Among others after a change of the screen's size.
            Err(_) => {
                capture = None;
                continue;
            }
        }
        if last.elapsed() < EVERY || !screen.filled.get() {
            continue;
        }
        let sent = send_picture(screen, &mut changed, &mut pointer, &mut told);
        match sent {
            Ok(true) => last = Instant::now(),
            Ok(false) => {}
            Err(_) => capture = None,
        }
    }
}

/// Sends what changed if the browser is ready for it.
fn send_picture(
    screen: &Capture,
    changed: &mut Vec<Area>,
    pointer: &mut Option<Vec<u8>>,
    told: &mut Told,
) -> anyhow::Result<bool> {
    let shared = shared();
    let (continuous, encodings, requested) = {
        let mut viewer = shared.viewer.lock().unwrap();
        if viewer.full {
            changed.clear();
            let size = told.size.unwrap_or_default();
            changed.push(Area::of(size.0, size.1));
        }
        let wants = viewer.requested || viewer.continuous && viewer.ahead < AHEAD;
        if !wants || changed.is_empty() && pointer.is_none() {
            return Ok(false);
        }
        viewer.full = false;
        let requested = std::mem::take(&mut viewer.requested);
        (viewer.continuous, viewer.encodings.clone(), requested)
    };
    let sent = send_changes(screen, changed, pointer, told, continuous, &encodings);
    if sent.is_err() {
        // It is still wanted; the next capture starts with all of the screen anyway.
        shared.viewer.lock().unwrap().requested |= requested;
    }
    sent.map(|()| true)
}

fn send_changes(
    screen: &Capture,
    changed: &mut Vec<Area>,
    pointer: &mut Option<Vec<u8>>,
    told: &mut Told,
    continuous: bool,
    encodings: &[i32],
) -> anyhow::Result<()> {
    let shared = shared();
    let knows = |encoding| encodings.contains(&encoding);
    anyhow::ensure!(knows(rfb::TIGHT), "a browser without Tight");
    let picture = screen.picture()?;
    let size = (picture.width, picture.height);
    let mut parts = Vec::new();
    if told.size != Some(size) {
        anyhow::ensure!(knows(rfb::DESKTOP_SIZE), "the screen's size changed");
        parts.push(rfb::size(size.0, size.1));
        *changed = vec![Area::of(size.0, size.1)];
    }
    if !told.key_positions && knows(rfb::KEY_POSITIONS) {
        parts.push(rfb::key_positions());
    }
    if let Some(shape) = pointer.take().filter(|_| knows(rfb::CURSOR)) {
        parts.push(shape);
    }
    let whole = Area::of(size.0, size.1);
    let tiles = rfb::tiles(std::mem::take(changed), whole);
    parts.extend(picture.encoded(&tiles)?);
    let mut out = rfb::update(&parts);
    if continuous {
        out.extend(rfb::FENCE_AFTER_PICTURE);
    }
    // The lock screen or a UAC prompt may have come since the picture was taken.
    if matches!(desk::pause(), Pause::Locked | Pause::SecureScreen) || shared.ending.load(SeqCst) {
        anyhow::bail!("not the person's desktop any more");
    }
    if continuous {
        shared.viewer.lock().unwrap().ahead += 1;
    }
    shared.send(&FromHelper::Output(out));
    told.size = Some(size);
    told.key_positions |= knows(rfb::KEY_POSITIONS);
    Ok(())
}
