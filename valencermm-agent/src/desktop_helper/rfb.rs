//! The small part of RFB 3.8 that a takeover needs: https://github.com/rfbproto/rfbproto.
//! Reads what the Operator's browser sends, and builds what it shows. The mutual TLS, the ticket
//! and the sign-in have decided access already, so there is no RFB password.

pub const TIGHT: i32 = 7;
pub const CURSOR: i32 = -239;
pub const DESKTOP_SIZE: i32 = -223;
/// Lets the browser send the position of each key.
pub const KEY_POSITIONS: i32 = -258;
pub const FENCE: i32 = -312;
pub const CONTINUOUS_UPDATES: i32 = -313;

pub const VERSION: &[u8] = b"RFB 003.008\n";
/// Tells the browser that it can be sent pictures it didn't ask for.
pub const OFFER_CONTINUOUS: [u8; 1] = [150];
/// The browser answers this once it has handled what came before.
pub const FENCE_AFTER_PICTURE: [u8; 10] = [248, 0, 0, 0, 0x80, 0, 0, 1, 1, 0];

const MAX_ENCODINGS: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// To send back as it is.
    Reply(&'static [u8]),
    /// The browser waits for `init`.
    Ready,
    Encodings(Vec<i32>),
    Request {
        full: bool,
    },
    Key {
        keysym: u32,
        /// 0 if the browser sent none.
        code: u32,
        down: bool,
    },
    Pointer {
        buttons: u8,
        x: u16,
        y: u16,
    },
    Continuous(bool),
    /// The answer to a FENCE_AFTER_PICTURE.
    PictureHandled,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Version,
    Security,
    Shared,
    Open,
}

/// Takes the browser's bytes in pieces of any size. Keeps at most one unfinished message.
pub struct Parser {
    stage: Stage,
    waiting: Vec<u8>,
    /// How much of the browser's clipboard, which is ignored, is still to come.
    skip: u64,
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

impl Default for Parser {
    fn default() -> Self {
        Self {
            stage: Stage::Version,
            waiting: Vec::new(),
            skip: 0,
        }
    }
}

impl Parser {
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Event>, &'static str> {
        self.waiting.extend_from_slice(bytes);
        let mut events = Vec::new();
        let mut at = 0;
        loop {
            let rest = &self.waiting[at..];
            if self.skip > 0 {
                let skipped = self.skip.min(rest.len() as u64);
                self.skip -= skipped;
                at += skipped as usize;
                if self.skip > 0 {
                    break;
                }
                continue;
            }
            let Some((used, event)) = self.next(at)? else {
                break;
            };
            at += used;
            events.extend(event);
        }
        self.waiting.drain(..at);
        Ok(events)
    }

    /// The length of the message at `at` and what it says; `None` while it is incomplete.
    #[allow(clippy::type_complexity)]
    fn next(&mut self, at: usize) -> Result<Option<(usize, Option<Event>)>, &'static str> {
        let b = &self.waiting[at..];
        let has = |n: usize| b.len() >= n;
        let (used, event) = match self.stage {
            Stage::Version if has(12) => {
                if &b[..12] != VERSION {
                    return Err("not RFB 3.8");
                }
                self.stage = Stage::Security;
                // One kind of security: none.
                (12, Some(Event::Reply(&[1, 1])))
            }
            Stage::Security if has(1) => {
                if b[0] != 1 {
                    return Err("an unknown kind of security");
                }
                self.stage = Stage::Shared;
                (1, Some(Event::Reply(&[0; 4])))
            }
            Stage::Shared if has(1) => {
                self.stage = Stage::Open;
                (1, Some(Event::Ready))
            }
            Stage::Open if has(1) => match b[0] {
                // The pixel format, which none of our encodings use.
                0 if has(20) => (20, None),
                2 if has(4) => {
                    let count = usize::from(be16(&b[2..]));
                    if count > MAX_ENCODINGS {
                        return Err("too many encodings");
                    }
                    let length = 4 + count * 4;
                    if !has(length) {
                        return Ok(None);
                    }
                    let encodings = b[4..length].chunks(4).map(|e| be32(e) as i32).collect();
                    (length, Some(Event::Encodings(encodings)))
                }
                3 if has(10) => (10, Some(Event::Request { full: b[1] == 0 })),
                4 if has(8) => {
                    let event = Event::Key {
                        keysym: be32(&b[4..]),
                        code: 0,
                        down: b[1] != 0,
                    };
                    (8, Some(event))
                }
                5 if has(6) => {
                    let event = Event::Pointer {
                        buttons: b[1],
                        x: be16(&b[2..]),
                        y: be16(&b[4..]),
                    };
                    (6, Some(event))
                }
                6 if has(8) => {
                    // Negative in the newer form.
                    self.skip = (be32(&b[4..]) as i32).unsigned_abs().into();
                    (8, None)
                }
                150 if has(10) => (10, Some(Event::Continuous(b[1] != 0))),
                248 if has(9) => {
                    let length = 9 + usize::from(b[8]);
                    if !has(length) {
                        return Ok(None);
                    }
                    // Not a question of the browser's own.
                    let answer = b[4] & 0x80 == 0 && b[9..length] == [0];
                    (length, answer.then_some(Event::PictureHandled))
                }
                255 if has(12) => {
                    if b[1] != 0 {
                        return Err("an unknown QEMU message");
                    }
                    let event = Event::Key {
                        keysym: be32(&b[4..]),
                        code: be32(&b[8..]),
                        down: be16(&b[2..]) != 0,
                    };
                    (12, Some(event))
                }
                0 | 2..=6 | 150 | 248 | 255 => return Ok(None),
                _ => return Err("an unknown message"),
            },
            _ => return Ok(None),
        };
        Ok(Some((used, event)))
    }
}

/// The first message after the handshake.
pub fn init(width: u16, height: u16) -> Vec<u8> {
    const NAME: &[u8] = b"ValenceRMM";
    let mut out = [width.to_be_bytes(), height.to_be_bytes()].concat();
    // 32 bits a pixel, 24 of them colour, little-endian BGRX.
    out.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    out.extend((NAME.len() as u32).to_be_bytes());
    out.extend(NAME);
    out
}

/// A part of the screen; `right` and `bottom` are just outside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Area {
    pub left: u32,
    pub top: u32,
    pub right: u32,
    pub bottom: u32,
}

impl Area {
    pub fn of(width: u32, height: u32) -> Self {
        Self {
            left: 0,
            top: 0,
            right: width,
            bottom: height,
        }
    }

    fn joined(self, b: Self) -> Self {
        Self {
            left: self.left.min(b.left),
            top: self.top.min(b.top),
            right: self.right.max(b.right),
            bottom: self.bottom.max(b.bottom),
        }
    }

    fn overlaps(self, b: Self) -> bool {
        self.left < b.right && b.left < self.right && self.top < b.bottom && b.top < self.bottom
    }

    fn header(self, encoding: i32) -> Vec<u8> {
        let mut out = Vec::with_capacity(12);
        let size = [self.right - self.left, self.bottom - self.top];
        for v in [self.left, self.top, size[0], size[1]] {
            out.extend((v as u16).to_be_bytes());
        }
        out.extend(encoding.to_be_bytes());
        out
    }
}

/// The largest piece encoded at once: small enough that blank ones are common.
const TILE: (u32, u32) = (320, 128);

/// One area around them all if there are many: they cost more than that one, and a browser that
/// takes no pictures must not make them pile up.
pub fn few(areas: Vec<Area>) -> Vec<Area> {
    if areas.len() <= 24 {
        return areas;
    }
    areas.into_iter().reduce(Area::joined).into_iter().collect()
}

/// Joins the areas that overlap, then cuts them into tiles within `whole`.
pub fn tiles(areas: Vec<Area>, whole: Area) -> Vec<Area> {
    let mut areas = few(areas);
    let mut apart: Vec<Area> = Vec::new();
    while let Some(mut a) = areas.pop() {
        while let Some(at) = apart.iter().position(|b| a.overlaps(*b)) {
            a = a.joined(apart.swap_remove(at));
        }
        apart.push(a);
    }
    let mut tiles = Vec::new();
    for a in apart {
        for top in (a.top..a.bottom.min(whole.bottom)).step_by(TILE.1 as usize) {
            for left in (a.left..a.right.min(whole.right)).step_by(TILE.0 as usize) {
                tiles.push(Area {
                    left,
                    top,
                    right: (left + TILE.0).min(a.right).min(whole.right),
                    bottom: (top + TILE.1).min(a.bottom).min(whole.bottom),
                });
            }
        }
    }
    tiles
}

/// One picture of the monitor: BGRX, no gaps between the rows.
pub struct Picture {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// How a monitor is turned. Windows hands out its picture unturned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    None,
    Quarter,
    Half,
    ThreeQuarters,
}

impl Turn {
    /// Where an area of an unturned picture of this size is on the monitor.
    pub fn area(self, a: Area, width: u32, height: u32) -> Area {
        // Dirty areas come from the system, but a wrong one must not wrap around.
        let from = |size: u32, v: u32| size.saturating_sub(v);
        let (left, top, right, bottom) = match self {
            Self::None => (a.left, a.top, a.right, a.bottom),
            Self::Quarter => (from(height, a.bottom), a.left, from(height, a.top), a.right),
            Self::Half => (
                from(width, a.right),
                from(height, a.bottom),
                from(width, a.left),
                from(height, a.top),
            ),
            Self::ThreeQuarters => (a.top, from(width, a.right), a.bottom, from(width, a.left)),
        };
        Area {
            left,
            top,
            right,
            bottom,
        }
    }
}

impl Picture {
    /// From rows of BGRX that are `pitch` bytes apart.
    pub fn new(rows: &[u8], pitch: usize, width: u32, height: u32, turn: Turn) -> Self {
        let (w, h) = (width as usize, height as usize);
        let row = |y: usize| &rows[y * pitch..][..w * 4];
        if turn == Turn::None {
            let mut pixels = Vec::with_capacity(w * h * 4);
            (0..h).for_each(|y| pixels.extend_from_slice(row(y)));
            return Self {
                width,
                height,
                pixels,
            };
        }
        let (width, height) = match turn {
            Turn::Half => (width, height),
            _ => (height, width),
        };
        let mut pixels = vec![0; w * h * 4];
        for y in 0..h {
            for (x, pixel) in row(y).as_chunks::<4>().0.iter().enumerate() {
                let (to_x, to_y) = match turn {
                    Turn::Quarter => (h - 1 - y, x),
                    Turn::ThreeQuarters => (y, w - 1 - x),
                    Turn::Half | Turn::None => (w - 1 - x, h - 1 - y),
                };
                let at = (to_y * width as usize + to_x) * 4;
                pixels[at..at + 4].copy_from_slice(pixel);
            }
        }
        Self {
            width,
            height,
            pixels,
        }
    }

    fn tile(&self, a: Area) -> anyhow::Result<Vec<u8>> {
        let (w, h) = ((a.right - a.left) as usize, (a.bottom - a.top) as usize);
        let mut pixels = Vec::with_capacity(w * h * 4);
        for y in a.top as usize..a.bottom as usize {
            let from = (y * self.width as usize + a.left as usize) * 4;
            pixels.extend_from_slice(&self.pixels[from..from + w * 4]);
        }
        let mut out = a.header(TIGHT);
        let blank = [pixels[0], pixels[1], pixels[2]];
        if pixels.as_chunks::<4>().0.iter().all(|p| p[..3] == blank) {
            out.extend([0x80, blank[2], blank[1], blank[0]]);
            return Ok(out);
        }
        let mut jpeg = Vec::new();
        let mut encoder = jpeg_encoder::Encoder::new(&mut jpeg, 80);
        // Text gets coloured edges with less.
        encoder.set_sampling_factor(jpeg_encoder::SamplingFactor::F_1_1);
        encoder.encode(&pixels, w as u16, h as u16, jpeg_encoder::ColorType::Bgra)?;
        out.push(0x90);
        let n = jpeg.len();
        match n {
            0..=0x7f => out.push(n as u8),
            0x80..=0x3fff => out.extend([n as u8 | 0x80, (n >> 7) as u8]),
            _ => out.extend([n as u8 | 0x80, (n >> 7) as u8 | 0x80, (n >> 14) as u8]),
        }
        out.extend(jpeg);
        Ok(out)
    }

    /// Each tile ready to send, encoded on two threads.
    pub fn encoded(&self, tiles: &[Area]) -> anyhow::Result<Vec<Vec<u8>>> {
        let encode = |part: &[Area]| part.iter().map(|a| self.tile(*a)).collect();
        let (one, two) = tiles.split_at(tiles.len() / 2);
        let (one, two): (anyhow::Result<Vec<_>>, anyhow::Result<Vec<_>>) =
            std::thread::scope(|s| {
                let other = s.spawn(|| encode(one));
                let two = encode(two);
                (other.join().expect("no panic"), two)
            });
        let mut all = one?;
        all.extend(two?);
        Ok(all)
    }
}

/// One update from its parts: `encoded` tiles, `pointer`, `size` and `key_positions`.
pub fn update(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0, 0];
    out.extend((parts.len() as u16).to_be_bytes());
    parts.iter().for_each(|p| out.extend(p));
    out
}

pub fn size(width: u32, height: u32) -> Vec<u8> {
    Area::of(width, height).header(DESKTOP_SIZE)
}

pub fn key_positions() -> Vec<u8> {
    Area::of(0, 0).header(KEY_POSITIONS)
}

/// The kinds of pointer shape Windows has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShapeKind {
    /// Two bitmaps, one above the other.
    Monochrome,
    /// BGRA.
    Colour,
    /// BGR, and whether to combine it with the screen.
    MaskedColour,
}

pub struct Shape<'a> {
    pub kind: ShapeKind,
    pub width: u32,
    /// Of the pointer: half the bitmap's for a monochrome one.
    pub height: u32,
    pub pitch: usize,
    pub hot: (u32, u32),
    pub bytes: &'a [u8],
}

/// The pointer's shape. What would invert the screen, such as a text cursor, becomes black.
/// `None` for one that makes no sense.
pub fn pointer(shape: &Shape) -> Option<Vec<u8>> {
    let (w, h) = (shape.width as usize, shape.height as usize);
    if w > 512 || h > 512 {
        return None;
    }
    let mut pixels = Vec::with_capacity(w * h * 4);
    let mut mask = vec![0u8; w.div_ceil(8) * h];
    for y in 0..h {
        for x in 0..w {
            let byte = |at: usize| shape.bytes.get(at).copied();
            let (colour, shown) = match shape.kind {
                ShapeKind::Monochrome => {
                    let bit = |row: usize| {
                        Some(byte(row * shape.pitch + x / 8)? & (0x80 >> (x % 8)) != 0)
                    };
                    match (bit(y)?, bit(y + h)?) {
                        (false, white) => ([if white { 255 } else { 0 }; 3], true),
                        (true, inverts) => ([0; 3], inverts),
                    }
                }
                ShapeKind::Colour | ShapeKind::MaskedColour => {
                    let at = y * shape.pitch + x * 4;
                    let colour = [byte(at)?, byte(at + 1)?, byte(at + 2)?];
                    let alpha = byte(at + 3)?;
                    match shape.kind {
                        ShapeKind::Colour => (colour, alpha >= 128),
                        _ if alpha == 0 => (colour, true),
                        _ => ([0; 3], colour != [0; 3]),
                    }
                }
            };
            pixels.extend([colour[0], colour[1], colour[2], 0]);
            if shown {
                mask[y * w.div_ceil(8) + x / 8] |= 0x80 >> (x % 8);
            }
        }
    }
    // Its place is the hot spot.
    let mut out = Area {
        left: shape.hot.0,
        top: shape.hot.1,
        right: shape.hot.0.checked_add(shape.width)?,
        bottom: shape.hot.1.checked_add(shape.height)?,
    }
    .header(CURSOR);
    out.extend(pixels);
    out.extend(mask);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opened() -> Parser {
        let mut p = Parser::default();
        let hello = [VERSION, &[1, 1]].concat();
        let expected = [Event::Reply(&[1, 1]), Event::Reply(&[0; 4]), Event::Ready];
        assert_eq!(p.push(&hello).unwrap(), expected);
        p
    }

    #[test]
    fn messages_are_read_in_pieces_of_any_size() {
        let messages: &[(&[u8], Option<Event>)] = &[
            (&[0; 20], None),
            (
                &[2, 0, 0, 2, 0, 0, 0, 7, 0xff, 0xff, 0xff, 0x11],
                Some(Event::Encodings(vec![TIGHT, CURSOR])),
            ),
            (
                &[3, 1, 0, 0, 0, 0, 1, 0, 1, 0],
                Some(Event::Request { full: false }),
            ),
            (
                &[4, 1, 0, 0, 0, 0, 0, 0x61],
                Some(Event::Key {
                    keysym: 0x61,
                    code: 0,
                    down: true,
                }),
            ),
            (
                &[5, 1, 1, 2, 0, 3],
                Some(Event::Pointer {
                    buttons: 1,
                    x: 258,
                    y: 3,
                }),
            ),
            // The clipboard, in both forms, with what looks like a key inside.
            (&[6, 0, 0, 0, 0, 0, 0, 3, 4, 1, 0], None),
            (&[6, 0, 0, 0, 0xff, 0xff, 0xff, 0xfe, 4, 1], None),
            (
                &[150, 1, 0, 0, 0, 0, 0, 1, 0, 1],
                Some(Event::Continuous(true)),
            ),
            (
                &[248, 0, 0, 0, 0, 0, 0, 1, 1, 0],
                Some(Event::PictureHandled),
            ),
            (&[248, 0, 0, 0, 0x80, 0, 0, 1, 1, 0], None),
            (
                &[255, 0, 0, 0, 0, 0, 0, 0x61, 0, 0, 0, 0x1e],
                Some(Event::Key {
                    keysym: 0x61,
                    code: 0x1e,
                    down: false,
                }),
            ),
        ];
        let all: Vec<u8> = messages.iter().flat_map(|m| m.0.to_vec()).collect();
        let expected: Vec<_> = messages.iter().filter_map(|m| m.1.as_ref()).collect();
        for size in [1, 2, 3, 7, all.len()] {
            let mut p = opened();
            let read: Vec<_> = all.chunks(size).flat_map(|c| p.push(c).unwrap()).collect();
            assert_eq!(read.iter().collect::<Vec<_>>(), expected, "{size}");
            assert!(p.waiting.is_empty());
        }
    }

    #[test]
    fn any_bytes_are_read_or_refused_without_growing() {
        for _ in 0..3_000 {
            let mut p = if rand::random() {
                opened()
            } else {
                Parser::default()
            };
            for _ in 0..20 {
                let mut bytes: Vec<u8> = (0..rand::random_range(1..200))
                    .map(|_| rand::random())
                    .collect();
                // Often a known message, so that more than the first byte is tried.
                bytes[0] = [0, 2, 3, 4, 5, 6, 150, 248, 255, bytes[0]][rand::random_range(0..10)];
                if p.push(&bytes).is_err() {
                    break;
                }
                assert!(p.waiting.len() <= 4 + MAX_ENCODINGS * 4);
            }
        }
        assert!(opened().push(&[2, 0, 0xff, 0xff]).is_err());
        assert!(Parser::default().push(b"GET / HTTP/1").is_err());
        // The longest clipboard takes no memory.
        let mut p = opened();
        p.push(&[6, 0, 0, 0, 0x80, 0, 0, 0]).unwrap();
        for _ in 0..100 {
            assert_eq!(p.push(&[4; 60_000]).unwrap(), []);
        }
        assert!(p.waiting.is_empty());
    }

    #[test]
    fn tiles_cover_every_change_once() {
        let whole = Area::of(1000, 600);
        for count in [1, 5, 40] {
            for _ in 0..50 {
                let any = || {
                    let (left, top) = (rand::random_range(0..1000), rand::random_range(0..600));
                    Area {
                        left,
                        top,
                        // Some reach outside.
                        right: left + rand::random_range(1..200),
                        bottom: top + rand::random_range(1..200),
                    }
                };
                let areas: Vec<Area> = (0..count).map(|_| any()).collect();
                let tiles = tiles(areas.clone(), whole);
                let mut covered = vec![0u8; 1000 * 600];
                for t in &tiles {
                    assert!(t.right <= 1000 && t.bottom <= 600);
                    assert!((1..=320).contains(&(t.right - t.left)));
                    assert!((1..=128).contains(&(t.bottom - t.top)));
                    for y in t.top..t.bottom {
                        for x in t.left..t.right {
                            covered[(y * 1000 + x) as usize] += 1;
                        }
                    }
                }
                assert!(covered.iter().all(|c| *c <= 1));
                for a in areas {
                    for y in a.top..a.bottom.min(600) {
                        for x in a.left..a.right.min(1000) {
                            assert_eq!(covered[(y * 1000 + x) as usize], 1);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_turned_monitor_is_turned_back() {
        // Two rows of three pixels, numbered, with a gap after each row.
        let rows: Vec<u8> = [[1, 2, 3, 99], [4, 5, 6, 99]]
            .concat()
            .into_iter()
            .flat_map(|v| [v; 4])
            .collect();
        let numbers = |turn| {
            let p = Picture::new(&rows, 16, 3, 2, turn);
            let n: Vec<u8> = p.pixels.chunks(4).map(|p| p[0]).collect();
            (p.width, p.height, n)
        };
        assert_eq!(numbers(Turn::None), (3, 2, vec![1, 2, 3, 4, 5, 6]));
        assert_eq!(numbers(Turn::Quarter), (2, 3, vec![4, 1, 5, 2, 6, 3]));
        assert_eq!(numbers(Turn::Half), (3, 2, vec![6, 5, 4, 3, 2, 1]));
        assert_eq!(numbers(Turn::ThreeQuarters), (2, 3, vec![3, 6, 2, 5, 1, 4]));
        // An area moves with its pixels: here the one with the 3.
        let three = Area {
            left: 2,
            top: 0,
            right: 3,
            bottom: 1,
        };
        for turn in [Turn::None, Turn::Quarter, Turn::Half, Turn::ThreeQuarters] {
            let a = turn.area(three, 3, 2);
            let (width, _, n) = numbers(turn);
            assert_eq!((a.right - a.left, a.bottom - a.top), (1, 1), "{turn:?}");
            assert_eq!(n[(a.top * width + a.left) as usize], 3, "{turn:?}");
        }
    }

    #[test]
    fn blank_tiles_are_a_colour_and_others_a_jpeg() {
        let mut picture = Picture {
            width: 640,
            height: 128,
            pixels: [1, 2, 3, 0].repeat(640 * 128),
        };
        for x in 0..320 {
            picture.pixels[x * 4] = x as u8;
        }
        let tiles = tiles(vec![Area::of(640, 128)], Area::of(640, 128));
        let parts = picture.encoded(&tiles).unwrap();
        assert_eq!(parts[0][..8], [0, 0, 0, 0, 1, 64, 0, 128]);
        assert_eq!(parts[0][12], 0x90);
        let length = usize::from(parts[0][13] & 0x7f) | usize::from(parts[0][14]) << 7;
        assert_eq!(parts[0].len(), 15 + length);
        assert_eq!(parts[0][15..17], [0xff, 0xd8]);
        // Red comes first.
        assert_eq!(parts[1][12..], [0x80, 3, 2, 1]);
        assert_eq!(update(&parts)[..4], [0, 0, 0, 2]);
    }

    #[test]
    fn pointer_shapes_keep_what_shows() {
        let shape = |kind, pitch, bytes| Shape {
            kind,
            width: 4,
            height: 1,
            pitch,
            hot: (1, 0),
            bytes,
        };
        // Black, white, nothing, inverted.
        let mono = pointer(&shape(
            ShapeKind::Monochrome,
            1,
            &[0b0011_0000, 0b0101_0000],
        ))
        .unwrap();
        assert_eq!(mono[..8], [0, 1, 0, 0, 0, 4, 0, 1]);
        assert_eq!(mono[12 + 4], 255);
        assert_eq!(*mono.last().unwrap(), 0b1101_0000);
        let bytes = [[9, 9, 9, 255], [9, 9, 9, 0], [0, 0, 0, 255], [0, 0, 0, 0]].concat();
        let last = |kind| *pointer(&shape(kind, 16, &bytes)).unwrap().last().unwrap();
        assert_eq!(last(ShapeKind::Colour), 0b1010_0000);
        assert_eq!(last(ShapeKind::MaskedColour), 0b1101_0000);
        assert!(pointer(&shape(ShapeKind::Colour, 16, &bytes[1..])).is_none());
    }
}
