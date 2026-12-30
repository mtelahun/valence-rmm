//! A Console Takeover's WebSocket. The test says what the Server says; the RFB is the Agent's own
//! code, driven as `desktop_helper/windows/capture.rs` drives it.

use std::sync::Mutex;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::IntoResponse;
use serde_json::{json, Value};
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};

use crate::Shared;

// The Agent has it public only on Windows and in its own tests, so it is taken from the source.
#[allow(dead_code)]
#[path = "../../../../valencermm-agent/src/desktop_helper/rfb.rs"]
mod rfb;

const SIZE: (u32, u32) = (800, 600);
/// The picture is squares of two colours, so that it is sent as JPEG and not as a plain fill.
const SQUARE: u32 = 32;

pub type Say = Mutex<Option<UnboundedSender<Value>>>;

#[derive(Default)]
pub struct Received {
    sockets: u32,
    texts: Vec<String>,
    /// Binary frames that came before `started` was said.
    early: u32,
    keys: Vec<Value>,
    /// Whether a part of a picture went as JPEG.
    jpeg: bool,
    /// Pictures the browser said it has handled.
    handled: u32,
    closed: u32,
}

impl Received {
    pub fn json(&self) -> Value {
        json!({
            "sockets": self.sockets,
            "texts": self.texts,
            "early": self.early,
            "keys": self.keys,
            "jpeg": self.jpeg,
            "handled": self.handled,
            "closed": self.closed,
        })
    }
}

/// Sends the body to the page as a text frame. `started` is followed by the RFB greeting, and
/// `{"type":"repaint"}` is not sent but draws the picture with its colours swapped.
pub async fn say(State(stand_in): State<Shared>, body: String) {
    let message = serde_json::from_str(&body).expect("JSON");
    let to = stand_in.say.lock().unwrap().clone().expect("a takeover");
    to.send(message).expect("an open takeover");
}

pub async fn socket(State(stand_in): State<Shared>, ws: WebSocketUpgrade) -> impl IntoResponse {
    ws.on_upgrade(async move |ws| {
        let (tx, mut rx) = unbounded_channel::<Value>();
        *stand_in.say.lock().unwrap() = Some(tx);
        stand_in.received.lock().unwrap().takeover.sockets += 1;
        let mut takeover = Takeover {
            ws,
            stand_in: stand_in.clone(),
            parser: rfb::Parser::default(),
            encodings: Vec::new(),
            started: false,
            continuous: false,
        };
        loop {
            tokio::select! {
                message = takeover.ws.recv() => match message {
                    Some(Ok(Message::Text(text))) => takeover.text(&text).await,
                    Some(Ok(Message::Binary(bytes))) => takeover.rfb(&bytes).await,
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                },
                Some(message) = rx.recv() => takeover.say(message).await,
            }
        }
        stand_in.received.lock().unwrap().takeover.closed += 1;
    })
}

struct Takeover {
    ws: WebSocket,
    stand_in: Shared,
    parser: rfb::Parser,
    encodings: Vec<i32>,
    started: bool,
    continuous: bool,
}

impl Takeover {
    async fn binary(&mut self, bytes: Vec<u8>) {
        let _ = self.ws.send(Message::Binary(bytes.into())).await;
    }

    async fn say(&mut self, message: Value) {
        if message["type"] == "repaint" {
            self.picture(true).await;
            return;
        }
        let _ = self
            .ws
            .send(Message::Text(message.to_string().into()))
            .await;
        if message["type"] == "started" {
            self.started = true;
            self.binary(rfb::VERSION.to_vec()).await;
        }
    }

    async fn text(&mut self, text: &str) {
        self.stand_in
            .received
            .lock()
            .unwrap()
            .takeover
            .texts
            .push(text.to_owned());
        if text == r#"{"type":"end"}"# {
            self.say(json!({"type": "ended", "reason": "closed"})).await;
        }
    }

    async fn rfb(&mut self, bytes: &[u8]) {
        if !self.started {
            self.stand_in.received.lock().unwrap().takeover.early += 1;
            return;
        }
        for event in self.parser.push(bytes).expect("RFB") {
            match event {
                rfb::Event::Reply(bytes) => self.binary(bytes.to_vec()).await,
                rfb::Event::Ready => {
                    self.binary(rfb::init(SIZE.0 as u16, SIZE.1 as u16)).await;
                }
                rfb::Event::Encodings(encodings) => {
                    self.encodings = encodings;
                    if self.knows(rfb::CONTINUOUS_UPDATES) && self.knows(rfb::FENCE) {
                        self.binary(rfb::OFFER_CONTINUOUS.to_vec()).await;
                    }
                }
                rfb::Event::Request { full: true } => self.picture(false).await,
                rfb::Event::Continuous(on) => self.continuous = on,
                rfb::Event::PictureHandled => {
                    self.stand_in.received.lock().unwrap().takeover.handled += 1;
                }
                rfb::Event::Key { keysym, code, down } => {
                    self.stand_in
                        .received
                        .lock()
                        .unwrap()
                        .takeover
                        .keys
                        .push(json!({"keysym": keysym, "code": code, "down": down}));
                }
                rfb::Event::Request { full: false } | rfb::Event::Pointer { .. } => {}
            }
        }
    }

    fn knows(&self, encoding: i32) -> bool {
        self.encodings.contains(&encoding)
    }

    async fn picture(&mut self, swapped: bool) {
        // BGRX.
        let colours = [[80, 160, 0, 0], [40, 40, 200, 0]];
        let rows: Vec<u8> = (0..SIZE.1)
            .flat_map(|y| (0..SIZE.0).map(move |x| (x / SQUARE + y / SQUARE) % 2))
            .flat_map(|square| colours[usize::from((square == 1) != swapped)])
            .collect();
        let picture =
            rfb::Picture::new(&rows, SIZE.0 as usize * 4, SIZE.0, SIZE.1, rfb::Turn::None);
        let mut parts = Vec::new();
        if self.knows(rfb::KEY_POSITIONS) {
            parts.push(rfb::key_positions());
        }
        if self.knows(rfb::CURSOR) {
            parts.extend(rfb::pointer(&rfb::Shape {
                kind: rfb::ShapeKind::Colour,
                width: 8,
                height: 8,
                pitch: 32,
                hot: (0, 0),
                bytes: &[255; 8 * 8 * 4],
            }));
        }
        let whole = rfb::Area::of(SIZE.0, SIZE.1);
        let tiles = picture
            .encoded(&rfb::tiles(vec![whole], whole))
            .expect("encodable");
        // The byte after a part's header says how it is packed.
        if tiles.iter().any(|t| t[12] == 0x90) {
            self.stand_in.received.lock().unwrap().takeover.jpeg = true;
        }
        parts.extend(tiles);
        let mut update = rfb::update(&parts);
        if self.continuous {
            update.extend(rfb::FENCE_AFTER_PICTURE);
        }
        self.binary(update).await;
    }
}
