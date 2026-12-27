//! The Operator's keys and pointer: what to press, and what must be let go again.

use super::keysyms::character;

/// One thing done to the desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// A key by its position on the keyboard.
    Key {
        scan: u8,
        extended: bool,
        down: bool,
    },
    /// Half of a character or a whole one (UTF-16), whatever the keyboard.
    Text {
        unit: u16,
        down: bool,
    },
    /// To a place on the monitor shown.
    Move {
        x: u16,
        y: u16,
    },
    Button {
        button: Button,
        down: bool,
    },
    /// In steps; up and right are positive.
    Wheel {
        horizontal: bool,
        steps: i32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Button {
    Left,
    Middle,
    Right,
}

/// The key that types a character, and what must be held with it: 1 is Shift, others are more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyFor {
    pub scan: u8,
    pub with: u8,
}

pub trait Desk {
    fn act(&mut self, act: Act);
    /// The key for `c` on the keyboard layout of the window in front.
    fn key_for(&self, c: char) -> Option<KeyFor>;
}

const SHIFT: [(u8, bool); 2] = [(0x2a, false), (0x36, false)];
/// Ctrl, Alt and the Windows key: with them a key is a command, not text.
const COMMAND: [(u8, bool); 6] = [
    (0x1d, false),
    (0x1d, true),
    (0x38, false),
    (0x38, true),
    (0x5b, true),
    (0x5c, true),
];
/// AltGr. By character it is left out: the character that it gives arrives by itself.
const ISO_LEVEL3_SHIFT: u32 = 0xfe03;

/// What the Operator holds: a key by its position, or by its keysym if it has none.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    Code(u32),
    Keysym(u32),
    Button(u8),
}

pub struct Input<D> {
    pub desk: D,
    pub by_character: bool,
    /// With what lets go of each.
    held: Vec<(Held, Vec<Act>)>,
    /// The buttons as the Operator last had them, whether or not that got through.
    buttons: u8,
}

impl<D: Desk> Input<D> {
    pub fn new(desk: D) -> Self {
        Self {
            desk,
            by_character: false,
            held: Vec::new(),
            buttons: 0,
        }
    }

    /// `code` is the key's position, 0 if it has none. A blocked key does nothing, but letting go
    /// of one that is held always works.
    pub fn key(&mut self, keysym: u32, code: u32, down: bool, blocked: bool) {
        let key = match code {
            0 => Held::Keysym(keysym),
            code => Held::Code(code),
        };
        if !down {
            return self.let_go(key);
        }
        if blocked {
            return;
        }
        let presses = self.presses(keysym, code);
        if presses.is_empty() {
            return;
        }
        let entry = (key, presses.iter().map(released).collect());
        // A key that repeats, perhaps as something else by now.
        if !self.held.contains(&entry) {
            self.let_go(key);
            self.held.push(entry);
        }
        presses.into_iter().for_each(|a| self.desk.act(a));
    }

    fn presses(&self, keysym: u32, code: u32) -> Vec<Act> {
        let by_position = position(code).or_else(|| position(code_of(keysym)));
        let text = character(keysym).filter(|_| self.by_character || code == 0);
        let Some(c) = text else {
            let left_out = self.by_character && keysym == ISO_LEVEL3_SHIFT;
            return by_position.filter(|_| !left_out).into_iter().collect();
        };
        let key = |k: KeyFor| Act::Key {
            scan: k.scan,
            extended: false,
            down: true,
        };
        let found = self.desk.key_for(c);
        if self.holds(&COMMAND) {
            return found.map(key).or(by_position).into_iter().collect();
        }
        match found {
            Some(k) if k.with == u8::from(self.holds(&SHIFT)) => vec![key(k)],
            _ => c
                .encode_utf16(&mut [0; 2])
                .iter()
                .map(|&unit| Act::Text { unit, down: true })
                .collect(),
        }
    }

    fn holds(&self, keys: &[(u8, bool)]) -> bool {
        self.held.iter().flat_map(|(_, acts)| acts).any(
            |a| matches!(a, Act::Key { scan, extended, .. } if keys.contains(&(*scan, *extended))),
        )
    }

    /// `buttons` as RFB has them: left, middle, right, then the wheel up, down, left and right.
    pub fn pointer(&mut self, buttons: u8, x: u16, y: u16, blocked: bool) {
        const BUTTONS: [(u8, Button); 3] =
            [(1, Button::Left), (2, Button::Middle), (4, Button::Right)];
        let new = buttons & !self.buttons;
        self.buttons = buttons;
        if !blocked {
            self.desk.act(Act::Move { x, y });
        }
        for (bit, button) in BUTTONS {
            if buttons & bit == 0 {
                self.let_go(Held::Button(bit));
            } else if new & bit != 0 && !blocked {
                let press = Act::Button { button, down: true };
                self.held.push((Held::Button(bit), vec![released(&press)]));
                self.desk.act(press);
            }
        }
        for (bit, horizontal, steps) in [
            (8, false, 1),
            (16, false, -1),
            (32, true, -1),
            (64, true, 1),
        ] {
            if new & bit != 0 && !blocked {
                self.desk.act(Act::Wheel { horizontal, steps });
            }
        }
    }

    fn let_go(&mut self, key: Held) {
        if let Some(at) = self.held.iter().position(|(k, _)| *k == key) {
            let (_, releases) = self.held.remove(at);
            releases.into_iter().for_each(|a| self.desk.act(a));
        }
    }

    /// Lets go of everything the Operator holds, and of nothing else.
    pub fn release_all(&mut self) {
        for (_, releases) in std::mem::take(&mut self.held) {
            releases.into_iter().for_each(|a| self.desk.act(a));
        }
    }
}

fn released(press: &Act) -> Act {
    let mut release = *press;
    match &mut release {
        Act::Key { down, .. } | Act::Text { down, .. } | Act::Button { down, .. } => *down = false,
        Act::Move { .. } | Act::Wheel { .. } => {}
    }
    release
}

/// RFB's key codes are the PC's scan codes, with the top bit for the extended ones.
fn position(code: u32) -> Option<Act> {
    let code = u8::try_from(code).ok()?;
    (code & 0x7f != 0).then_some(Act::Key {
        scan: code & 0x7f,
        extended: code & 0x80 != 0,
        down: true,
    })
}

/// Where a key without a character is, for keyboards on a screen that send no position.
fn code_of(keysym: u32) -> u32 {
    match keysym {
        0xffe1 => 0x2a,                            // Shift
        0xffe2 => 0x36,                            // right Shift
        0xffe3 => 0x1d,                            // Ctrl
        0xffe4 => 0x9d,                            // right Ctrl
        0xffe5 => 0x3a,                            // Caps Lock
        0xffe9 => 0x38,                            // Alt
        0xffea | ISO_LEVEL3_SHIFT => 0xb8,         // right Alt, AltGr
        0xffe7 | 0xffeb => 0xdb,                   // Windows
        0xffe8 | 0xffec => 0xdc,                   // right Windows
        0xff67 => 0xdd,                            // Menu
        0xff63 => 0xd2,                            // Insert
        0xffbe..=0xffc7 => keysym - 0xffbe + 0x3b, // F1 to F10
        0xffc8 | 0xffc9 => keysym - 0xffc8 + 0x57, // F11 and F12
        0xff08 => 0x0e,                            // Backspace
        0xff09 => 0x0f,                            // Tab
        0xff0d => 0x1c,                            // Enter
        0xff1b => 0x01,                            // Escape
        0xffff => 0xd3,                            // Delete
        0xff50 => 0xc7,                            // Home
        0xff51 => 0xcb,                            // Left
        0xff52 => 0xc8,                            // Up
        0xff53 => 0xcd,                            // Right
        0xff54 => 0xd0,                            // Down
        0xff55 => 0xc9,                            // Page Up
        0xff56 => 0xd1,                            // Page Down
        0xff57 => 0xcf,                            // End
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A French keyboard, as far as the tests need it.
    #[derive(Default)]
    struct French(Vec<Act>);

    impl Desk for French {
        fn act(&mut self, act: Act) {
            self.0.push(act);
        }
        fn key_for(&self, c: char) -> Option<KeyFor> {
            let (scan, with) = match c {
                'a' => (0x10, 0),
                'A' => (0x10, 1),
                'c' => (0x2e, 0),
                '1' => (0x02, 1),
                '@' => (0x0b, 6),
                _ => return None,
            };
            Some(KeyFor { scan, with })
        }
    }

    fn input(by_character: bool) -> Input<French> {
        let mut input = Input::new(French::default());
        input.by_character = by_character;
        input
    }

    fn key(scan: u8, down: bool) -> Act {
        Act::Key {
            scan,
            extended: false,
            down,
        }
    }

    impl Input<French> {
        fn done(&mut self) -> Vec<Act> {
            std::mem::take(&mut self.desk.0)
        }
    }

    const US_A: u32 = 0x1e;
    const US_SHIFT: u32 = 0x2a;
    const SHIFT_L: u32 = 0xffe1;

    #[test]
    fn by_position_the_endpoints_keyboard_decides() {
        let mut i = input(false);
        i.key('a' as u32, US_A, true, false);
        // Shift changed the keysym meanwhile.
        i.key('A' as u32, US_A, false, false);
        assert_eq!(i.done(), [key(0x1e, true), key(0x1e, false)]);
        i.key(0xff53, 0xcd, true, false);
        let right = Act::Key {
            scan: 0x4d,
            extended: true,
            down: true,
        };
        assert_eq!(i.done(), [right]);
    }

    #[test]
    fn by_character_the_character_arrives() {
        let text = |unit: char, down| Act::Text {
            unit: unit as u16,
            down,
        };
        let mut i = input(true);
        i.key('a' as u32, US_A, true, false);
        i.key('a' as u32, US_A, false, false);
        assert_eq!(i.done(), [key(0x10, true), key(0x10, false)]);
        // Needs Shift there, which is not held here.
        i.key('1' as u32, 0x02, true, false);
        i.key('1' as u32, 0x02, false, false);
        assert_eq!(i.done(), [text('1', true), text('1', false)]);
        // AltGr itself is left out, whatever it gives.
        i.key(ISO_LEVEL3_SHIFT, 0xb8, true, false);
        i.key('@' as u32, 0x03, true, false);
        assert_eq!(i.done(), [text('@', true)]);
        i.release_all();
        i.done();
        i.key(SHIFT_L, US_SHIFT, true, false);
        i.key('A' as u32, US_A, true, false);
        assert_eq!(i.done(), [key(0x2a, true), key(0x10, true)]);
        i.release_all();
        i.done();
        // Ctrl+C copies wherever C is.
        i.key(0xffe3, 0x1d, true, false);
        i.key('c' as u32, 0x2e, true, false);
        assert_eq!(i.done(), [key(0x1d, true), key(0x2e, true)]);
    }

    #[test]
    fn a_key_without_a_position_is_typed() {
        let mut i = input(false);
        i.key(0x0101_f600, 0, true, false);
        i.key(0x0101_f600, 0, false, false);
        let units = [0xd83d, 0xde00].map(|unit| Act::Text { unit, down: true });
        assert_eq!(i.done(), [units, units.map(|u| released(&u))].concat());
        i.key(0xff0d, 0, true, false);
        assert_eq!(i.done(), [key(0x1c, true)]);
        // Nothing known.
        i.key(0xff13, 0, true, false);
        i.key(0, 0x1234, true, false);
        assert_eq!(i.done(), []);
    }

    #[test]
    fn shortcuts_work_without_positions() {
        let mut i = input(false);
        i.key(0xffe3, 0, true, false);
        i.key('c' as u32, 0, true, false);
        assert_eq!(i.done(), [key(0x1d, true), key(0x2e, true)]);
        i.release_all();
        i.done();
        i.key(0xffc1, 0, true, false);
        i.key(0xffc9, 0, true, false);
        assert_eq!(i.done(), [key(0x3e, true), key(0x58, true)]);
    }

    #[test]
    fn a_repeating_key_that_changes_lets_go_of_what_it_was() {
        let mut i = input(false);
        i.key('a' as u32, US_A, true, false);
        i.by_character = true;
        i.key('a' as u32, US_A, true, false);
        i.key('a' as u32, US_A, true, false);
        i.release_all();
        let (old, new) = (0x1e, 0x10);
        let expected = [
            key(old, true),
            key(old, false),
            key(new, true),
            key(new, true),
            key(new, false),
        ];
        assert_eq!(i.done(), expected);
    }

    #[test]
    fn everything_held_is_let_go_and_nothing_else() {
        let mut i = input(false);
        i.key('a' as u32, US_A, true, false);
        i.key('a' as u32, US_A, true, false);
        i.key(SHIFT_L, US_SHIFT, true, false);
        i.key(SHIFT_L, US_SHIFT, false, false);
        i.pointer(1, 5, 6, false);
        i.done();
        i.release_all();
        let left = |down| Act::Button {
            button: Button::Left,
            down,
        };
        assert_eq!(i.done(), [key(0x1e, false), left(false)]);
        i.release_all();
        i.key('a' as u32, US_A, false, false);
        i.key('b' as u32, 0x30, false, false);
        assert_eq!(i.done(), []);
        // Still down for the Operator: that is no new press.
        i.pointer(1, 5, 7, false);
        assert_eq!(i.done(), [Act::Move { x: 5, y: 7 }]);
    }

    #[test]
    fn blocked_input_only_lets_go() {
        let mut i = input(false);
        i.key('a' as u32, US_A, true, false);
        i.pointer(1, 0, 0, false);
        i.done();
        i.key('b' as u32, 0x30, true, true);
        i.key('b' as u32, 0x30, false, true);
        i.key('a' as u32, US_A, false, true);
        assert_eq!(i.done(), [key(0x1e, false)]);
        i.pointer(4 | 8, 9, 9, true);
        let release = Act::Button {
            button: Button::Left,
            down: false,
        };
        assert_eq!(i.done(), [release]);
        i.pointer(0, 9, 9, false);
        assert_eq!(i.done(), [Act::Move { x: 9, y: 9 }]);
    }

    #[test]
    fn the_wheel_turns_once_per_press() {
        let mut i = input(false);
        for buttons in [8, 8, 0, 16, 0, 32, 0, 64] {
            i.pointer(buttons, 0, 0, false);
        }
        let turns: Vec<_> = i
            .done()
            .into_iter()
            .filter(|a| matches!(a, Act::Wheel { .. }))
            .collect();
        let wheel = |horizontal, steps| Act::Wheel { horizontal, steps };
        assert_eq!(
            turns,
            [
                wheel(false, 1),
                wheel(false, -1),
                wheel(true, -1),
                wheel(true, 1)
            ]
        );
    }
}
