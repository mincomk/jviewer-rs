//! Keyboard keycode mapping for the JViewer client.
//!
//! Ports `com.ami.kvm.jviewer.hid.USBKeyProcessorEnglish`. The Java client
#![allow(clippy::just_underscores_and_digits)]
//! receives AWT `KeyEvent.VK_*` key codes (and a key *location*), and the
//! `KeyProcessor` converts them to USB HID usage codes that go into the
//! keyboard report's 6-key array.
//!
//! This module exposes the standard US-ANSI mapping as a pure function
//! `awt_to_hid(keycode, location)` mirroring `USBKeyProcessorEnglish.convertKeyCode`.

/// Modifier bit values (KeyProcessor.java): standard USB HID modifier byte bits.
pub mod modbits {
    pub const LEFT_CTRL: u8 = 0x01;
    pub const LEFT_SHIFT: u8 = 0x02;
    pub const LEFT_ALT: u8 = 0x04;
    pub const LEFT_WIN: u8 = 0x08;
    pub const RIGHT_CTRL: u8 = 0x10;
    pub const RIGHT_SHIFT: u8 = 0x20;
    pub const RIGHT_ALT: u8 = 0x40;
    pub const RIGHT_WIN: u8 = 0x80;
}

/// AWT key location constants (mirrors `KeyEvent.KEY_LOCATION_*`).
pub mod location {
    pub const UNKNOWN: i32 = 0;
    pub const STANDARD: i32 = 1;
    pub const LEFT: i32 = 2;
    pub const RIGHT: i32 = 3;
    pub const NUMPAD: i32 = 4;
}

/// AWT VK_* constants used by the mapping.
pub mod vk {
    pub const A: i32 = 65;
    pub const B: i32 = 66;
    pub const C: i32 = 67;
    pub const D: i32 = 68;
    pub const E: i32 = 69;
    pub const F: i32 = 70;
    pub const G: i32 = 71;
    pub const H: i32 = 72;
    pub const I: i32 = 73;
    pub const J: i32 = 74;
    pub const K: i32 = 75;
    pub const L: i32 = 76;
    pub const M: i32 = 77;
    pub const N: i32 = 78;
    pub const O: i32 = 79;
    pub const P: i32 = 80;
    pub const Q: i32 = 81;
    pub const R: i32 = 82;
    pub const S: i32 = 83;
    pub const T: i32 = 84;
    pub const U: i32 = 85;
    pub const V: i32 = 86;
    pub const W: i32 = 87;
    pub const X: i32 = 88;
    pub const Y: i32 = 89;
    pub const Z: i32 = 90;
    pub const _0: i32 = 48;
    pub const _1: i32 = 49;
    pub const _2: i32 = 50;
    pub const _3: i32 = 51;
    pub const _4: i32 = 52;
    pub const _5: i32 = 53;
    pub const _6: i32 = 54;
    pub const _7: i32 = 55;
    pub const _8: i32 = 56;
    pub const _9: i32 = 57;
    pub const ENTER: i32 = 10;
    pub const BACK_SPACE: i32 = 8;
    pub const TAB: i32 = 9;
    pub const SPACE: i32 = 32;
    pub const ESCAPE: i32 = 27;
    pub const MINUS: i32 = 45;
    pub const EQUALS: i32 = 61;
    pub const OPEN_BRACKET: i32 = 91;
    pub const CLOSE_BRACKET: i32 = 93;
    pub const BACK_SLASH: i32 = 92;
    pub const SEMICOLON: i32 = 59;
    pub const QUOTE: i32 = 222;
    pub const BACK_QUOTE: i32 = 192;
    pub const COMMA: i32 = 44;
    pub const PERIOD: i32 = 46;
    pub const SLASH: i32 = 47;
    pub const CAPS_LOCK: i32 = 20;
    pub const F1: i32 = 112;
    pub const F2: i32 = 113;
    pub const F3: i32 = 114;
    pub const F4: i32 = 115;
    pub const F5: i32 = 116;
    pub const F6: i32 = 117;
    pub const F7: i32 = 118;
    pub const F8: i32 = 119;
    pub const F9: i32 = 120;
    pub const F10: i32 = 121;
    pub const F11: i32 = 122;
    pub const F12: i32 = 123;
    pub const PRINTSCREEN: i32 = 154;
    pub const SCROLL_LOCK: i32 = 145;
    pub const PAUSE: i32 = 19;
    pub const INSERT: i32 = 155;
    pub const HOME: i32 = 36;
    pub const PAGE_UP: i32 = 33;
    pub const DELETE: i32 = 127;
    pub const END: i32 = 35;
    pub const PAGE_DOWN: i32 = 34;
    pub const RIGHT: i32 = 39;
    pub const LEFT: i32 = 37;
    pub const DOWN: i32 = 40;
    pub const UP: i32 = 38;
    pub const SUBTRACT: i32 = 109;
    pub const F13: i32 = 61440;
    pub const F14: i32 = 61441;
    pub const F15: i32 = 61442;
    pub const F16: i32 = 61443;
    pub const F17: i32 = 61444;
    pub const F18: i32 = 61445;
    pub const F19: i32 = 61446;
    pub const F20: i32 = 61447;
    pub const F21: i32 = 61448;
    pub const F22: i32 = 61449;
    pub const F23: i32 = 61450;
    pub const F24: i32 = 61451;
    pub const HELP: i32 = 156;
    pub const CANCEL: i32 = 3;
    pub const CLEAR: i32 = 12;
    pub const SEPARATOR: i32 = 108;
    // Modifiers
    pub const SHIFT: i32 = 16;
    pub const CTRL: i32 = 17;
    pub const ALT: i32 = 18;
    pub const META: i32 = 524; // "WIN" in the source
    // Keypad
    pub const NUM_LOCK: i32 = 144;
    pub const DIVIDE: i32 = 111;
    pub const MULTIPLY: i32 = 106;
    pub const ADD: i32 = 107;
    pub const KP_LEFT: i32 = 226;
    pub const KP_UP: i32 = 224;
    pub const KP_RIGHT: i32 = 227;
    pub const KP_DOWN: i32 = 225;
}

/// Convert an AWT key code + location to a USB HID usage code.
///
/// Mirrors `USBKeyProcessorEnglish.convertKeyCode`. Returns `Some(usage)` for
/// keys that should be written into the keyboard report's 6-key array, and
/// `None` when the key has no HID usage (e.g. an unknown code). Modifier keys
/// (Ctrl/Shift/Alt/Win) are *not* returned here — they update the modifier byte
/// separately via [`modifier_for_location`].
pub fn awt_to_hid(keycode: i32, key_location: i32) -> Option<u8> {
    let usage = match key_location {
        location::STANDARD => standard_map(keycode)?,
        location::LEFT => return None, // handled as modifier
        location::RIGHT => return None,
        location::NUMPAD => keypad_map(keycode)?,
        _ => return None,
    };
    Some(usage)
}

/// For a modifier key at a given location, return its USB HID modifier bit.
/// Returns `None` if the key is not a modifier.
pub fn modifier_for_location(keycode: i32, key_location: i32) -> Option<u8> {
    use modbits::*;
    use vk::*;
    match key_location {
        location::LEFT => match keycode {
            CTRL => Some(LEFT_CTRL),
            SHIFT => Some(LEFT_SHIFT),
            ALT => Some(LEFT_ALT),
            META => Some(LEFT_WIN),
            _ => None,
        },
        location::RIGHT => match keycode {
            CTRL => Some(RIGHT_CTRL),
            SHIFT => Some(RIGHT_SHIFT),
            ALT => Some(RIGHT_ALT),
            META => Some(RIGHT_WIN),
            _ => None,
        },
        _ => None,
    }
}

/// The standard (non-keypad, non-modifier) VK → HID usage map.
fn standard_map(k: i32) -> Option<u8> {
    use vk::*;
    Some(match k {
        A => 0x04, B => 0x05, C => 0x06, D => 0x07, E => 0x08, F => 0x09,
        G => 0x0A, H => 0x0B, I => 0x0C, J => 0x0D, K => 0x0E, L => 0x0F,
        M => 0x10, N => 0x11, O => 0x12, P => 0x13, Q => 0x14, R => 0x15,
        S => 0x16, T => 0x17, U => 0x18, V => 0x19, W => 0x1A, X => 0x1B,
        Y => 0x1C, Z => 0x1D,
        _1 => 0x1E, _2 => 0x1F, _3 => 0x20, _4 => 0x21, _5 => 0x22, _6 => 0x23,
        _7 => 0x24, _8 => 0x25, _9 => 0x26, _0 => 0x27,
        ENTER => 0x28, ESCAPE => 0x29, BACK_SPACE => 0x2A, TAB => 0x2B,
        SPACE => 0x2C, MINUS => 0x2D, EQUALS => 0x2E, OPEN_BRACKET => 0x2F,
        CLOSE_BRACKET => 0x30, BACK_SLASH => 0x31, SEMICOLON => 0x33,
        QUOTE => 0x34, BACK_QUOTE => 0x35, COMMA => 0x36, PERIOD => 0x37,
        SLASH => 0x38, CAPS_LOCK => 0x39,
        F1 => 0x3A, F2 => 0x3B, F3 => 0x3C, F4 => 0x3D, F5 => 0x3E, F6 => 0x3F,
        F7 => 0x40, F8 => 0x41, F9 => 0x42, F10 => 0x43, F11 => 0x44, F12 => 0x45,
        PRINTSCREEN => 0x46, SCROLL_LOCK => 0x47, PAUSE => 0x48,
        INSERT => 0x49, HOME => 0x4A, PAGE_UP => 0x4B, DELETE => 0x4C,
        END => 0x4D, PAGE_DOWN => 0x4E, RIGHT => 0x4F, LEFT => 0x50,
        DOWN => 0x51, UP => 0x52, SUBTRACT => 0x56,
        F13 => 0x68, F14 => 0x69, F15 => 0x6A, F16 => 0x6B, F17 => 0x6C,
        F18 => 0x6D, F19 => 0x6E, F20 => 0x6F, F21 => 0x70, F22 => 0x71,
        F23 => 0x72, F24 => 0x73,
        HELP => 0x75, CANCEL => 0x9B, CLEAR => 0x9C, SEPARATOR => 0x9F,
        _ => return None,
    })
}

/// The keypad VK → HID usage map (from `keypadMap`).
fn keypad_map(k: i32) -> Option<u8> {
    use vk::*;
    Some(match k {
        NUM_LOCK => 0x53,
        DIVIDE => 0x54,
        MULTIPLY => 0x55,
        SUBTRACT => 0x56,
        ADD => 0x57,
        ENTER => 0x58,
        97 | END => 0x59,      // KP1
        98 | DOWN | KP_DOWN => 0x5A, // KP2
        99 | PAGE_DOWN => 0x5B, // KP3
        100 | LEFT | KP_LEFT => 0x5C, // KP4
        101 | 65368 => 0x5D,   // KP5
        102 | RIGHT | KP_RIGHT => 0x5E, // KP6
        103 | HOME => 0x5F,    // KP7
        104 | UP | KP_UP => 0x60, // KP8
        105 | PAGE_UP => 0x61, // KP9
        96 | INSERT => 0x62,   // KP0
        110 | DELETE => 0x63,  // DECIMAL
        EQUALS => 0x67,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_and_digits() {
        assert_eq!(awt_to_hid(vk::A, location::STANDARD), Some(0x04));
        assert_eq!(awt_to_hid(vk::Z, location::STANDARD), Some(0x1D));
        assert_eq!(awt_to_hid(vk::_1, location::STANDARD), Some(0x1E));
        assert_eq!(awt_to_hid(vk::_0, location::STANDARD), Some(0x27));
    }

    #[test]
    fn punctuation_and_function() {
        assert_eq!(awt_to_hid(vk::ENTER, location::STANDARD), Some(0x28));
        assert_eq!(awt_to_hid(vk::SPACE, location::STANDARD), Some(0x2C));
        assert_eq!(awt_to_hid(vk::F1, location::STANDARD), Some(0x3A));
        assert_eq!(awt_to_hid(vk::F12, location::STANDARD), Some(0x45));
        assert_eq!(awt_to_hid(vk::UP, location::STANDARD), Some(0x52));
        assert_eq!(awt_to_hid(vk::BACK_SLASH, location::STANDARD), Some(0x31));
    }

    #[test]
    fn keypad() {
        assert_eq!(awt_to_hid(vk::NUM_LOCK, location::NUMPAD), Some(0x53));
        assert_eq!(awt_to_hid(97, location::NUMPAD), Some(0x59)); // KP1
        assert_eq!(awt_to_hid(vk::DIVIDE, location::NUMPAD), Some(0x54));
    }

    #[test]
    fn modifiers_are_not_keys() {
        assert_eq!(awt_to_hid(vk::SHIFT, location::LEFT), None);
        assert_eq!(modifier_for_location(vk::CTRL, location::LEFT), Some(0x01));
        assert_eq!(modifier_for_location(vk::SHIFT, location::RIGHT), Some(0x20));
        assert_eq!(modifier_for_location(vk::ALT, location::LEFT), Some(0x04));
        assert_eq!(modifier_for_location(vk::A, location::LEFT), None);
    }

    #[test]
    fn unknown() {
        assert_eq!(awt_to_hid(9999, location::STANDARD), None);
    }
}
