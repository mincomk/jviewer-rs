//! USB HID report construction for the KVM input path.
//!
//! Ports `com.ami.kvm.jviewer.hid.USBMessage`, `USBMouseRep` and
//! `USBKeyboardRep`. These build the 41-byte (keyboard) / 37- or 39-byte
//! (relative/absolute mouse) packets that the server parses as an IUSB HID
//! report — an 8-byte IVTP header, an 8-byte `"IUSB    "` signature, a 16-byte
//! IUSB header, and a checksum in byte 19.

use crate::crypt::KmCrypt;
use crate::ivtp::IvtpHeader;

/// IUSB signature for HID reports.
pub const IUSB_SIGNATURE: [u8; 8] = *b"IUSB    ";
pub const IUSB_HID_HDR_SIZE: usize = 34;
pub const USB_PKT_KEYBDREP_SIZE: usize = 8;
pub const USB_PKT_MOUSE_REL_REP_SIZE: usize = 4;
pub const USB_PKT_MOUSE_ABS_REP_SIZE: usize = 6;
pub const IUSB_HDR_SIZE: u8 = 32;
pub const IUSB_PROTO_KEYBD_DATA: u8 = 16;
pub const IUSB_PROTO_MOUSE_DATA: u8 = 32;
pub const IUSB_DEVICE_KEYBD: u8 = 48;
pub const IUSB_DEVICE_MOUSE: u8 = 49;
pub const IUSB_MAJOR_NUM: u8 = 1;
pub const IUSB_MINOR_NUM: u8 = 0;
pub const IUSB_KEYBD_DEVNUM: u8 = 2;
pub const IUSB_KEYBD_IFNUM: u8 = 0;
pub const IUSB_MOUSE_DEVNUM: u8 = 2;
pub const IUSB_MOUSE_IFNUM: u8 = 1;
pub const IUSB_FROM_REMOTE: u8 = 128;
pub const IUSB_TO_REMOTE: u8 = 0;

/// Mouse modes (see `USBMouseRep`).
pub mod mouse_mode {
    pub const INVALID: u8 = 0xFF;
    pub const RELATIVE: u8 = 1;
    pub const ABSOLUTE: u8 = 2;
    pub const OTHER: u8 = 3;
}

/// Build the common 32-byte IUSB header (signature + 24 header bytes) that
/// precedes the HID data, plus a 1-byte data-length marker. Byte layout
/// (matches the Java `m_repBuf.put(...)` sequence):
///
/// ```text
/// 0..8  signature "IUSB    "
/// 8     major (1)
/// 9     minor (0)
/// 10    protocol (IUSB_PROTO_*)
/// 11    checksum (patched after)
/// 12..16 data length
/// 16    rsvd0
/// 17    device type
/// 18    protocol
/// 19    direction (IUSB_FROM_REMOTE = 128)
/// 20    device number
/// 21    interface number
/// 22    rsvd
/// 23    rsvd
/// 24..28 seq number
/// 28..32 rsvd (0,0,0,0)
/// 32    HID report size marker (8)
/// ```
fn build_iusb_hdr(
    data_len: u32,
    device_type: u8,
    protocol: u8,
    seq_num: u32,
) -> [u8; 33] {
    let mut b = [0u8; 33];
    b[0..8].copy_from_slice(&IUSB_SIGNATURE);
    b[8] = IUSB_MAJOR_NUM;
    b[9] = IUSB_MINOR_NUM;
    b[10] = protocol;
    b[11] = 0; // checksum patched later
    b[12..16].copy_from_slice(&data_len.to_le_bytes());
    b[16] = 0;
    b[17] = device_type;
    b[18] = protocol;
    b[19] = IUSB_FROM_REMOTE;
    b[20] = IUSB_KEYBD_DEVNUM;
    b[21] = 0;
    b[22] = 0;
    b[23] = 0;
    b[24..28].copy_from_slice(&seq_num.to_le_bytes());
    b[28] = 0;
    b[29] = 0;
    b[30] = 0;
    b[31] = 0;
    b[32] = 8; // HID report size
    b
}

/// Compute the byte-19 checksum: `-(sum of bytes 8..40) & 0xFF`, as the Java
/// report builders do.
fn checksum_byte19(buf: &mut [u8]) {
    let mut sum: u8 = 0;
    for &b in &buf[8..40] {
        sum = sum.wrapping_add(b);
    }
    buf[19] = sum.wrapping_neg();
}

/// A USB keyboard report. The HID payload is 8 bytes: 2 modifier bytes + 6 key
/// bytes. `keys` holds the (up to 6) USB HID usage codes.
#[derive(Debug, Clone)]
pub struct KeyboardReport {
    /// First byte of the report (modifier bits 0-7).
    pub modifiers: u8,
    /// Reserved second byte (0).
    pub reserved: u8,
    /// Up to 6 USB HID key codes (0 = no key).
    pub keys: [u8; 6],
    pub seq_num: u32,
}

impl KeyboardReport {
    /// Build the 49-byte encrypted report or the 49-byte plain report
    /// (`encrypted = None`). Note: in the original, both plain and encrypted
    /// keyboard reports are 49 bytes; the difference is only the IVTP `status`
    /// field (0 = plain, 255 = encrypted) and the encrypted HID payload.
    pub fn build(&self, encrypt: Option<&KmCrypt>) -> Vec<u8> {
        let mut out = Vec::with_capacity(49);
        let status: u16 = if encrypt.is_some() { 255 } else { 0 };
        let hdr = IvtpHeader::new(1, 41, status);
        out.extend_from_slice(&hdr.encode());
        let iusb = build_iusb_hdr(9, IUSB_DEVICE_KEYBD, IUSB_PROTO_KEYBD_DATA, self.seq_num);
        out.extend_from_slice(&iusb);
        // HID payload (8 bytes)
        let mut hid = [0u8; 8];
        hid[0] = self.modifiers;
        hid[1] = self.reserved;
        hid[2..8].copy_from_slice(&self.keys);
        if let Some(c) = encrypt {
            let mut padded = [0u8; 8];
            padded.copy_from_slice(&hid);
            c.encrypt(&mut padded).ok();
            out.extend_from_slice(&padded);
        } else {
            out.extend_from_slice(&hid);
        }
        // patch checksum over the whole report
        checksum_byte19(&mut out);
        let _ = hdr;
        out
    }
}

/// A USB mouse report.
#[derive(Debug, Clone)]
pub struct MouseReport {
    pub buttons: u8,
    pub mode: u8,
    /// Absolute: x,y in [0..screen]. Relative: deltas in [-128..127].
    pub x: f64,
    pub y: f64,
    pub screen_width: f64,
    pub screen_height: f64,
    pub wheel: u8,
    pub seq_num: u32,
}

impl MouseReport {
    /// Build the report. `encrypt = None` gives the plaintext report; `Some`
    /// gives the encrypted one (which is always 41 bytes).
    pub fn build(&self, encrypt: Option<&KmCrypt>) -> Vec<u8> {
        if self.mode == mouse_mode::ABSOLUTE {
            self.abs_report(encrypt)
        } else {
            self.rel_report(encrypt)
        }
    }

    fn abs_report(&self, encrypt: Option<&KmCrypt>) -> Vec<u8> {
        // scale x,y to 0..32767
        let sx = (self.x * 32767.0 / self.screen_width + 0.5) as i16;
        let sy = (self.y * 32767.0 / self.screen_height + 0.5) as i16;
        let status: u16 = if encrypt.is_some() { 255 } else { 0 };
        let total: u32 = if encrypt.is_some() { 41 } else { 39 };
        let hdr = IvtpHeader::new(1, total, status);
        let mut out = Vec::with_capacity(total as usize);
        out.extend_from_slice(&hdr.encode());
        let mut iusb = build_iusb_hdr(7, IUSB_DEVICE_MOUSE, IUSB_PROTO_MOUSE_DATA, self.seq_num);
        iusb[32] = 6; // abs report size marker
        out.extend_from_slice(&iusb);
        // 6-byte HID payload
        let mut hid = [0u8; 6];
        hid[0] = self.buttons;
        hid[1..3].copy_from_slice(&sx.to_le_bytes());
        hid[3..5].copy_from_slice(&sy.to_le_bytes());
        hid[5] = self.wheel;
        if let Some(c) = encrypt {
            // encrypt pads 6 -> 8 bytes
            let mut padded = [0u8; 8];
            padded[..6].copy_from_slice(&hid);
            c.encrypt(&mut padded).ok();
            out.extend_from_slice(&padded);
        } else {
            out.extend_from_slice(&hid);
        }
        checksum_byte19(&mut out);
        let _ = hdr;
        out
    }

    fn rel_report(&self, encrypt: Option<&KmCrypt>) -> Vec<u8> {
        let status: u16 = if encrypt.is_some() { 255 } else { 0 };
        let total: u32 = if encrypt.is_some() { 41 } else { 37 };
        let hdr = IvtpHeader::new(1, total, status);
        let mut out = Vec::with_capacity(total as usize);
        out.extend_from_slice(&hdr.encode());
        let mut iusb = build_iusb_hdr(5, IUSB_DEVICE_MOUSE, IUSB_PROTO_MOUSE_DATA, self.seq_num);
        iusb[32] = 4; // rel report size marker
        out.extend_from_slice(&iusb);
        let dx = self.x as i8;
        let dy = self.y as i8;
        let mut hid = [0u8; 4];
        hid[0] = self.buttons;
        hid[1] = dx as u8;
        hid[2] = dy as u8;
        hid[3] = self.wheel;
        if let Some(c) = encrypt {
            let mut padded = [0u8; 8];
            padded[..4].copy_from_slice(&hid);
            c.encrypt(&mut padded).ok();
            out.extend_from_slice(&padded);
        } else {
            out.extend_from_slice(&hid);
        }
        checksum_byte19(&mut out);
        let _ = hdr;
        out
    }
}
