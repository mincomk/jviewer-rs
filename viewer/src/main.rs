//! A simple GUI viewer for the AMI JViewer SOC video codec, built on the
//! `jviewer` protocol crate.
//!
//! Two modes:
//!   * **Live** — connect to a TCP socket that streams IVTP (typically a
//!     proxied/captured KVM video socket) and display the decoded frames,
//!     forwarding keyboard & mouse input as USB HID reports.
//!   * **Replay** — decode a captured IVTP byte stream from a file and show the
//!     frames.
//!
//! ```text
//! jviewer-viewer --host 192.168.1.10 --port 5900
//! jviewer-viewer capture.bin
//! ```
//!
//! The window renders the decoded RGB24 buffer at native resolution. Closing
//! the window (or Ctrl-C) exits. In live mode, input is sent as plaintext HID
//! reports (encryption is not yet wired to a session token).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use jviewer::hid::{KeyboardReport, MouseReport, mouse_mode};
use jviewer::ivtp::{Frame, IvptReader};
use jviewer::soc::{Decoder, VideoEngineInfo, VideoHeader};
use minifb::{Key, MouseButton, MouseMode, Window, WindowOptions};

/// A decoded frame ready for display.
#[derive(Clone)]
struct FrameBuf {
    width: usize,
    height: usize,
    /// RGB24, `width * height * 3` bytes.
    rgb: Vec<u8>,
}

type Shared = Arc<Mutex<Option<FrameBuf>>>;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (host, port, file) = parse_args(&args);
    if file.is_none() && (host.is_none() || port.is_none()) {
        eprintln!(
            "usage:\n  jviewer-viewer --host <ip> --port <port>   (live KVM socket)\n  \
             jviewer-viewer <file.bin>                         (replay a captured IVTP stream)"
        );
        std::process::exit(2);
    }

    let shared: Shared = Arc::new(Mutex::new(None));
    let stopped = Arc::new(AtomicBool::new(false));

    // Input sink: in live mode we write HID reports back to the socket.
    let sink: Option<Arc<Mutex<TcpStream>>> = if let Some(h) = host {
        let addr = format!("{}:{}", h, port.unwrap());
        eprintln!("connecting to {} ...", addr);
        match TcpStream::connect(&addr) {
            Ok(s) => {
                s.set_nodelay(true).ok();
                Some(Arc::new(Mutex::new(s)))
            }
            Err(e) => {
                eprintln!("connection failed: {}", e);
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    // Reader thread: pull bytes from the source, frame them, decode, publish.
    let t_shared = shared.clone();
    let t_stopped = stopped.clone();
    let t_sink = sink.clone();
    let source_is_live = sink.is_some();
    std::thread::spawn(move || {
        if source_is_live {
            let mut stream = t_sink.as_ref().unwrap().lock().unwrap().try_clone().unwrap();
            pump(&mut stream, &t_shared, &t_stopped);
        } else {
            let f = file.as_ref().unwrap();
            let mut bytes = Vec::new();
            let mut fh = std::fs::File::open(f).unwrap_or_else(|e| {
                eprintln!("cannot open {}: {}", f, e);
                std::process::exit(1);
            });
            fh.read_to_end(&mut bytes).expect("read capture file");
            pump(&mut &bytes[..], &t_shared, &t_stopped);
            eprintln!("replay finished — close the window to exit");
            // Do NOT set stopped: the window should keep showing the last frame
            // until the user closes it.
        }
    });

    run_window(&shared, &stopped, sink.as_ref(), source_is_live);
}

/// Frame bytes and decode any complete video frames, publishing the newest.
fn pump<R: Read>(r: &mut R, shared: &Shared, stopped: &AtomicBool) {
    let mut reader = IvptReader::new();
    let mut decoder = Decoder::new();
    let mut buf = [0u8; 8192];
    while !stopped.load(Ordering::SeqCst) {
        match r.read(&mut buf) {
            Ok(0) => break, // EOF
            Ok(n) => {
                for f in reader.feed(&buf[..n]) {
                    if let Frame::Video(payload) = f {
                        if let Some(fb) = decode(payload, &mut decoder) {
                            *shared.lock().unwrap() = Some(fb);
                        }
                    }
                }
            }
            Err(e) => {
                if e.kind() != std::io::ErrorKind::WouldBlock && e.kind() != std::io::ErrorKind::Interrupted {
                    eprintln!("read error: {}", e);
                    break;
                }
            }
        }
    }
}

/// Decode a single IVTP video payload (86-byte SOC header + compressed stream).
fn decode(payload: Vec<u8>, decoder: &mut Decoder) -> Option<FrameBuf> {
    if payload.len() < VideoHeader::HDR_SIZE {
        return None;
    }
    let (vh, compressed) = VideoHeader::parse(&payload).ok()?;
    let w = vh.destination_mode_x as usize;
    let h = vh.destination_mode_y as usize;
    if w == 0 || h == 0 {
        return None;
    }
    let info = VideoEngineInfo::from_header(&vh);
    let mut rgb = vec![0u8; w * h * 3];
    decoder.decode_frame(&info, compressed, &mut rgb);
    Some(FrameBuf { width: w, height: h, rgb })
}

fn run_window(
    shared: &Shared,
    stopped: &AtomicBool,
    sink: Option<&Arc<Mutex<TcpStream>>>,
    live: bool,
) {
    let mut window: Option<Window> = None;

    // HID state
    let mut pressed_keys: Vec<Key> = Vec::new();
    let mut last_kbd: Option<Vec<u8>> = None;
    let mut seq: u32 = 0;

    while !stopped.load(Ordering::SeqCst) {
        // Grab newest frame.
        let frame = shared.lock().unwrap().clone();
        let frame = match frame {
            Some(f) => f,
            None => {
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
        };

        // (Re)create window when size changes.
        let needs_window = window.is_none()
            || window.as_ref().unwrap().get_size() != (frame.width, frame.height);
        if needs_window {
            window = Window::new(
                "jviewer",
                frame.width.max(1),
                frame.height.max(1),
                WindowOptions {
                    resize: false,
                    scale: minifb::Scale::X1,
                    ..WindowOptions::default()
                },
            )
            .map_err(|e| {
                eprintln!("window error: {}", e);
                std::process::exit(1);
            })
            .ok();
        }
        let win = window.as_mut().unwrap();

        // Convert RGB24 -> u32 (r<<16 | g<<8 | b).
        if frame.rgb.len() != frame.width * frame.height * 3 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            continue;
        }
        let mut buf: Vec<u32> = Vec::with_capacity(frame.width * frame.height);
        for px in frame.rgb.chunks_exact(3) {
            buf.push(((px[0] as u32) << 16) | ((px[1] as u32) << 8) | (px[2] as u32));
        }
        win.update_with_buffer(&buf, frame.width, frame.height).ok();

        // Forward input in live mode.
        if live {
            if let Some(sink) = sink {
                seq = send_input(win, sink, &frame, &mut pressed_keys, &mut last_kbd, seq);
            }
        }

        if !win.is_open() {
            stopped.store(true, Ordering::SeqCst);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Send keyboard/mouse HID reports for the current input state. Returns the new
/// sequence counter.
fn send_input(
    win: &Window,
    sink: &Arc<Mutex<TcpStream>>,
    frame: &FrameBuf,
    pressed: &mut Vec<Key>,
    last_kbd: &mut Option<Vec<u8>>,
    mut seq: u32,
) -> u32 {
    // --- keyboard: maintain a set of currently-down keys ---
    for k in win.get_keys_pressed(minifb::KeyRepeat::No) {
        if !pressed.contains(&k) {
            pressed.push(k);
        }
    }
    for k in win.get_keys_released() {
        pressed.retain(|&p| p != k);
    }

    // Build report from pressed keys (modifiers + up to 6 regular keys).
    let (modifiers, keys6): (u8, [u8; 6]) = build_keyboard(pressed);
    let report = KeyboardReport {
        modifiers,
        reserved: 0,
        keys: keys6,
        seq_num: seq,
    };
    let bytes = report.build(None);
    if last_kbd.as_ref() != Some(&bytes) {
        if let Ok(mut s) = sink.lock() {
            s.write_all(&bytes).ok();
        }
        *last_kbd = Some(bytes);
        seq = seq.wrapping_add(1);
    }

    // --- mouse: absolute position scaled to the video ---
    let (mw, mh) = win.get_size();
    if let Some((mx, my)) = win.get_mouse_pos(MouseMode::Clamp) {
        let x = mx * frame.width as f32 / mw.max(1) as f32;
        let y = my * frame.height as f32 / mh.max(1) as f32;
        let mut buttons = 0u8;
        if win.get_mouse_down(MouseButton::Left) {
            buttons |= 1;
        }
        if win.get_mouse_down(MouseButton::Right) {
            buttons |= 2;
        }
        if win.get_mouse_down(MouseButton::Middle) {
            buttons |= 4;
        }
        let wheel = win
            .get_scroll_wheel()
            .map(|(_, y)| y.clamp(-127.0, 127.0) as u8)
            .unwrap_or(0);
        let mrep = MouseReport {
            buttons,
            mode: mouse_mode::ABSOLUTE,
            x: x as f64,
            y: y as f64,
            screen_width: frame.width as f64,
            screen_height: frame.height as f64,
            wheel,
            seq_num: seq,
        };
        let mbytes = mrep.build(None);
        if let Ok(mut s) = sink.lock() {
            s.write_all(&mbytes).ok();
        }
        seq = seq.wrapping_add(1);
    }

    seq
}

/// Map currently-down keys into (modifiers, up to 6 key codes).
fn build_keyboard(keys: &[Key]) -> (u8, [u8; 6]) {
    let mut modifiers = 0u8;
    let mut codes: Vec<u8> = Vec::with_capacity(6);
    for k in keys {
        let code = hid_code(*k);
        if let Some(code) = code {
            if is_modifier(code) {
                modifiers |= modifier_bit(code);
            } else if codes.len() < 6 {
                codes.push(code);
            }
        }
    }
    let mut keys6 = [0u8; 6];
    for (i, c) in codes.iter().take(6).enumerate() {
        keys6[i] = *c;
    }
    (modifiers, keys6)
}

fn is_modifier(code: u8) -> bool {
    (0xE0..=0xE7).contains(&code)
}

fn modifier_bit(code: u8) -> u8 {
    match code {
        0xE0 => 0x01, // LeftCtrl
        0xE1 => 0x02, // LeftShift
        0xE2 => 0x04, // LeftAlt
        0xE3 => 0x08, // LeftSuper
        0xE4 => 0x10, // RightCtrl
        0xE5 => 0x20, // RightShift
        0xE6 => 0x40, // RightAlt
        0xE7 => 0x80, // RightSuper
        _ => 0,
    }
}

/// minifb `Key` -> USB HID keyboard usage code.
fn hid_code(k: Key) -> Option<u8> {
    Some(match k {
        Key::A => 0x04, Key::B => 0x05, Key::C => 0x06, Key::D => 0x07,
        Key::E => 0x08, Key::F => 0x09, Key::G => 0x0A, Key::H => 0x0B,
        Key::I => 0x0C, Key::J => 0x0D, Key::K => 0x0E, Key::L => 0x0F,
        Key::M => 0x10, Key::N => 0x11, Key::O => 0x12, Key::P => 0x13,
        Key::Q => 0x14, Key::R => 0x15, Key::S => 0x16, Key::T => 0x17,
        Key::U => 0x18, Key::V => 0x19, Key::W => 0x1A, Key::X => 0x1B,
        Key::Y => 0x1C, Key::Z => 0x1D,
        Key::Key1 => 0x1E, Key::Key2 => 0x1F, Key::Key3 => 0x20, Key::Key4 => 0x21,
        Key::Key5 => 0x22, Key::Key6 => 0x23, Key::Key7 => 0x24, Key::Key8 => 0x25,
        Key::Key9 => 0x26, Key::Key0 => 0x27,
        Key::Enter => 0x28, Key::Escape => 0x29, Key::Backspace => 0x2A, Key::Tab => 0x2B,
        Key::Space => 0x2C, Key::Minus => 0x2D, Key::Equal => 0x2E,
        Key::LeftBracket => 0x2F, Key::RightBracket => 0x30, Key::Backslash => 0x31,
        Key::Semicolon => 0x33, Key::Apostrophe => 0x34, Key::Backquote => 0x35,
        Key::Comma => 0x36, Key::Period => 0x37, Key::Slash => 0x38, Key::CapsLock => 0x39,
        Key::F1 => 0x3A, Key::F2 => 0x3B, Key::F3 => 0x3C, Key::F4 => 0x3D,
        Key::F5 => 0x3E, Key::F6 => 0x3F, Key::F7 => 0x40, Key::F8 => 0x41,
        Key::F9 => 0x42, Key::F10 => 0x43, Key::F11 => 0x44, Key::F12 => 0x45,
        Key::Insert => 0x49, Key::Home => 0x4A, Key::PageUp => 0x4B, Key::Delete => 0x4C,
        Key::End => 0x4D, Key::PageDown => 0x4E, Key::Right => 0x4F, Key::Left => 0x50,
        Key::Down => 0x51, Key::Up => 0x52,
        Key::NumPad0 => 0x62, Key::NumPad1 => 0x59, Key::NumPad2 => 0x5A,
        Key::NumPad3 => 0x5B, Key::NumPad4 => 0x5C, Key::NumPad5 => 0x5D,
        Key::NumPad6 => 0x5E, Key::NumPad7 => 0x5F, Key::NumPad8 => 0x60,
        Key::NumPad9 => 0x61, Key::NumPadDot => 0x63, Key::NumPadSlash => 0x54,
        Key::NumPadAsterisk => 0x55, Key::NumPadMinus => 0x56, Key::NumPadPlus => 0x57,
        Key::NumPadEnter => 0x58, Key::NumLock => 0x53, Key::ScrollLock => 0x47,
        Key::LeftShift => 0xE1, Key::RightShift => 0xE5, Key::LeftCtrl => 0xE0,
        Key::RightCtrl => 0xE4, Key::LeftAlt => 0xE2, Key::RightAlt => 0xE6,
        Key::LeftSuper => 0xE3, Key::RightSuper => 0xE7,
        _ => return None,
    })
}

fn parse_args(args: &[String]) -> (Option<String>, Option<u16>, Option<String>) {
    let mut host = None;
    let mut port = None;
    let mut file = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                i += 1;
                host = args.get(i).cloned();
            }
            "--port" => {
                i += 1;
                port = args.get(i).and_then(|p| p.parse().ok());
            }
            "-h" | "--help" => {
                eprintln!("usage:\n  jviewer-viewer --host <ip> --port <port>\n  jviewer-viewer <file.bin>");
                std::process::exit(0);
            }
            other if !other.starts_with("--") => file = Some(other.to_string()),
            _ => {}
        }
        i += 1;
    }
    (host, port, file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hid_letter_mapping() {
        assert_eq!(hid_code(Key::A), Some(0x04));
        assert_eq!(hid_code(Key::Z), Some(0x1D));
        assert_eq!(hid_code(Key::Enter), Some(0x28));
        assert_eq!(hid_code(Key::F1), Some(0x3A));
        assert_eq!(hid_code(Key::F12), Some(0x45));
        assert_eq!(hid_code(Key::Up), Some(0x52));
        assert_eq!(hid_code(Key::LeftShift), Some(0xE1));
        assert_eq!(hid_code(Key::Unknown), None);
    }

    #[test]
    fn modifiers_are_excluded_from_key_slots() {
        let keys = [Key::LeftShift, Key::A, Key::B];
        let (modifiers, slots) = build_keyboard(&keys);
        assert_eq!(modifiers, 0x02); // LeftShift
        assert_eq!(slots[0], 0x04); // A
        assert_eq!(slots[1], 0x05); // B
        assert_eq!(slots[2], 0);
    }

    #[test]
    fn max_six_key_slots() {
        let keys = [
            Key::A, Key::B, Key::C, Key::D, Key::E, Key::F, Key::G, Key::H,
        ];
        let (_, slots) = build_keyboard(&keys);
        assert_eq!(slots, [0x04, 0x05, 0x06, 0x07, 0x08, 0x09]);
    }

    #[test]
    fn decode_handles_short_payload() {
        let mut dec = Decoder::new();
        assert!(decode(vec![0u8; 10], &mut dec).is_none());
    }

    #[test]
    fn parse_args_host_port() {
        let args = vec![String::from("--host"), String::from("1.2.3.4"), String::from("--port"), String::from("5900")];
        let (h, p, f) = parse_args(&args);
        assert_eq!(h.as_deref(), Some("1.2.3.4"));
        assert_eq!(p, Some(5900));
        assert!(f.is_none());
    }

    #[test]
    fn parse_args_file() {
        let args = vec![String::from("capture.bin")];
        let (h, p, f) = parse_args(&args);
        assert!(h.is_none());
        assert!(p.is_none());
        assert_eq!(f.as_deref(), Some("capture.bin"));
    }
}

