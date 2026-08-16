//! `jviewer-client` — a complete standalone KVM client for AMI JViewer BMCs.
//!
//! Performs the full flow the Java JViewer client does:
//!
//! 1. **Standalone login** — HTTPS to the BMC `/rpc/*.asp` interface to obtain
//!    the web-session token, KVM session token, privileges, and ports.
//! 2. **Connect** — single-port (tunnel through the web port, the modern
//!    default) or multi-port (direct to the KVM port), plain or trust-all TLS.
//! 3. **KVM session handshake** — reply to SessionAccepted with the web-token /
//!    validate / resume sequence; react to validation, encryption, and control
//!    messages.
//! 4. **Live video** — decode SOC frames to RGB24 and render them.
//! 5. **Input** — forward keyboard (full keycode table) and mouse as USB HID
//!    reports, encrypted once the session enables encryption.
//! 6. **Virtual media** (optional) — serve a CD-ROM ISO over the IUSB channel.
//!
//! ```text
//! jviewer-client --host <ip> --user <u> --password <p>
//! jviewer-client --host <ip> --user <u> --password <p> --cdrom install.iso
//! jviewer-client --host <ip> --token <web> --session-token <s> --port 7578   # skip login
//! jviewer-client --host <ip> --token <web> --session-token <s> --single-port --ssl
//! ```

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use jviewer::connection::{self, ConnectOptions};
use jviewer::hid::{KeyboardReport, MouseReport, mouse_mode};
use jviewer::keycodes;
use jviewer::session::{Session, SessionEvent};
use jviewer::soc::{Decoder, VideoEngineInfo, VideoHeader};
use jviewer::virtual_media::{VMediaOptions, VMediaSession};
use jviewer::websession::{self, WebSession};
use minifb::{Key, MouseButton, MouseMode, Window, WindowOptions};

/// A decoded frame ready for display.
#[derive(Clone)]
struct FrameBuf {
    width: usize,
    height: usize,
    rgb: Vec<u8>,
}

type Shared = Arc<Mutex<Option<FrameBuf>>>;

#[derive(Debug, Clone)]
struct Cli {
    host: String,
    user: Option<String>,
    password: Option<String>,
    token: Option<String>,
    session_token: Option<String>,
    port: Option<u16>,
    single_port: bool,
    ssl: bool,
    cdrom: Option<String>,
}

fn parse_args(args: &[String]) -> Result<Cli, String> {
    let mut c = Cli {
        host: String::new(),
        user: None,
        password: None,
        token: None,
        session_token: None,
        port: None,
        single_port: false,
        ssl: false,
        cdrom: None,
    };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].clone();
        let need = |arg: &str, idx: usize| -> Result<String, String> {
            args.get(idx).cloned().ok_or_else(|| format!("{arg} needs a value"))
        };
        match a.as_str() {
            "--host" => { i += 1; c.host = need(&a, i)?; }
            "--user" | "-u" => { i += 1; c.user = Some(need(&a, i)?); }
            "--password" | "-p" => { i += 1; c.password = Some(need(&a, i)?); }
            "--token" => { i += 1; c.token = Some(need(&a, i)?); }
            "--session-token" => { i += 1; c.session_token = Some(need(&a, i)?); }
            "--port" => { i += 1; c.port = Some(need(&a, i)?.parse().map_err(|_| "bad --port")?); }
            "--cdrom" => { i += 1; c.cdrom = Some(need(&a, i)?); }
            "--single-port" => c.single_port = true,
            "--ssl" => c.ssl = true,
            "-h" | "--help" => {
                println!(
                    "usage:\n  jviewer-client --host <ip> --user <u> --password <p> [--cdrom iso] [--single-port] [--ssl] [--port <p>]\n  \
                     jviewer-client --host <ip> --token <web> --session-token <s> [--port <p>] [--single-port] [--ssl]"
                );
                std::process::exit(0);
            }
            _ => return Err(format!("unknown argument: {a}")),
        }
        i += 1;
    }
    if c.host.is_empty() {
        return Err("missing --host".into());
    }
    let has_creds = c.user.is_some() && c.password.is_some();
    let has_tokens = c.token.is_some() && c.session_token.is_some();
    if !has_creds && !has_tokens {
        return Err("need either --user/--password or --token/--session-token".into());
    }
    Ok(c)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}\nrun with --help for usage");
            std::process::exit(2);
        }
    };

    // 1. Login (or use supplied tokens).
    let web = match login_or_tokens(&cli) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("login failed: {e}");
            std::process::exit(1);
        }
    };
    eprintln!(
        "login ok: web={} session={} single_port={} ssl={} kvm_port={} web_port={}",
        web.web_token.len(),
        web.session_token.len(),
        web.single_port,
        web.secure_channel,
        web.kvm_port,
        web.web_port
    );

    // 2. Connect the KVM video transport.
    let opts = build_connect(&cli, &web);
    let transport = match connection::connect_video(&opts) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("connect failed: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("video channel connected");

    // 3. Virtual media (optional) runs on its own thread.
    if let Some(iso) = cli.cdrom.clone() {
        let vm_cli = cli.clone();
        let vm_web = web.clone();
        std::thread::spawn(move || {
            let vopts = VMediaOptions {
                host: vm_cli.host.clone(),
                port: vm_web.cd_port,
                single_port_tunnel: vm_web.single_port,
                use_ssl: vm_web.secure_channel,
                web_token: vm_web.web_token.clone(),
                session_token: vm_web.session_token.clone(),
                image_path: iso,
            };
            match VMediaSession::start(&vopts) {
                Ok(mut vms) => {
                    eprintln!("virtual CD-ROM connected (port {})", vm_web.cd_port);
                    let _ = vms.serve_loop();
                    eprintln!("virtual CD-ROM session ended");
                }
                Err(e) => eprintln!("virtual CD-ROM failed: {e}"),
            }
        });
    }

    // 4. Session.
    let session = Arc::new(Mutex::new(Session::new(transport, &web)));
    let shared: Shared = Arc::new(Mutex::new(None));
    let stopped = Arc::new(AtomicBool::new(false));

    // Reader thread: poll the session, decode video, publish.
    {
        let session = session.clone();
        let shared = shared.clone();
        let stopped = stopped.clone();
        std::thread::spawn(move || {
            let mut decoder = Decoder::new();
            while !stopped.load(Ordering::SeqCst) {
                let events = {
                    let mut s = session.lock().unwrap();
                    match s.poll() {
                        Ok(ev) => ev,
                        Err(_) => break,
                    }
                };
                for ev in events {
                    match ev {
                        SessionEvent::Video(payload) => {
                            if let Some(fb) = decode(payload, &mut decoder) {
                                *shared.lock().unwrap() = Some(fb);
                            }
                        }
                        SessionEvent::SessionValidated => {
                            eprintln!("KVM session validated — redirection active");
                        }
                        SessionEvent::SessionClosed(code) => {
                            eprintln!("session closed (status={code})");
                            stopped.store(true, Ordering::SeqCst);
                        }
                        SessionEvent::VideoEngineConfigs(_) => {}
                        SessionEvent::HardwareCursor(_) => {}
                        SessionEvent::KeyboardLed(led) => {
                            eprintln!("keyboard LED status: {led:#04x}");
                        }
                        SessionEvent::Other(ty, _) => {
                            // Most control messages need no client action.
                            let _ = ty;
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
    }

    // 5. Window + input.
    run_window(&shared, &stopped, &session);
}

/// Obtain a `WebSession` from the CLI: either full login or supplied tokens.
fn login_or_tokens(cli: &Cli) -> Result<WebSession, String> {
    if let (Some(user), Some(pass)) = (&cli.user, &cli.password) {
        websession::login(&cli.host, connection::DEFAULT_SEC_WEB_PORT, user, pass)
    } else {
        Ok(WebSession {
            web_token: cli.token.clone().unwrap_or_default(),
            session_token: cli.session_token.clone().unwrap_or_default(),
            kvm_port: cli.port.unwrap_or(connection::DEFAULT_KVM_PORT),
            web_port: connection::DEFAULT_SEC_WEB_PORT,
            single_port: cli.single_port,
            secure_channel: cli.ssl,
            ..Default::default()
        })
    }
}

/// Build connection options from the CLI + login result.
fn build_connect(cli: &Cli, web: &WebSession) -> ConnectOptions {
    // In single-port mode the tunnel goes through the web port; the KVM port is
    // unused. Explicit --port overrides the KVM port in multi-port mode.
    let single_port = cli.single_port || web.single_port;
    let use_ssl = cli.ssl || web.secure_channel || single_port;
    ConnectOptions {
        host: cli.host.clone(),
        single_port,
        kvm_port: cli.port.unwrap_or(web.kvm_port),
        sec_web_port: web.web_port,
        use_ssl,
        web_token: web.web_token.clone(),
        service: "VIDEO".to_string(),
    }
}

/// Decode a single IVTP video payload into an RGB frame.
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

fn run_window(shared: &Shared, stopped: &AtomicBool, session: &Arc<Mutex<Session>>) {
    let mut window: Option<Window> = None;
    let mut pressed_keys: Vec<Key> = Vec::new();
    let mut last_kbd: Option<Vec<u8>> = None;
    let mut seq: u32 = 0;

    while !stopped.load(Ordering::SeqCst) {
        let frame = {
            let f = shared.lock().unwrap().clone();
            match f {
                Some(f) => f,
                None => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
            }
        };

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
                eprintln!("window error: {e}");
                std::process::exit(1);
            })
            .ok();
        }
        let win = window.as_mut().unwrap();

        let mut buf: Vec<u32> = Vec::with_capacity(frame.width * frame.height);
        for px in frame.rgb.chunks_exact(3) {
            buf.push(((px[0] as u32) << 16) | ((px[1] as u32) << 8) | (px[2] as u32));
        }
        win.update_with_buffer(&buf, frame.width, frame.height).ok();

        let s = session.clone();
        seq = send_input(win, &s, &frame, &mut pressed_keys, &mut last_kbd, seq);

        if !win.is_open() {
            stopped.store(true, Ordering::SeqCst);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Send keyboard/mouse HID reports for the current input state.
fn send_input(
    win: &Window,
    session: &Arc<Mutex<Session>>,
    frame: &FrameBuf,
    pressed: &mut Vec<Key>,
    last_kbd: &mut Option<Vec<u8>>,
    mut seq: u32,
) -> u32 {
    for k in win.get_keys_pressed(minifb::KeyRepeat::No) {
        if !pressed.contains(&k) {
            pressed.push(k);
        }
    }
    for k in win.get_keys_released() {
        pressed.retain(|&p| p != k);
    }

    let (modifiers, keys6) = build_keyboard(pressed);
    let report = KeyboardReport { modifiers, reserved: 0, keys: keys6, seq_num: seq };
    let plain = report.build(None);
    if last_kbd.as_ref() != Some(&plain) {
        // Build the correct payload (plaintext or encrypted) from the session's
        // cipher, then send it. `send_hid` sends whatever bytes we give it.
        let mut s = session.lock().unwrap();
        let payload = if s.encryption() {
            match s.km_crypt() {
                Some(c) => report.build(Some(c)),
                None => plain.clone(),
            }
        } else {
            plain.clone()
        };
        if let Err(e) = s.send_hid(&payload, None) {
            eprintln!("keyboard send failed: {e}");
        }
        drop(s);
        *last_kbd = Some(plain);
        seq = seq.wrapping_add(1);
    }

    // Mouse: absolute position scaled to the video.
    let (mw, mh) = win.get_size();
    if let Some((mx, my)) = win.get_mouse_pos(MouseMode::Clamp) {
        let x = mx * frame.width as f32 / mw.max(1) as f32;
        let y = my * frame.height as f32 / mh.max(1) as f32;
        let mut buttons = 0u8;
        if win.get_mouse_down(MouseButton::Left) { buttons |= 1; }
        if win.get_mouse_down(MouseButton::Right) { buttons |= 2; }
        if win.get_mouse_down(MouseButton::Middle) { buttons |= 4; }
        let wheel = win.get_scroll_wheel().map(|(_, y)| y.clamp(-127.0, 127.0) as u8).unwrap_or(0);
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
        let plain_m = mrep.build(None);
        let mut s = session.lock().unwrap();
        let payload = if s.encryption() {
            match s.km_crypt() {
                Some(c) => mrep.build(Some(c)),
                None => plain_m,
            }
        } else {
            plain_m
        };
        if let Err(e) = s.send_hid(&payload, None) {
            eprintln!("mouse send failed: {e}");
        }
        drop(s);
        seq = seq.wrapping_add(1);
    }

    seq
}

/// Build the keyboard report state from the set of currently-down keys.
fn build_keyboard(keys: &[Key]) -> (u8, [u8; 6]) {
    let mut modifiers = 0u8;
    let mut codes: Vec<u8> = Vec::with_capacity(6);
    for k in keys {
        // Convert minifb Key -> AWT VK code, then to HID usage.
        let (vk_code, vk_loc) = key_to_vk(*k);
        if let Some(bit) = keycodes::modifier_for_location(vk_code, vk_loc) {
            modifiers |= bit;
        } else if let Some(code) = keycodes::awt_to_hid(vk_code, vk_loc) {
            if codes.len() < 6 {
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

/// Map a minifb `Key` to an AWT key code + location (via the VK constants).
fn key_to_vk(k: Key) -> (i32, i32) {
    use keycodes::vk::*;
    let std = |v: i32| (v, keycodes::location::STANDARD);
    let num = |v: i32| (v, keycodes::location::NUMPAD);
    let left = |v: i32| (v, keycodes::location::LEFT);
    let right = |v: i32| (v, keycodes::location::RIGHT);
    match k {
        Key::A => std(A), Key::B => std(B), Key::C => std(C), Key::D => std(D),
        Key::E => std(E), Key::F => std(F), Key::G => std(G), Key::H => std(H),
        Key::I => std(I), Key::J => std(J), Key::K => std(K), Key::L => std(L),
        Key::M => std(M), Key::N => std(N), Key::O => std(O), Key::P => std(P),
        Key::Q => std(Q), Key::R => std(R), Key::S => std(S), Key::T => std(T),
        Key::U => std(U), Key::V => std(V), Key::W => std(W), Key::X => std(X),
        Key::Y => std(Y), Key::Z => std(Z),
        Key::Key1 => std(_1), Key::Key2 => std(_2), Key::Key3 => std(_3),
        Key::Key4 => std(_4), Key::Key5 => std(_5), Key::Key6 => std(_6),
        Key::Key7 => std(_7), Key::Key8 => std(_8), Key::Key9 => std(_9), Key::Key0 => std(_0),
        Key::Enter => std(ENTER), Key::Escape => std(ESCAPE), Key::Backspace => std(BACK_SPACE),
        Key::Tab => std(TAB), Key::Space => std(SPACE), Key::Minus => std(MINUS),
        Key::Equal => std(EQUALS), Key::LeftBracket => std(OPEN_BRACKET),
        Key::RightBracket => std(CLOSE_BRACKET), Key::Backslash => std(BACK_SLASH),
        Key::Semicolon => std(SEMICOLON), Key::Apostrophe => std(QUOTE),
        Key::Backquote => std(BACK_QUOTE), Key::Comma => std(COMMA),
        Key::Period => std(PERIOD), Key::Slash => std(SLASH), Key::CapsLock => std(CAPS_LOCK),
        Key::F1 => std(F1), Key::F2 => std(F2), Key::F3 => std(F3), Key::F4 => std(F4),
        Key::F5 => std(F5), Key::F6 => std(F6), Key::F7 => std(F7), Key::F8 => std(F8),
        Key::F9 => std(F9), Key::F10 => std(F10), Key::F11 => std(F11), Key::F12 => std(F12),
        Key::Insert => std(INSERT), Key::Home => std(HOME), Key::PageUp => std(PAGE_UP),
        Key::Delete => std(DELETE), Key::End => std(END), Key::PageDown => std(PAGE_DOWN),
        Key::Right => std(RIGHT), Key::Left => std(LEFT), Key::Down => std(DOWN), Key::Up => std(UP),
        Key::NumPad0 => num(96), Key::NumPad1 => num(97), Key::NumPad2 => num(98),
        Key::NumPad3 => num(99), Key::NumPad4 => num(100), Key::NumPad5 => num(101),
        Key::NumPad6 => num(102), Key::NumPad7 => num(103), Key::NumPad8 => num(104),
        Key::NumPad9 => num(105), Key::NumPadDot => num(110), Key::NumPadSlash => num(DIVIDE),
        Key::NumPadAsterisk => num(MULTIPLY), Key::NumPadMinus => num(SUBTRACT),
        Key::NumPadPlus => num(ADD), Key::NumPadEnter => num(ENTER), Key::NumLock => num(NUM_LOCK),
        Key::ScrollLock => std(SCROLL_LOCK), Key::Pause => std(PAUSE),
        Key::LeftShift => left(SHIFT), Key::RightShift => right(SHIFT),
        Key::LeftCtrl => left(CTRL), Key::RightCtrl => right(CTRL),
        Key::LeftAlt => left(ALT), Key::RightAlt => right(ALT),
        Key::LeftSuper => left(META), Key::RightSuper => right(META),
        _ => (0, keycodes::location::STANDARD),
    }
}
