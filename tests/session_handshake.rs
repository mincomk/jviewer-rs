//! End-to-end tests of the KVM session handshake against a mock BMC.
//!
//! A local TCP server plays the BMC role (per the decompiled `KVMClient` /
//! `JViewerApp`): it sends **type 23 (SessionAccepted)** and asserts the client
//! replies with **type 21 (web token)**, **type 18 (validate, 203-byte frame)**,
//! and **type 6 (resume)**; then it sends **type 19** (validation ok) and asserts
//! the client sends **type 34 (power)** and **type 40 (get user macro)**. It also
//! verifies the encryption toggle (type 15) flips the client to encrypted HID.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use jviewer::connection::{self, Transport};
use jviewer::ivtp::IvtpHeader;
use jviewer::session::{Session, SessionEvent};
use jviewer::websession::WebSession;

fn le_u16(b: &[u8]) -> u16 { u16::from_le_bytes([b[0], b[1]]) }
fn le_u32(b: &[u8]) -> u32 { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) }

/// Read one IVTP frame (header + body) from a stream, returning (type, status, body).
fn read_frame(s: &mut TcpStream) -> (u16, u16, Vec<u8>) {
    let mut hdr = [0u8; 8];
    s.read_exact(&mut hdr).unwrap();
    let ty = le_u16(&hdr[0..2]);
    let size = le_u32(&hdr[2..6]) as usize;
    let status = le_u16(&hdr[6..8]);
    // The type-18 validate frame is a special "full-frame" packet: the pktSize
    // field (203) includes the 8-byte header, so the payload is pktSize - 8.
    // Every other packet uses pktSize as the payload length after the header.
    let body_len = if ty == 18 { size.saturating_sub(8) } else { size };
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        s.read_exact(&mut body).unwrap();
    }
    (ty, status, body)
}

/// A minimal mock BMC KVM server.
struct MockBmc {
    listener: TcpListener,
    pub expected_web_token: String,
    pub expected_session_token: String,
    pub enable_encryption: bool,
}

impl MockBmc {
    fn start(web_token: &str, session_token: &str, enable_encryption: bool) -> (Self, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        (
            Self {
                listener,
                expected_web_token: web_token.to_string(),
                expected_session_token: session_token.to_string(),
                enable_encryption,
            },
            port,
        )
    }

    /// Run the BMC side of the handshake on a freshly accepted connection.
    /// Returns the frames the client sent (types), so the test can assert order.
    fn serve(&self) -> Vec<u16> {
        let (mut conn, _) = self.listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        let mut sent_types = Vec::new();

        // 1. Client connects and we send SessionAccepted (type 23).
        conn.write_all(&IvtpHeader::new(23, 0, 0).encode()).unwrap();
        conn.flush().unwrap();

        // 2. Expect type 21 (web token) with the token bytes in the body.
        {
            let (ty, status, body) = read_frame(&mut conn);
            assert_eq!(ty, 21, "expected GetWebToken after SessionAccepted");
            assert_eq!(status, 0);
            assert_eq!(
                String::from_utf8_lossy(&body),
                self.expected_web_token,
                "type-21 body should be the web token UTF-8"
            );
            sent_types.push(ty);
        }

        // 3. Expect type 18 (validate) — a 203-byte frame.
        {
            let (ty, status, body) = read_frame(&mut conn);
            assert_eq!(ty, 18, "expected ValidateVideoSession");
            assert_eq!(status, 0);
            // pktSize should be 203 (the whole frame incl. header). The body we
            // read is size bytes after the header. In the original the validate
            // frame is 203 bytes total; our reader strips the 8-byte header, so
            // body length should be 195.
            assert_eq!(body.len(), 195, "validate frame payload should be 195 bytes");
            assert_eq!(body[0], 0x00, "first payload byte is 0x00");
            // session token at the start of the payload (after the 0x00).
            let tok = &body[1..1 + self.expected_session_token.len()];
            assert_eq!(
                String::from_utf8_lossy(tok),
                self.expected_session_token,
                "session token embedded in validate frame"
            );
            sent_types.push(ty);
        }

        // 4. Expect type 6 (resume).
        {
            let (ty, status, body) = read_frame(&mut conn);
            assert_eq!(ty, 6, "expected ResumeRedirection");
            assert_eq!(status, 0);
            assert!(body.is_empty());
            sent_types.push(ty);
        }

        // 5. Optionally enable encryption (type 15).
        if self.enable_encryption {
            conn.write_all(&IvtpHeader::new(15, 0, 0).encode()).unwrap();
            conn.flush().unwrap();
        }

        // 6. Validate the video session (type 19, first body byte non-zero = ok).
        conn.write_all(&IvtpHeader::new(19, 1, 0).encode()).unwrap();
        conn.write_all(&[1u8]).unwrap();
        conn.flush().unwrap();

        // 7. Expect type 34 (power status) and type 40 (get user macro).
        for expected in [34u16, 40] {
            let (ty, status, body) = read_frame(&mut conn);
            assert_eq!(ty, expected, "expected control type {expected} after validation");
            assert_eq!(status, 0);
            assert!(body.is_empty());
            sent_types.push(ty);
        }

        sent_types
    }
}

#[test]
fn session_handshake_full_flow() {
    let (bmc, port) = MockBmc::start("webtok", "sess123", false);
    let handle = thread::spawn(move || bmc.serve());

    // Client side.
    let web = WebSession {
        web_token: "webtok".into(),
        session_token: "sess123".into(),
        ..Default::default()
    };

    let mut transport = Transport::Tcp(connection::connect_tcp("127.0.0.1", port).unwrap());
    connection::set_transport_read_timeout(&mut transport, Some(Duration::from_millis(50))).unwrap();
    let mut session = Session::new(transport, &web);

    // Poll until validated (with a timeout).
    let mut validated = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let events = session.poll().unwrap_or_default();
        for ev in events {
            if matches!(ev, SessionEvent::SessionValidated) {
                validated = true;
            }
        }
        if validated {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(validated, "session should be validated");

    let types_sent = handle.join().unwrap();
    assert_eq!(types_sent, vec![21, 18, 6, 34, 40]);
}

#[test]
fn session_enables_encryption_on_status() {
    let (bmc, port) = MockBmc::start("webtok", "sess123", true);
    let handle = thread::spawn(move || bmc.serve());

    let web = WebSession {
        web_token: "webtok".into(),
        session_token: "sess123".into(),
        ..Default::default()
    };
    let mut transport = Transport::Tcp(connection::connect_tcp("127.0.0.1", port).unwrap());
    connection::set_transport_read_timeout(&mut transport, Some(Duration::from_millis(50))).unwrap();
    let mut session = Session::new(transport, &web);

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut validated = false;
    while std::time::Instant::now() < deadline {
        let events = session.poll().unwrap_or_default();
        for ev in events {
            if matches!(ev, SessionEvent::SessionValidated) {
                validated = true;
            }
        }
        if session.encryption() && validated {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(session.encryption(), "encryption should be enabled after type-15");
    assert!(session.km_crypt().is_some(), "KMCrypt should be initialized");
    let _ = handle.join();
}

#[test]
fn session_parses_video_frame() {
    // Verify the session's IvptReader reassembles a fragmented video frame into
    // a SessionEvent::Video, using a synthetic stream (no live BMC needed).
    let web = WebSession {
        web_token: "webtok".into(),
        session_token: "sess".into(),
        ..Default::default()
    };

    // Use a full round-trip through a local TCP listener/connect pair so
    // Session::poll drives the reader for real.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut server, _) = listener.accept().unwrap();
        // Server: send a fragmented video frame (type 25) with fragment num
        // 0x8000 (last) and an 86-byte SOC header claiming 32x24.
        let mut frame = vec![0u8; 86 + 16];
        frame[13..15].copy_from_slice(&32u16.to_le_bytes()); // destination_mode_x
        frame[15..17].copy_from_slice(&24u16.to_le_bytes()); // destination_mode_y
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&IvtpHeader::new(25, (2 + frame.len()) as u32, 0).encode());
        pkt.extend_from_slice(&0x8000u16.to_le_bytes());
        pkt.extend_from_slice(&frame);
        server.write_all(&pkt).unwrap();
        server.flush().unwrap();
        // Keep the socket open a moment so the client can read.
        thread::sleep(Duration::from_millis(200));
    });

    let client = connection::connect_tcp("127.0.0.1", port).unwrap();
    client.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let mut session = Session::new(Transport::Tcp(client), &web);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut saw_video = false;
    while std::time::Instant::now() < deadline {
        let events = session.poll().unwrap_or_default();
        for ev in events {
            if matches!(ev, SessionEvent::Video(_)) {
                saw_video = true;
            }
        }
        if saw_video {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(saw_video, "should have received a video frame event");
    let _ = handle.join();
}
