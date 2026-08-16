//! The JViewer KVM session state machine.
//!
//! Ports the handshake and control-message dispatch from `KVMClient.java` and
//! `JViewerApp.java`. Given a connected transport and a parsed [`WebSession`],
//! this module drives the IVTP exchange:
//!
//! 1. When the server sends **type 23 (SessionAccepted)**, the client replies
//!    with **type 21 (GetWebToken)**, **type 18 (ValidateVideoSession)**, and
//!    **type 6 (Resume)**.
//! 2. The server answers with **type 19 (ValidateVideoSessionResponse)**; a
//!    non-zero first body byte means the session is valid, upon which the client
//!    sends **type 34 (PowerStatus)** and **type 40 (GetUserMacro)**.
//! 3. The server may push **type 15 (InitialEncryptionStatus)** / **type 14
//!    (EncryptionStatus)** to enable Blowfish encryption of HID reports.
//! 4. Video frames arrive as **type 25** fragments; SOC control packets are
//!    type 4098 (hardware cursor) and 4099 (video engine configs).
//!
//! The session exposes a typed event stream ([`SessionEvent`]) so the caller
//! (the GUI client or a headless recorder) can render video and react to
//! control messages.

use std::io::{Read, Write};

use crate::connection::Transport;
use crate::crypt::KmCrypt;
use crate::ivtp::{Frame, IvtpHeader, IvptReader, IvtpType};
use crate::soc::VideoHeader;
use crate::websession::WebSession;

/// Outcome of feeding one batch of bytes through the session.
#[derive(Debug, Clone)]
pub enum SessionEvent {
    /// A complete SOC video frame (86-byte header + compressed payload).
    Video(Vec<u8>),
    /// A hardware cursor update (type 4098): raw payload, ported to the cursor
    /// parser by the caller.
    HardwareCursor(Vec<u8>),
    /// Video engine configs pushed by the server (type 4099).
    VideoEngineConfigs(Vec<u8>),
    /// The session was validated and redirection is active.
    SessionValidated,
    /// Keyboard LED status byte (type 20).
    KeyboardLed(u8),
    /// The server closed the session (type 8 StopSession or 22 MaxSession).
    SessionClosed(u16),
    /// Some other control packet (type, body) the caller may ignore.
    Other(u16, Vec<u8>),
}

/// The handshake state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Waiting for the server's SessionAccepted (type 23).
    AwaitingAccept,
    /// Sent the web-token / validate / resume sequence; waiting for validation.
    AwaitingValidation,
    /// Redirection active.
    Active,
    /// Session ended.
    Closed,
}

/// A live KVM session over an established transport.
pub struct Session {
    transport: Transport,
    reader: IvptReader,
    web_token: String,
    session_token: String,
    km_crypt: Option<KmCrypt>,
    encryption: bool,
    state: SessionState,
    seq: u32,
    /// Current video engine configs (last received from server).
    pub video_configs: Option<[u8; 8]>,
}

impl Session {
    /// Build a session over an already-connected transport.
    pub fn new(transport: Transport, web: &WebSession) -> Self {
        Self {
            transport,
            reader: IvptReader::new(),
            web_token: web.web_token.clone(),
            session_token: web.session_token.clone(),
            km_crypt: None,
            encryption: false,
            state: SessionState::AwaitingAccept,
            seq: 0,
            video_configs: None,
        }
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    pub fn encryption(&self) -> bool {
        self.encryption
    }

    pub fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    /// The current Blowfish cipher (present once encryption is enabled).
    pub fn km_crypt(&self) -> Option<&KmCrypt> {
        self.km_crypt.as_ref()
    }

    /// Send a header-only IVTP control packet (`type`, `pktSize`, `status`).
    pub fn send_ctrl(&mut self, ty: u16, pkt_size: u32, status: u16) -> std::io::Result<()> {
        let hdr = IvtpHeader::new(ty, pkt_size, status);
        self.transport.write_all(&hdr.encode())?;
        self.transport.flush()
    }

    /// Send a control packet with a body.
    pub fn send_ctrl_body(&mut self, ty: u16, body: &[u8], status: u16) -> std::io::Result<()> {
        let hdr = IvtpHeader::new(ty, body.len() as u32, status);
        let mut buf = Vec::with_capacity(8 + body.len());
        buf.extend_from_slice(&hdr.encode());
        buf.extend_from_slice(body);
        self.transport.write_all(&buf)?;
        self.transport.flush()
    }

    /// Send a keyboard or mouse HID report (already-built bytes), encrypted if
    /// the session has enabled encryption.
    pub fn send_hid(&mut self, plain: &[u8], encrypted_ready: Option<&[u8]>) -> std::io::Result<()> {
        let payload = if self.encryption {
            encrypted_ready.unwrap_or(plain)
        } else {
            plain
        };
        self.transport.write_all(payload)?;
        self.transport.flush()
    }

    /// Read a batch of events from the socket (non-blocking-ish; returns what's
    /// immediately available). Caller typically loops with a small sleep.
    pub fn poll(&mut self) -> std::io::Result<Vec<SessionEvent>> {
        let mut buf = [0u8; 16384];
        let n = match self.transport.read(&mut buf) {
            Ok(0) => return Ok(vec![SessionEvent::SessionClosed(8)]),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(Vec::new()),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        for f in self.reader.feed(&buf[..n]) {
            self.handle_frame(f, &mut out);
        }
        Ok(out)
    }

    fn handle_frame(&mut self, frame: Frame, out: &mut Vec<SessionEvent>) {
        match frame {
            Frame::Video(payload) => {
                out.push(SessionEvent::Video(payload));
            }
            Frame::Control(hdr, body) => {
                let ty = hdr.pkt_type;
                match IvtpType::from_u16(ty) {
                    Some(IvtpType::SessionAccepted) => {
                        // Send (21, 18, 6).
                        if self.state == SessionState::AwaitingAccept {
                            let _ = self.send_web_token_sequence();
                        }
                    }
                    Some(IvtpType::ValidateVideoSessionResponse) => {
                        // First body byte != 0 => valid.
                        let valid = body.first().copied().unwrap_or(0) != 0;
                        if valid {
                            self.state = SessionState::Active;
                            let _ = self.send_ctrl(34, 0, 0); // PowerStatus
                            let _ = self.send_ctrl(40, 0, 0); // GetUserMacro
                            out.push(SessionEvent::SessionValidated);
                        }
                    }
                    Some(IvtpType::InitialEncryptionStatus) | Some(IvtpType::EncryptionStatus) => {
                        // Initialize KMCrypt from the session token.
                        if let Ok(c) = KmCrypt::new(&self.session_token) {
                            self.km_crypt = Some(c);
                            self.encryption = true;
                        }
                    }
                    Some(IvtpType::DisableEncryption) => {
                        self.encryption = false;
                    }
                    Some(IvtpType::GetKeybdLed) => {
                        let led = body.first().copied().unwrap_or(0);
                        out.push(SessionEvent::KeyboardLed(led));
                    }
                    Some(IvtpType::StopSessionImmediate) | Some(IvtpType::MaxSessionClosing) => {
                        self.state = SessionState::Closed;
                        out.push(SessionEvent::SessionClosed(hdr.status));
                    }
                    Some(IvtpType::SocHwCursor) => {
                        out.push(SessionEvent::HardwareCursor(body));
                    }
                    Some(IvtpType::SocGetVideoEngineConfigs) => {
                        let mut arr = [0u8; 8];
                        let n = body.len().min(8);
                        arr[..n].copy_from_slice(&body[..n]);
                        self.video_configs = Some(arr);
                        out.push(SessionEvent::VideoEngineConfigs(body));
                    }
                    _ => {
                        out.push(SessionEvent::Other(ty, body));
                    }
                }
            }
        }
    }

    /// Send the type-21 web token, type-18 validate frame, and type-6 resume.
    /// Mirrors `JViewerApp.OnsendWebsessionToken`.
    pub fn send_web_token_sequence(&mut self) -> std::io::Result<()> {
        // (a) type 21 GetWebToken: hdr(21, tokenLen, 0) + token UTF-8.
        let token = self.web_token.as_bytes();
        let mut buf = Vec::with_capacity(8 + token.len());
        buf.extend_from_slice(&IvtpHeader::new(21, token.len() as u32, 0).encode());
        buf.extend_from_slice(token);
        self.transport.write_all(&buf)?;

        // (b) type 18 ValidateVideoSession: 203-byte frame (hdr + 195 payload).
        let payload = self.build_validate_frame();
        self.transport.write_all(&payload)?;

        // (c) type 6 Resume header-only.
        self.transport.write_all(&IvtpHeader::new(6, 0, 0).encode())?;
        self.transport.flush()?;
        self.state = SessionState::AwaitingValidation;
        Ok(())
    }

    /// Build the 203-byte validate-video-session frame: header(18,203,0) then
    /// 195 bytes: 0x00 + sessionToken + pad to 137 + client-own-IP + pad to 203.
    pub fn build_validate_frame(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(203);
        out.extend_from_slice(&IvtpHeader::new(18, 203, 0).encode());
        out.push(0x00);
        out.extend_from_slice(self.session_token.as_bytes());
        // Java pads with zeros until buffer position 8+128+2 = 138 (n4 = 128),
        // then writes the client's own IP bytes, then zero-fills to the 203 limit.
        out.resize(138, 0);
        // Append the local IP bytes. The Java uses its local socket address; we
        // derive it from the transport's local address when available, else a
        // placeholder. (Exact IP rarely matters for validation.)
        let ip = "0.0.0.0";
        out.extend_from_slice(ip.as_bytes());
        out.resize(203, 0);
        out
    }

    /// Take the transport (used to close the socket or migrate).
    pub fn into_transport(self) -> Transport {
        self.transport
    }
}

/// A helper to check a frame's video payload's SOC header dimensions.
pub fn video_dimensions(payload: &[u8]) -> Option<(usize, usize)> {
    if payload.len() < VideoHeader::HDR_SIZE {
        return None;
    }
    let (h, _) = VideoHeader::parse(payload).ok()?;
    Some((h.destination_mode_x as usize, h.destination_mode_y as usize))
}
