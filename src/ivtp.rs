//! IVTP packet layer — the framing used on the KVM/video TCP socket.
//!
//! This is a faithful Rust port of `com.ami.kvm.jviewer.kvmpkts`:
//! `IVTPPktHdr`, `HeaderReader`, `FragNumReader`, `FragReader`, `CtrlReader`,
//! `NullReader`, and the control-message dispatch from `KVMClient`.


/// IVTP control packet type codes (from `IVTPPktHdr.java`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum IvtpType {
    /// HID (keyboard/mouse) report.
    HidPkt = 1,
    SetBandwidth = 2,
    SetFps = 3,
    PauseRedirection = 4,
    RefreshVideoScreen = 5,
    ResumeRedirection = 6,
    SetCompressionType = 7,
    StopSessionImmediate = 8,
    BlankScreen = 9,
    GetUsbMouseMode = 10,
    GetFullScreen = 11,
    EnableEncryption = 12,
    DisableEncryption = 13,
    EncryptionStatus = 14,
    InitialEncryptionStatus = 15,
    BwDetectReq = 16,
    BwDetectResp = 17,
    ValidateVideoSession = 18,
    ValidateVideoSessionResponse = 19,
    GetKeybdLed = 20,
    GetWebToken = 21,
    MaxSessionClosing = 22,
    SessionAccepted = 23,
    MediaState = 24,
    /// Video frame (fragmented). Carries a 2-byte fragment number after the header.
    VideoFragment = 25,
    WebPreviewerSession = 26,
    WebPreviewerCaptureStatus = 27,
    SetMouseMode = 28,
    KvmSharing = 32,
    KvmSocketStatus = 33,
    PowerStatus = 34,
    PowerControlRequest = 35,
    PowerControlResponse = 36,
    ConfServiceStatus = 37,
    MouseMediaInfo = 38,
    GetActiveClients = 39,
    GetUserMacro = 40,
    SetUserMacro = 41,
    /// SOC: hardware cursor update.
    SocHwCursor = 4098,
    /// SOC: get video engine configs (server -> client).
    SocGetVideoEngineConfigs = 4099,
    /// SOC: set video engine configs (client -> server).
    SocSetVideoEngineConfigs = 4100,
}

impl IvtpType {
    pub fn from_u16(v: u16) -> Option<IvtpType> {
        use IvtpType::*;
        Some(match v {
            1 => HidPkt,
            2 => SetBandwidth,
            3 => SetFps,
            4 => PauseRedirection,
            5 => RefreshVideoScreen,
            6 => ResumeRedirection,
            7 => SetCompressionType,
            8 => StopSessionImmediate,
            9 => BlankScreen,
            10 => GetUsbMouseMode,
            11 => GetFullScreen,
            12 => EnableEncryption,
            13 => DisableEncryption,
            14 => EncryptionStatus,
            15 => InitialEncryptionStatus,
            16 => BwDetectReq,
            17 => BwDetectResp,
            18 => ValidateVideoSession,
            19 => ValidateVideoSessionResponse,
            20 => GetKeybdLed,
            21 => GetWebToken,
            22 => MaxSessionClosing,
            23 => SessionAccepted,
            24 => MediaState,
            25 => VideoFragment,
            26 => WebPreviewerSession,
            27 => WebPreviewerCaptureStatus,
            28 => SetMouseMode,
            32 => KvmSharing,
            33 => KvmSocketStatus,
            34 => PowerStatus,
            35 => PowerControlRequest,
            36 => PowerControlResponse,
            37 => ConfServiceStatus,
            38 => MouseMediaInfo,
            39 => GetActiveClients,
            40 => GetUserMacro,
            41 => SetUserMacro,
            4098 => SocHwCursor,
            4099 => SocGetVideoEngineConfigs,
            4100 => SocSetVideoEngineConfigs,
            _ => return None,
        })
    }
}

/// An IVTP packet header: 8 bytes, little-endian.
///
/// Layout (mirrors `IVTPPktHdr.array()`):
/// ```text
/// 0..2   type     (u16 LE)
/// 2..6   pktSize  (u32 LE)
/// 6..8   status   (u16 LE)
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IvtpHeader {
    pub pkt_type: u16,
    pub pkt_size: u32,
    pub status: u16,
}

impl IvtpHeader {
    pub const SIZE: usize = 8;

    pub fn new(pkt_type: u16, pkt_size: u32, status: u16) -> Self {
        Self { pkt_type, pkt_size, status }
    }

    pub fn encode(&self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0..2].copy_from_slice(&self.pkt_type.to_le_bytes());
        b[2..6].copy_from_slice(&self.pkt_size.to_le_bytes());
        b[6..8].copy_from_slice(&self.status.to_le_bytes());
        b
    }

    /// Parse a header from the first 8 bytes of a buffer (does not advance it).
    pub fn decode(buf: &[u8]) -> Self {
        assert!(buf.len() >= 8, "IVTP header needs 8 bytes");
        Self {
            pkt_type: u16::from_le_bytes([buf[0], buf[1]]),
            pkt_size: u32::from_le_bytes([buf[2], buf[3], buf[4], buf[5]]),
            status: u16::from_le_bytes([buf[6], buf[7]]),
        }
    }

    pub fn to_ivtp_type(&self) -> Option<IvtpType> {
        IvtpType::from_u16(self.pkt_type)
    }
}

/// Outcome of parsing a single frame from the stream.
#[derive(Debug, Clone)]
pub enum Frame {
    /// A control message with a (possibly empty) body.
    Control(IvtpHeader, Vec<u8>),
    /// A complete video frame (all fragments reassembled). The buffer contains
    /// the payload only (the 8-byte header + 2-byte fragment number are gone).
    Video(Vec<u8>),
}

/// A push-down state-machine reader that reconstructs IVTP packets from a TCP
/// byte stream. Ports the `HeaderReader`/`FragNumReader`/`FragReader`/
/// `CtrlReader`/`NullReader` state machine of `KVMClient`.
///
/// Feed it bytes with [`IvptReader::feed`]; it yields either complete control
/// packets or complete video frames. The `Video` payload is the raw compressed
/// buffer consumed by the SOC decoder. `status` of the *last* fragment is
/// carried through in the video frame's trailing fragment number handling
/// (bit 0x8000 == last fragment).
pub struct IvptReader {
    state: State,
    /// The currently-being-parsed packet header.
    hdr: IvtpHeader,
    /// Fragment number of the current video frame.
    frag_num: u16,
    /// Reassembly buffer for fragmented video frames.
    frame: Vec<u8>,
    /// Control message body buffer.
    ctrl: Vec<u8>,
    ctrl_len: usize,
    /// Raw header bytes being accumulated.
    hdr_buf: [u8; 8],
    /// Bytes of hdr_buf already filled.
    hdr_ix: usize,
    /// Raw fragment-number bytes being accumulated.
    frag_num_buf: [u8; 2],
    /// Bytes already read into the current payload stage (frag-num / frag / ctrl / null).
    payload_ix: usize,
}

enum State {
    Header,
    FragNum,
    Frag,
    Ctrl,
    /// Bandwidth-detect: read `pkt_size * num_reads` bytes and discard.
    Null,
}

impl Default for IvptReader {
    fn default() -> Self {
        Self::new()
    }
}

impl IvptReader {
    /// Largest single frame we accept (MAX_FRAGMENT_SIZE in KVMClient).
    pub const MAX_FRAGMENT_SIZE: usize = 4608000;

    pub fn new() -> Self {
        Self {
            state: State::Header,
            hdr: IvtpHeader::new(0, 0, 0),
            frag_num: 0,
            frame: Vec::new(),
            ctrl: Vec::new(),
            ctrl_len: 0,
            hdr_buf: [0u8; 8],
            hdr_ix: 0,
            frag_num_buf: [0u8; 2],
            payload_ix: 0,
        }
    }

    pub fn is_idle(&self) -> bool {
        matches!(self.state, State::Header)
    }

    /// Feed a chunk of raw socket bytes and collect any complete frames.
    /// Returns frames in order. The reader keeps its own internal state, so a
    /// single logical packet may span multiple `feed` calls.
    pub fn feed(&mut self, data: &[u8]) -> Vec<Frame> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < data.len() {
            match self.state {
                State::Header => {
                    let take = (8 - self.hdr_ix).min(data.len() - pos);
                    self.hdr_buf[self.hdr_ix..self.hdr_ix + take]
                        .copy_from_slice(&data[pos..pos + take]);
                    pos += take;
                    self.hdr_ix += take;
                    if self.hdr_ix == 8 {
                        self.hdr = IvtpHeader::decode(&self.hdr_buf);
                        self.hdr_ix = 0;
                        self.dispatch_header(&mut out);
                    }
                }
                State::FragNum => {
                    let take = (2 - self.payload_ix).min(data.len() - pos);
                    let start = self.payload_ix;
                    self.frag_num_buf[start..start + take]
                        .copy_from_slice(&data[pos..pos + take]);
                    pos += take;
                    self.payload_ix += take;
                    if self.payload_ix >= 2 {
                        self.frag_num = u16::from_le_bytes(self.frag_num_buf);
                        self.payload_ix = 0;
                        self.begin_frag();
                    }
                }
                State::Frag => {
                    // This fragment carries pkt_size-2 payload bytes; they are
                    // appended to the running frame buffer. The frame buffer is
                    // reset when frag_num's low 15 bits == 0 (first fragment).
                    let this_frag_total = self.hdr.pkt_size.saturating_sub(2) as usize;
                    let need = this_frag_total - self.payload_ix;
                    let take = need.min(data.len() - pos);
                    self.frame.extend_from_slice(&data[pos..pos + take]);
                    pos += take;
                    self.payload_ix += take;
                    if self.payload_ix >= this_frag_total {
                        if (self.frag_num & 0x8000) != 0 {
                            // last fragment -> whole frame
                            out.push(Frame::Video(std::mem::take(&mut self.frame)));
                        }
                        self.state = State::Header;
                    }
                }
                State::Ctrl => {
                    let need = self.ctrl_len - self.payload_ix;
                    let take = need.min(data.len() - pos);
                    let start = self.ctrl.len();
                    self.ctrl.resize(start + take, 0);
                    self.ctrl[start..start + take].copy_from_slice(&data[pos..pos + take]);
                    pos += take;
                    self.payload_ix += take;
                    if self.payload_ix >= self.ctrl_len {
                        out.push(Frame::Control(self.hdr, std::mem::take(&mut self.ctrl)));
                        self.state = State::Header;
                    }
                }
                State::Null => {
                    // discard pkt_size bytes
                    let need = self.hdr.pkt_size as usize - self.payload_ix;
                    let take = need.min(data.len() - pos);
                    pos += take;
                    self.payload_ix += take;
                    if self.payload_ix >= self.hdr.pkt_size as usize {
                        self.state = State::Header;
                    }
                }
            }
        }
        out
    }

    fn dispatch_header(&mut self, out: &mut Vec<Frame>) {
        let ty = self.hdr.pkt_type;
        let size = self.hdr.pkt_size as usize;
        if ty == 25 {
            // Video fragment
            self.state = State::FragNum;
            self.payload_ix = 0;
            self.frag_num = 0;
        } else if ty == 17 {
            // BW detect: read pkt_size bytes, discard.
            self.state = State::Null;
            self.payload_ix = 0;
        } else {
            // control message (possibly SOC control like hw-cursor 4098 / configs 4099)
            if size == 0 {
                out.push(Frame::Control(self.hdr, Vec::new()));
                self.state = State::Header;
            } else {
                self.state = State::Ctrl;
                self.ctrl = Vec::with_capacity(size);
                self.ctrl_len = size;
                self.payload_ix = 0;
            }
        }
    }

    fn begin_frag(&mut self) {
        let size = self.hdr.pkt_size as usize;
        self.state = State::Frag;
        self.payload_ix = 0;
        // If this is the first fragment of a new frame (low 15 bits == 0),
        // start a fresh reassembly buffer (mirrors FragReader.initialize()).
        if (self.frag_num & 0x7FFF) == 0 {
            self.frame.clear();
        }
        if self.frame.capacity() == 0 {
            self.frame = Vec::with_capacity(size.min(Self::MAX_FRAGMENT_SIZE));
        }
    }
}
