//! IUSB virtual-media redirection protocol.
//!
//! Ports `com.ami.iusb.protocol.IUSBHeader`, `IUSBSCSI`, `RedirPacket` and the
//! wire framing from `PacketMaster`. This is the protocol used to redirect
//! CDROM / floppy / hard-disk images to the server's virtual USB device.

use std::io::Read;

/// The IUSB packet header (32 bytes), ported from `IUSBHeader.java`.
///
/// ```text
/// 0..8   signature  "IUSB    "
/// 8      major      (1)
/// 9      minor      (0)
/// 10     packetHeaderLen (32)
/// 11     headerChecksum
/// 12..16 dataPacketLen (u32 LE)
/// 16     serverCaps
/// 17     deviceType
/// 18     protocol
/// 19     direction
/// 20     deviceNumber
/// 21     interfaceNumber
/// 22     clientData
/// 23     Instance
/// 24..28 sequenceNumber (u32 LE)
/// 28..32 reserved
/// ```
#[derive(Debug, Clone, Default)]
pub struct IusbHeader {
    pub signature: [u8; 8],
    pub major: u8,
    pub minor: u8,
    pub packet_header_len: u8,
    pub header_checksum: u8,
    pub data_packet_len: u32,
    pub server_caps: u8,
    pub device_type: u8,
    pub protocol: u8,
    pub direction: u8,
    pub device_number: u8,
    pub interface_number: u8,
    pub client_data: u8,
    pub instance: u8,
    pub sequence_number: u32,
    pub reserved: [u8; 4],
}

impl IusbHeader {
    pub const LEN: usize = 32;

    pub fn new() -> Self {
        Self {
            signature: *b"IUSB    ",
            major: 1,
            minor: 0,
            packet_header_len: 32,
            ..Default::default()
        }
    }

    pub fn create_cdrom_header(data_len: u32) -> Self {
        let mut h = Self::new();
        h.data_packet_len = data_len;
        h.direction = 128;
        h.device_type = 5; // CDROM
        h.device_number = 0;
        h.interface_number = 0;
        h.protocol = 1;
        h
    }

    pub fn read_from<R: Read>(r: &mut R) -> std::io::Result<Self> {
        let mut b = [0u8; 32];
        r.read_exact(&mut b)?;
        let mut h = Self::new();
        h.signature.copy_from_slice(&b[0..8]);
        h.major = b[8];
        h.minor = b[9];
        h.packet_header_len = b[10];
        h.header_checksum = b[11];
        h.data_packet_len = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
        h.server_caps = b[16];
        h.device_type = b[17];
        h.protocol = b[18];
        h.direction = b[19];
        h.device_number = b[20];
        h.interface_number = b[21];
        h.client_data = b[22];
        h.instance = b[23];
        h.sequence_number = u32::from_le_bytes([b[24], b[25], b[26], b[27]]);
        h.reserved.copy_from_slice(&b[28..32]);
        Ok(h)
    }

    /// Serialize the header, computing the byte-11 checksum as
    /// `-(sum of all 32 bytes) & 0xFF`.
    pub fn write_to(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&self.signature);
        b[8] = self.major;
        b[9] = self.minor;
        b[10] = self.packet_header_len;
        b[11] = 0;
        b[12..16].copy_from_slice(&self.data_packet_len.to_le_bytes());
        b[16] = self.server_caps;
        b[17] = self.device_type;
        b[18] = self.protocol;
        b[19] = self.direction;
        b[20] = self.device_number;
        b[21] = self.interface_number;
        b[22] = self.client_data;
        b[23] = self.instance;
        b[24..28].copy_from_slice(&self.sequence_number.to_le_bytes());
        b[28..32].copy_from_slice(&self.reserved);
        let mut sum: u8 = 0;
        for v in b {
            sum = sum.wrapping_add(v);
        }
        b[11] = sum.wrapping_neg();
        b
    }
}

/// A parsed IUSB SCSI packet (from `IUSBSCSI.java`).
#[derive(Debug, Clone)]
pub struct IusbScsi {
    pub header: IusbHeader,
    /// The raw CDB + data (payload after the 32-byte header).
    pub data: Vec<u8>,
    /// `data[13]` — SCSI LBA-ish byte.
    pub lba: u8,
    /// `data[9]` — SCSI opcode.
    pub opcode: u8,
    /// When opcode == 241 (0xF1) and dataLen > 30: `data[30]` (connection status).
    pub connection_status: i32,
    /// When opcode == 241 and dataLen > 30: `data[31..55]` ASCII (other IP).
    pub other_ip: String,
}

impl IusbScsi {
    /// Parse a packet from a byte buffer that begins with the 32-byte IUSB
    /// header followed by the data payload.
    pub fn parse(buf: &[u8]) -> std::io::Result<Self> {
        if buf.len() < 32 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "IUSB packet too short",
            ));
        }
        let mut cur = buf;
        let header = IusbHeader::read_from(&mut cur)?;
        let data = cur.to_vec();
        let data_len = header.data_packet_len as usize;
        let mut s = IusbScsi {
            header,
            data,
            lba: 0,
            opcode: 0,
            connection_status: -1,
            other_ip: String::new(),
        };
        if s.data.len() > 13 {
            s.lba = s.data[13];
        }
        if s.data.len() > 9 {
            s.opcode = s.data[9];
        }
        if s.opcode == 241 && data_len > 30 && s.data.len() > 55 {
            s.connection_status = s.data[30] as i32;
            let ip = &s.data[31..55];
            s.other_ip = String::from_utf8_lossy(ip).trim().to_string();
        }
        Ok(s)
    }
}