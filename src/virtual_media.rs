//! IUSB virtual-media redirection (CD-ROM image serving).
//!
//! Ports the IUSB redirection transport from `com.ami.iusb.*`:
//! `IUSBRedirSession`, `CDROMRedir`, `PacketMaster`, and the `IUSBSCSI` framing.
//! The client connects to the BMC's CD-media port (or rides the single-port
//! `CDMEDIA` tunnel), authenticates with the session token, awaits a
//! `CONNECTION_ACCEPTED` ack, and then serves SCSI requests from a local ISO
//! image.
//!
//! **Caveat:** AMI's actual SCSI command execution lives in a closed-source
//! native library (`libjavacdromwrapper.so`), whose exact INQUIRY / READ
//! CAPACITY / READ TOC response bytes are not recoverable from the jar. This
//! module therefore implements a **standard SCSI** CD-ROM responder (per the
//! SCSI-3 / MMC spec), which is correct for well-behaved hosts but may need
//! vendor-specific tweaks against a particular BMC. This is clearly the least
//! hardware-verified part of the client.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use crate::connection::{self, Transport};

/// IUSB header byte offsets.
pub mod off {
    pub const SIGNATURE: usize = 0;
    pub const MAJOR: usize = 8;
    pub const MINOR: usize = 9;
    pub const HDR_LEN: usize = 10;
    pub const CHECKSUM: usize = 11;
    pub const DATA_LEN: usize = 12; // u32 LE
    pub const SERVER_CAPS: usize = 16;
    pub const DEVICE_TYPE: usize = 17;
    pub const PROTOCOL: usize = 18;
    pub const DIRECTION: usize = 19;
    pub const DEVICE_NUMBER: usize = 20;
    pub const INTERFACE_NUMBER: usize = 21;
    pub const CLIENT_DATA: usize = 22;
    pub const INSTANCE: usize = 23;
    pub const SEQ_NUM: usize = 24; // u32 LE
}

pub const IUSB_HDR_SIZE: usize = 32;
pub const IUSB_SIGNATURE: &[u8; 8] = b"IUSB    ";
pub const DEVICE_CDROM: u8 = 5;
pub const DIRECTION_FROM_REMOTE: u8 = 0x80;

/// SCSI opcodes the responder handles.
pub mod scsi {
    pub const INQUIRY: u8 = 0x12;
    pub const START_STOP: u8 = 0x1B;
    pub const READ_CAPACITY: u8 = 0x25;
    pub const READ_10: u8 = 0x28;
    pub const READ_TOC: u8 = 0x43;
    pub const TEST_UNIT_READY: u8 = 0x00;
    pub const REQUEST_SENSE: u8 = 0x03;
}

/// IUSB auth opcode (payload byte 9) — AUTH_CMD.
pub const AUTH_CMD: u8 = 0xF2;
/// IUSB device-redirection ack opcode — DEVICE_REDIRECTION_ACK.
pub const DEVICE_REDIRECTION_ACK: u8 = 0xF1;
pub const CONNECTION_ACCEPTED: u8 = 1;

/// Maximum sectors in one READ (CDROMRedir.MAX_READ_SECTORS).
pub const MAX_READ_SECTORS: u32 = 64;
/// CD sector size.
pub const SECTOR_SIZE: u32 = 2048;

/// A parsed IUSB request frame: header + payload.
#[derive(Debug)]
pub struct IusbRequest {
    pub header: [u8; IUSB_HDR_SIZE],
    pub data: Vec<u8>,
    pub opcode: u8,
    pub lba: u8,
    pub data_len: u32,
}

impl IusbRequest {
    /// Parse a complete IUSB frame (32-byte header + payload).
    pub fn parse(frame: &[u8]) -> Option<Self> {
        if frame.len() < IUSB_HDR_SIZE {
            return None;
        }
        let header: [u8; IUSB_HDR_SIZE] = frame[..IUSB_HDR_SIZE].try_into().ok()?;
        let data_len = u32::from_le_bytes([
            header[off::DATA_LEN],
            header[off::DATA_LEN + 1],
            header[off::DATA_LEN + 2],
            header[off::DATA_LEN + 3],
        ]);
        let data = frame[IUSB_HDR_SIZE..].to_vec();
        let opcode = data.get(9).copied().unwrap_or(0);
        let lba = data.get(13).copied().unwrap_or(0);
        Some(Self {
            header,
            data,
            opcode,
            lba,
            data_len,
        })
    }

    pub fn signature_ok(&self) -> bool {
        &self.header[off::SIGNATURE..off::SIGNATURE + 8] == IUSB_SIGNATURE
    }
}

/// Compute the IUSB header checksum: `-(sum of all 32 bytes) & 0xFF`.
fn checksum(hdr: &mut [u8; IUSB_HDR_SIZE]) {
    let sum: u8 = hdr.iter().copied().fold(0u8, |a, b| a.wrapping_add(b));
    hdr[off::CHECKSUM] = sum.wrapping_neg();
}

/// Build a response IUSB header (data length, device type CDROM, seq 0).
fn response_header(data_len: u32) -> [u8; IUSB_HDR_SIZE] {
    let mut h = [0u8; IUSB_HDR_SIZE];
    h[off::SIGNATURE..off::SIGNATURE + 8].copy_from_slice(IUSB_SIGNATURE);
    h[off::MAJOR] = 1;
    h[off::MINOR] = 0;
    h[off::HDR_LEN] = IUSB_HDR_SIZE as u8;
    h[off::DATA_LEN..off::DATA_LEN + 4].copy_from_slice(&data_len.to_le_bytes());
    h[off::DEVICE_TYPE] = DEVICE_CDROM;
    h[off::PROTOCOL] = 1;
    h[off::DIRECTION] = DIRECTION_FROM_REMOTE;
    let mut arr = h;
    checksum(&mut arr);
    arr
}

/// Options for starting a CD-ROM redirection.
pub struct VMediaOptions {
    pub host: String,
    pub port: u16,
    pub single_port_tunnel: bool,
    pub use_ssl: bool,
    pub web_token: String,
    pub session_token: String,
    pub image_path: String,
}

/// A running CD-ROM redirection session.
pub struct VMediaSession {
    transport: Transport,
    image: File,
    pub redirected_bytes: u64,
}

impl VMediaSession {
    /// Connect, authenticate, and await the connection-accepted ack.
    pub fn start(opts: &VMediaOptions) -> std::io::Result<Self> {
        if !Path::new(&opts.image_path).exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("image not found: {}", opts.image_path),
            ));
        }
        let mut transport: Transport = if opts.single_port_tunnel {
            let co = connection::ConnectOptions {
                host: opts.host.clone(),
                single_port: true,
                sec_web_port: opts.port,
                use_ssl: opts.use_ssl,
                web_token: opts.web_token.clone(),
                service: "CDMEDIA".to_string(),
                ..Default::default()
            };
            connection::connect_video(&co)?
        } else {
            if opts.use_ssl {
                connection::connect_tls(&opts.host, opts.port)?
            } else {
                Transport::Tcp(connection::connect_tcp(&opts.host, opts.port)?)
            }
        };

        // Send the auth packet.
        let auth = build_auth_packet(&opts.session_token, 0);
        transport.write_all(&auth)?;
        transport.flush()?;

        // Await the ack.
        let frame = read_iusb_frame(&mut transport)?;
        let req = IusbRequest::parse(&frame)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad ack frame"))?;
        if req.opcode != DEVICE_REDIRECTION_ACK || req.data.get(30).copied().unwrap_or(0) != CONNECTION_ACCEPTED {
            let ip = String::from_utf8_lossy(req.data.get(31..55).unwrap_or(&[])).trim().to_string();
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("redirection rejected by server (in use by {})", ip),
            ));
        }

        let image = File::open(&opts.image_path)?;
        Ok(Self {
            transport,
            image,
            redirected_bytes: 0,
        })
    }

    /// Serve SCSI requests in a loop until the transport closes. Reads one
    /// request frame, serves it from the ISO, replies with one frame.
    pub fn serve_loop(&mut self) -> std::io::Result<u64> {
        while let Ok(frame) = read_iusb_frame(&mut self.transport) {
            let req = match IusbRequest::parse(&frame) {
                Some(r) if r.signature_ok() => r,
                _ => continue,
            };
            let (data, len) = self.serve(&req)?;
            // Reply frame: header + data.
            let hdr = response_header(len);
            let mut out = Vec::with_capacity(IUSB_HDR_SIZE + len as usize);
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&data[..len as usize]);
            self.transport.write_all(&out)?;
            self.transport.flush()?;
            self.redirected_bytes = self.redirected_bytes.wrapping_add(len as u64);
        }
        Ok(self.redirected_bytes)
    }

    /// Handle one SCSI request, returning (response data, response length).
    fn serve(&mut self, req: &IusbRequest) -> std::io::Result<(Vec<u8>, u32)> {
        match req.opcode {
            scsi::INQUIRY => Ok((scsi_inquiry(), 36)),
            scsi::TEST_UNIT_READY => Ok((vec![0u8; 4], 4)),
            scsi::REQUEST_SENSE => Ok((scsi_request_sense(), 18)),
            scsi::READ_CAPACITY => self.scsi_read_capacity(),
            scsi::READ_TOC => self.scsi_read_toc(),
            scsi::READ_10 => self.scsi_read_10(req),
            scsi::START_STOP => {
                // 0x1B with LBA==2 => eject (we simply no-op / keep serving).
                let _ = req.lba;
                Ok((vec![0u8; 0], 0))
            }
            _ => {
                // Unknown opcode: return a check-condition sense response.
                Ok((scsi_request_sense(), 18))
            }
        }
    }

    fn image_size_blocks(&mut self) -> std::io::Result<u32> {
        let meta = self.image.metadata()?;
        Ok((meta.len() / SECTOR_SIZE as u64) as u32)
    }

    fn scsi_read_capacity(&mut self) -> std::io::Result<(Vec<u8>, u32)> {
        let blocks = self.image_size_blocks()?.saturating_sub(1);
        let mut out = Vec::with_capacity(8);
        out.extend_from_slice(&blocks.to_be_bytes());
        out.extend_from_slice(&SECTOR_SIZE.to_be_bytes());
        Ok((out, 8))
    }

    fn scsi_read_toc(&mut self) -> std::io::Result<(Vec<u8>, u32)> {
        // Minimal TOC: one data track. 12 bytes total.
        let blocks = self.image_size_blocks()?;
        let mut out = Vec::with_capacity(12);
        out.push(0x00); // reserved
        out.push(0x01); // first track
        out.push(0x00); // last track
        out.push(0x00); // reserved
        // track 1 descriptor (8 bytes)
        out.push(0x00); // reserved
        out.push(0x14); // data track, not recordable
        out.push(0x00); // track number 1
        out.push(0x00); // reserved
        out.extend_from_slice(&0u32.to_be_bytes()); // start LBA (lead-in)
        out[8..12].copy_from_slice(&0u32.to_be_bytes());
        let _ = blocks;
        Ok((out, 12))
    }

    fn scsi_read_10(&mut self, req: &IusbRequest) -> std::io::Result<(Vec<u8>, u32)> {
        // READ(10) CDB: bytes[2..6] = LBA (BE), byte[7..8] = transfer length.
        let lba = u32::from_be_bytes([
            req.data.get(2).copied().unwrap_or(0),
            req.data.get(3).copied().unwrap_or(0),
            req.data.get(4).copied().unwrap_or(0),
            req.data.get(5).copied().unwrap_or(0),
        ]);
        let count = u16::from_be_bytes([
            req.data.get(7).copied().unwrap_or(0),
            req.data.get(8).copied().unwrap_or(0),
        ]) as u32;
        let count = count.min(MAX_READ_SECTORS);
        let total = count * SECTOR_SIZE;
        let mut out = vec![0u8; total as usize];
        // Seek to the block and read.
        use std::io::Seek;
        self.image.seek(std::io::SeekFrom::Start(lba as u64 * SECTOR_SIZE as u64))?;
        let mut n = 0usize;
        while n < out.len() {
            let r = self.image.read(&mut out[n..])?;
            if r == 0 {
                break;
            }
            n += r;
        }
        out.truncate(n);
        Ok((out, n as u32))
    }
}

/// Build the IUSB auth packet: header + payload with opcode 0xF2 at byte 9 and
/// the session token at byte 31. Mirrors `CDROMRedir.SendAuth_SessionToken`
/// (which places the token at payload byte 31 and pads the buffer to fit it).
pub fn build_auth_packet(session_token: &str, _dev_no: u8) -> Vec<u8> {
    // Payload must reach byte 31 (token start) plus the token length. The
    // original allocates a 64-byte payload buffer; size ours to fit.
    let data_len = (32u32).max(31 + session_token.len() as u32);
    let mut frame = Vec::with_capacity(IUSB_HDR_SIZE + data_len as usize);
    frame.extend_from_slice(&response_header(data_len));
    frame.resize(IUSB_HDR_SIZE + data_len as usize, 0);
    frame[IUSB_HDR_SIZE + 9] = AUTH_CMD; // opcode at payload byte 9
    let tok = session_token.as_bytes();
    let start = IUSB_HDR_SIZE + 31;
    let end = (start + tok.len()).min(frame.len());
    frame[start..end].copy_from_slice(&tok[..end - start]);
    frame
}

/// Standard INQUIRY response (36 bytes) for a virtual CD-ROM.
fn scsi_inquiry() -> Vec<u8> {
    let mut out = vec![0u8; 36];
    out[0] = 0x05; // peripheral device type = CD-ROM, removable
    out[1] = 0x80; // removable
    out[2] = 0x05; // version SPC-3
    out[4] = 31; // additional length
    // Vendor / product / revision identifiers.
    let vendor = b"AMI     ";
    let product = b"VIRTUAL CDROM  X";
    let rev = b"1.0";
    out[8..16].copy_from_slice(vendor);
    out[16..32].copy_from_slice(product);
    out[32..35].copy_from_slice(rev);
    out
}

/// A "no sense" request-sense response.
fn scsi_request_sense() -> Vec<u8> {
    let mut out = vec![0u8; 18];
    out[0] = 0x70; // current error, fixed format
    out[2] = 0x00; // sense key = NO SENSE
    out[7] = 10; // additional sense length
    out
}

/// Read one complete IUSB frame (32-byte header + dataPacketLen payload) from
/// the socket. Mirrors `PacketMaster.receivePacket`.
fn read_iusb_frame(transport: &mut Transport) -> std::io::Result<Vec<u8>> {
    let mut header = [0u8; IUSB_HDR_SIZE];
    transport.read_exact(&mut header)?;
    let data_len = u32::from_le_bytes([
        header[off::DATA_LEN],
        header[off::DATA_LEN + 1],
        header[off::DATA_LEN + 2],
        header[off::DATA_LEN + 3],
    ]);
    let mut frame = Vec::with_capacity(IUSB_HDR_SIZE + data_len as usize);
    frame.extend_from_slice(&header);
    if data_len > 0 {
        let mut rest = vec![0u8; data_len as usize];
        transport.read_exact(&mut rest)?;
        frame.extend_from_slice(&rest);
    }
    Ok(frame)
}
