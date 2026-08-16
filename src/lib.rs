//! `jviewer` — a from-scratch Rust reimplementation of the client‑side protocol
//! used by AMI's JViewer remote‑KVM viewer (the Java KVM client embedded in
//! Supermicro / ASRock / AMI BMC firmware).
//!
//! This crate implements the *wire protocol* layer only — it has no GUI. It is
//! organized into three protocol families that mirror the original jars:
//!
//! * [`ivtp`] — the IVTP packet framing used on the KVM/video socket
//!   (8‑byte little‑endian packet header, fragmentation, control/video
//!   readers, and the handshake messages such as session validation).
//! * [`hid`] and [`iusb`] — USB HID (keyboard/mouse) reports and the IUSB
//!   virtual‑media redirection protocol (CDROM / floppy / hard disk).
//! * [`soc`] — the AMI **SOC** video codec: 86‑byte frame header, JPEG‑style
//!   Huffman/quantization decode with the custom macro‑block scheme (VQ and
//!   JPEG blocks), RC4 transport decryption, and IDCT + YUV→RGB.
//!
//! `[crypt]` provides the two primitives the protocol needs: Blowfish‑ECB
//! (used to encrypt HID payloads when the session is encrypted) and RC4 (used
//! to decrypt the SOC video stream).
//!
//! Everything here was produced by decompiling `JViewer.jar` /
//! `JViewer-SOC.jar` (com.ami.*) and re‑expressing the protocol faithfully in
//! safe Rust. Numeric types are chosen so that signed‑byte and unsigned‑byte
//! behaviour matches the Java bytecode exactly (see [`soc`] for details).

pub mod connection;
pub mod crypt;
pub mod hid;
pub mod iusb;
pub mod ivtp;
pub mod jtables;
pub mod keycodes;
pub mod session;
pub mod soc;
pub mod virtual_media;
pub mod websession;

/// The number of bytes in a full IVTP packet header.
pub const IVTP_HDR_SIZE: usize = 8;
