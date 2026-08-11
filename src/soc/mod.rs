//! AMI **SOC** video codec — the proprietary codec used on newer AMI BMCs
//! (e.g. the AST2xxx series) for KVM video.
//!
//! This module is a faithful Rust port of `com.ami.kvm.jviewer.soc` and
//! `com.ami.kvm.jviewer.soc.video`:
//!
//! * [`VideoHeader`] — the 86-byte frame header.
//! * [`VideoEngineInfo`] — parsed per-frame variables.
//! * [`VideoEngineConfigs`] — the 8-byte engine configuration packet.
//! * [`huffman`] — the JPEG-style Huffman table structure.
//! * [`decoder`] — the full decoder: RC4 transport decryption, macro-block
//!   header parsing (VQ / JPEG / skip blocks), Huffman DCT decode, IDCT and
//!   YUV→RGB conversion, with the colour tables from `JTables`.

pub mod decoder;
pub mod huffman;
pub mod video_engine;
pub mod video_header;

pub use decoder::Decoder;
pub use video_engine::{VideoEngineConfigs, VideoEngineInfo};
pub use video_header::VideoHeader;

/// SOC control packet types (from `SOCIVTPPktHdr.java`).
pub mod soc_ivtp {
    pub const IVTP_HW_CURSOR: u16 = 4098;
    pub const IVTP_GET_VIDEO_ENGINE_CONFIGS: u16 = 4099;
    pub const IVTP_SET_VIDEO_ENGINE_CONFIGS: u16 = 4100;
}
