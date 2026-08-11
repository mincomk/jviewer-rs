//! Video engine configuration and per-frame info, ported from
//! `com.ami.kvm.jviewer.soc.video.VideoEngineConfigs` and `VideoEngineInfo`.

/// The 8-byte video engine configuration packet sent between client and BMC.
#[derive(Debug, Clone, Copy, Default)]
pub struct VideoEngineConfigs {
    pub differential_setting: u8,
    pub dct_quant_quality: u8,
    pub dct_quant_tbl_select: u8,
    pub sharp_mode_selection: u8,
    pub sharp_quant_quality: u8,
    pub sharp_quant_tbl_select: u8,
    pub compression_mode: u8,
    pub vga_dac: u8,
}

impl VideoEngineConfigs {
    pub const PKT_SIZE: usize = 8;

    pub fn parse(buf: &[u8]) -> Self {
        Self {
            differential_setting: buf[0],
            dct_quant_quality: buf[1],
            dct_quant_tbl_select: buf[2],
            sharp_mode_selection: buf[3],
            sharp_quant_quality: buf[4],
            sharp_quant_tbl_select: buf[5],
            compression_mode: buf[6],
            vga_dac: buf[7],
        }
    }

    pub fn encode(&self) -> [u8; 8] {
        [
            self.differential_setting,
            self.dct_quant_quality,
            self.dct_quant_tbl_select,
            self.sharp_mode_selection,
            self.sharp_quant_quality,
            self.sharp_quant_tbl_select,
            self.compression_mode,
            self.vga_dac,
        ]
    }
}

/// Per-frame video engine info (mirrors `VideoEngineInfo`).
#[derive(Debug, Clone, Default)]
pub struct VideoEngineInfo {
    pub i_eng_version: u16,
    pub source_x: u16,
    pub source_y: u16,
    pub destination_x: u16,
    pub destination_y: u16,
    pub compress_size: u32,
    pub rc4_enable: u8,
    pub rc4_reset: u8,
    pub mode420: u8,
    pub jpeg_scale_factor: u8,
    pub number_of_mb: u32,
    pub advance_scale_factor: u8,
    pub jpeg_table_selector: u8,
    pub advance_table_selector: u8,
    pub jpegyuv_table_mapping: u8,
    pub sharp_mode_selection: u8,
    pub compression_mode: u8,
    pub differential_setting: u8,
    pub analog_differential_threshold: u16,
    pub digital_differential_threshold: u16,
    pub auto_mode: u8,
    pub vq_mode: u8,
}

impl VideoEngineInfo {
    /// Build the engine info from a parsed [`VideoHeader`](super::video_header::VideoHeader) — mirrors
    /// `SOCFrameHdr.getFrameVariables()`.
    pub fn from_header(h: &super::VideoHeader) -> Self {
        Self {
            i_eng_version: h.i_eng_version,
            source_x: h.source_mode_x,
            source_y: h.source_mode_y,
            destination_x: h.destination_mode_x,
            destination_y: h.destination_mode_y,
            compress_size: h.compress_data_compress_size,
            rc4_enable: h.frame_hdr_rc4_enable,
            rc4_reset: h.frame_hdr_rc4_reset,
            mode420: h.mode420,
            jpeg_scale_factor: h.frame_hdr_jpeg_scale_factor,
            number_of_mb: h.frame_hdr_number_of_mb,
            advance_scale_factor: h.frame_hdr_advance_scale_factor,
            jpeg_table_selector: h.frame_hdr_jpeg_table_selector,
            advance_table_selector: h.frame_hdr_advance_table_selector,
            jpegyuv_table_mapping: h.frame_hdr_jpegyuv_table_mapping,
            sharp_mode_selection: h.frame_hdr_sharp_mode_selection,
            compression_mode: h.frame_hdr_compression_mode,
            differential_setting: h.inf_data_differential_setting,
            analog_differential_threshold: h.inf_data_analog_differential_threshold,
            digital_differential_threshold: h.inf_data_digital_differential_threshold,
            auto_mode: h.inf_data_auto_mode,
            vq_mode: h.inf_data_vq_mode,
        }
    }
}
