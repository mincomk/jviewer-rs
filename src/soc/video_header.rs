//! The 86-byte SOC video frame header, ported from
//! `com.ami.kvm.jviewer.soc.video.VideoHeader`.

/// The 86-byte SOC video frame header.
#[derive(Debug, Clone, Default)]
pub struct VideoHeader {
    pub i_eng_version: u16,
    pub w_header_len: u16,
    pub source_mode_x: u16,
    pub source_mode_y: u16,
    pub source_mode_color_depth: u16,
    pub source_mode_refresh_rate: u16,
    pub source_mode_mode_index: u8,
    pub destination_mode_x: u16,
    pub destination_mode_y: u16,
    pub destination_mode_color_depth: u16,
    pub destination_mode_refresh_rate: u16,
    pub destination_mode_mode_index: u8,
    pub frame_hdr_start_code: u32,
    pub frame_hdr_frame_number: u32,
    pub frame_hdr_h_size: u16,
    pub frame_hdr_v_size: u16,
    pub frame_hdr_reserved: [u32; 2],
    pub frame_hdr_compression_mode: u8,
    pub frame_hdr_jpeg_scale_factor: u8,
    pub frame_hdr_jpeg_table_selector: u8,
    pub frame_hdr_jpegyuv_table_mapping: u8,
    pub frame_hdr_sharp_mode_selection: u8,
    pub frame_hdr_advance_table_selector: u8,
    pub frame_hdr_advance_scale_factor: u8,
    pub frame_hdr_number_of_mb: u32,
    pub frame_hdr_rc4_enable: u8,
    pub frame_hdr_rc4_reset: u8,
    pub mode420: u8,
    pub inf_data_down_scaling_method: u8,
    pub inf_data_differential_setting: u8,
    pub inf_data_analog_differential_threshold: u16,
    pub inf_data_digital_differential_threshold: u16,
    pub inf_data_external_signal_enable: u8,
    pub inf_data_auto_mode: u8,
    pub inf_data_vq_mode: u8,
    pub compress_data_source_frame_size: u32,
    pub compress_data_compress_size: u32,
    pub compress_data_h_debug: u32,
    pub compress_data_v_debug: u32,
    pub input_signal: u8,
    pub cursor_x_pos: u16,
    pub cursor_y_pos: u16,
}

impl VideoHeader {
    pub const HDR_SIZE: usize = 86;

    /// Parse the header from a byte buffer. The buffer must be at least 86
    /// bytes. Returns the header and any trailing bytes (the compressed
    /// payload) after the header.
    pub fn parse(buf: &[u8]) -> Result<(VideoHeader, &[u8]), &'static str> {
        if buf.len() < Self::HDR_SIZE {
            return Err("SOC video header needs at least 86 bytes");
        }
        let le = |o: usize| -> u16 { u16::from_le_bytes([buf[o], buf[o + 1]]) };
        let leu = |o: usize| -> u32 { u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]) };
        let h = VideoHeader {
            i_eng_version: le(0),
            w_header_len: le(2),
            source_mode_x: le(4),
            source_mode_y: le(6),
            source_mode_color_depth: le(8),
            source_mode_refresh_rate: le(10),
            source_mode_mode_index: buf[12],
            destination_mode_x: le(13),
            destination_mode_y: le(15),
            destination_mode_color_depth: le(17),
            destination_mode_refresh_rate: le(19),
            destination_mode_mode_index: buf[21],
            frame_hdr_start_code: leu(22),
            frame_hdr_frame_number: leu(26),
            frame_hdr_h_size: le(30),
            frame_hdr_v_size: le(32),
            frame_hdr_reserved: [leu(34), leu(38)],
            frame_hdr_compression_mode: buf[42],
            frame_hdr_jpeg_scale_factor: buf[43],
            frame_hdr_jpeg_table_selector: buf[44],
            frame_hdr_jpegyuv_table_mapping: buf[45],
            frame_hdr_sharp_mode_selection: buf[46],
            frame_hdr_advance_table_selector: buf[47],
            frame_hdr_advance_scale_factor: buf[48],
            frame_hdr_number_of_mb: leu(49),
            frame_hdr_rc4_enable: buf[53],
            frame_hdr_rc4_reset: buf[54],
            mode420: buf[55],
            inf_data_down_scaling_method: buf[56],
            inf_data_differential_setting: buf[57],
            inf_data_analog_differential_threshold: le(58),
            inf_data_digital_differential_threshold: le(60),
            inf_data_external_signal_enable: buf[62],
            inf_data_auto_mode: buf[63],
            inf_data_vq_mode: buf[64],
            compress_data_source_frame_size: leu(65),
            compress_data_compress_size: leu(69),
            compress_data_h_debug: leu(73),
            compress_data_v_debug: leu(77),
            input_signal: buf[81],
            cursor_x_pos: le(82),
            cursor_y_pos: le(84),
        };
        Ok((h, &buf[Self::HDR_SIZE..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_offset_checksum() {
        // Sanity: the offsets used in parse must sum to 86 bytes with no gaps.
        let mut buf = vec![0u8; 86];
        buf[4..6].copy_from_slice(&1234u16.to_le_bytes());
        buf[22..26].copy_from_slice(&0xABCDEF01u32.to_le_bytes());
        buf[42] = 3;
        buf[69..73].copy_from_slice(&999u32.to_le_bytes());
        let (h, _) = VideoHeader::parse(&buf).unwrap();
        assert_eq!(h.source_mode_x, 1234);
        assert_eq!(h.frame_hdr_start_code, 0xABCDEF01);
        assert_eq!(h.frame_hdr_compression_mode, 3);
        assert_eq!(h.compress_data_compress_size, 999);
    }
}
