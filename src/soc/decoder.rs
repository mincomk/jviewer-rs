//! The SOC video decoder — a faithful port of
//! `com.ami.kvm.jviewer.soc.video.Decoder`.
//!
//! The compressed frame (after the 86-byte header) is treated as a stream of
//! big-endian 32-bit words (`MakeIntArray`), optionally decrypted with RC4,
//! then parsed as a bit-stream of macro-blocks. Each macro-block is either a
//! **VQ** block (indexed palette of up to 4 colours), a **JPEG** block
//! (Huffman-coded 8×8 DCT coefficients, then IDCT), or a skip/pass-2 block.
//!
//! The decoder is transcribed directly from the Java bytecode, preserving its
//! exact semantics: the macro-block start-code → block-type mapping, the
//! `dezigzag` ordering, the fixed-point IDCT constants, and the signed-byte /
//! unsigned-byte handling of the quantization and colour tables. Output is
//! written as RGB24 (`w*h*3` bytes) into a caller-provided buffer.

#![allow(clippy::needless_range_loop)]

use crate::crypt::Rc4;
use crate::jtables::tables;
use crate::soc::huffman::HuffmanTable;
use crate::soc::video_engine::VideoEngineInfo;
/// Colour cache for VQ blocks.
#[derive(Clone, Copy)]
struct ColorCache {
    color: [u64; 4],
    index: [u16; 4],
    bitmap_bits: u8,
}

/// The SOC video decoder.
pub struct Decoder {
    // bit-buffer state (mirrors m_RecvBuffer[0..1], _index, m_newbits)
    words: Vec<u32>,
    idx: usize,
    newbits: i32,
    b0: u32,
    b1: u32,

    neg_pow2: [i16; 17],
    m_htdc: [HuffmanTable; 4],
    m_htac: [HuffmanTable; 4],
    m_qt: [[i64; 64]; 4],
    m_dct_coeff: [i32; 384],
    workspace: [i32; 64],
    yuv_tile: [u16; 768],
    // colour-space tables
    rgb_of_y: [i32; 256],
    rgb_of_cr_to_r: [i32; 256],
    rgb_of_cb_to_b: [i32; 256],
    rgb_of_cr_to_g: [i32; 256],
    rgb_of_cb_to_g: [i32; 256],
    range_limit: [u8; 1408],
    m_vq: ColorCache,
    // rc4
    rc4: Option<Rc4>,
    rc4_initialized: bool,
    // per-frame
    m_mode420: u8,
    m_yuv_tile420: [[u16; 64]; 4],
    previous_yuv: Vec<i32>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    pub fn new() -> Self {
        let mut d = Self {
            words: Vec::new(),
            idx: 0,
            newbits: 0,
            b0: 0,
            b1: 0,
            neg_pow2: [0; 17],
            m_htdc: Default::default(),
            m_htac: Default::default(),
            m_qt: [[0; 64]; 4],
            m_dct_coeff: [0; 384],
            workspace: [0; 64],
            yuv_tile: [0; 768],
            rgb_of_y: [0; 256],
            rgb_of_cr_to_r: [0; 256],
            rgb_of_cb_to_b: [0; 256],
            rgb_of_cr_to_g: [0; 256],
            rgb_of_cb_to_g: [0; 256],
            range_limit: [0; 1408],
            m_vq: ColorCache { color: [0; 4], index: [0; 4], bitmap_bits: 0 },
            rc4: None,
            rc4_initialized: false,
            m_mode420: 1,
            m_yuv_tile420: [[0; 64]; 4],
            previous_yuv: Vec::new(),
        };
        for n in 1..17usize {
            d.neg_pow2[n] = (1i32 - (1i32 << n)) as i16;
        }
        d.init_color_table();
        d.init_range_limit_table();
        d.init_huffman_table();
        d
    }

    /// Top-level decode: convert the compressed byte payload to words, apply
    /// RC4 if the frame header says so, then decode into `out` (RGB24).
    pub fn decode_frame(&mut self, info: &VideoEngineInfo, compressed: &[u8], out: &mut [u8]) {
        let mut words = make_int_array(compressed);
        if info.rc4_enable == 1 {
            if !self.rc4_initialized {
                self.rc4 = Some(Rc4::new(crate::crypt::SOC_RC4_KEY));
                self.rc4_initialized = true;
            }
            // RC4 over the packed big-endian bytes of the first `compress_size`
            // bytes (i.e. `compress_size/4` words).
            let n_words = (info.compress_size as usize).min(words.len());
            if let Some(rc4) = self.rc4.as_mut() {
                // Decrypt per-byte over the whole word buffer's bytes.
                for w in words.iter_mut().take(n_words) {
                    let mut bytes = w.to_be_bytes();
                    rc4.apply(&mut bytes);
                    *w = u32::from_be_bytes(bytes);
                }
            }
        }
        self.decode_words(info, &words, out);
    }

    /// Decode from a word buffer (already RC4-decrypted if applicable).
    /// Mirrors `Decoder.decode(VideoEngineInfo, int[])`.
    pub fn decode_words(&mut self, info: &VideoEngineInfo, words: &[u32], out: &mut [u8]) {
        let mut m_vq = self.m_vq;
        for (i, s) in m_vq.index.iter_mut().enumerate() {
            *s = i as u16;
        }
        m_vq.color[0] = 32896;
        m_vq.color[1] = 0xFF8080;
        m_vq.color[2] = 0x808080;
        m_vq.color[3] = 0xC08080;

        let width = info.source_x as usize;
        let height = info.source_y as usize;
        let real_width = width;
        let real_height = height;
        self.m_mode420 = info.mode420;
        let tile = if self.m_mode420 == 1 { 16usize } else { 8 };
        let mut tmp_width = info.destination_x as usize;
        let mut tmp_height = info.destination_y as usize;
        if !tmp_width.is_multiple_of(tile) {
            tmp_width += tile - tmp_width % tile;
        }
        if !tmp_height.is_multiple_of(tile) {
            tmp_height += tile - tmp_height % tile;
        }
        let total_mb = info.number_of_mb as usize;

        // ---- quantization tables ----
        let scale = 16i32;
        let selector = info.jpeg_table_selector as usize;
        let advance_selector = info.advance_table_selector as usize;
        self.load_luma_qt(0, selector, scale);
        self.load_chroma_qt(1, selector, scale, info.jpegyuv_table_mapping == 1);
        self.load_luma_qt(2, advance_selector, scale);
        self.load_chroma_qt(3, advance_selector, scale, info.jpegyuv_table_mapping == 1);

        // ---- bit buffer setup (Java: _index = 2, m_newbits = 32) ----
        self.words = words.to_vec();
        self.idx = 2;
        self.newbits = 32;
        self.b0 = words.first().copied().unwrap_or(0);
        self.b1 = words.get(1).copied().unwrap_or(0);

        let frame3 = real_width * real_height * 3;
        if self.previous_yuv.len() < frame3 {
            self.previous_yuv.resize(frame3, 0);
        }

        let end_index = (info.compress_size as usize).saturating_div(4);
        let mut txb = 0usize;
        let mut tyb = 0usize;
        let mut dc_y = 0i32;
        let mut dc_cb = 0i32;
        let mut dc_cr = 0i32;

        let mut block_count = 0usize;
        let mut safety = 0usize;
        loop {
            let code = (self.b0 >> 28) & 0xF;
            match code {
                0 => {
                    // code 0 -> JPEG block (VQ_BLOCK_START name misleading)
                    self.skip_kbits(4);
                    self.decompress_jpeg(
                        txb, tyb, 0, &mut dc_y, &mut dc_cb, &mut dc_cr, out, real_width,
                        real_height, &mut m_vq,
                    );
                    self.move_block_index(&mut txb, &mut tyb, tmp_width, tmp_height, self.m_mode420);
                }
                8 => {
                    // JPEG skip with explicit position
                    txb = ((self.b0 & 0xFF00000) >> 20) as usize;
                    tyb = ((self.b0 & 0xFF000) >> 12) as usize;
                    self.skip_kbits(20);
                    self.decompress_jpeg(
                        txb, tyb, 0, &mut dc_y, &mut dc_cb, &mut dc_cr, out, real_width,
                        real_height, &mut m_vq,
                    );
                    self.move_block_index(&mut txb, &mut tyb, tmp_width, tmp_height, self.m_mode420);
                }
                2 => {
                    // code 2 -> JPEG pass-2 block (differential)
                    self.skip_kbits(4);
                    self.decompress_jpeg_pass2(
                        txb, tyb, 2, &mut dc_y, &mut dc_cb, &mut dc_cr, out, real_width,
                        real_height,
                    );
                    self.move_block_index(&mut txb, &mut tyb, tmp_width, tmp_height, self.m_mode420);
                }
                10 => {
                    // JPEG pass-2 skip
                    txb = ((self.b0 & 0xFF00000) >> 20) as usize;
                    tyb = ((self.b0 & 0xFF000) >> 12) as usize;
                    self.skip_kbits(20);
                    self.decompress_jpeg_pass2(
                        txb, tyb, 2, &mut dc_y, &mut dc_cb, &mut dc_cr, out, real_width,
                        real_height,
                    );
                    self.move_block_index(&mut txb, &mut tyb, tmp_width, tmp_height, self.m_mode420);
                }
                4 => {
                    // LOW_JPEG_NO_SKIP
                    self.skip_kbits(4);
                    self.decompress_jpeg(
                        txb, tyb, 2, &mut dc_y, &mut dc_cb, &mut dc_cr, out, real_width,
                        real_height, &mut m_vq,
                    );
                    self.move_block_index(&mut txb, &mut tyb, tmp_width, tmp_height, self.m_mode420);
                }
                12 => {
                    // LOW_JPEG_SKIP
                    txb = ((self.b0 & 0xFF00000) >> 20) as usize;
                    tyb = ((self.b0 & 0xFF000) >> 12) as usize;
                    self.skip_kbits(20);
                    self.decompress_jpeg(
                        txb, tyb, 2, &mut dc_y, &mut dc_cb, &mut dc_cr, out, real_width,
                        real_height, &mut m_vq,
                    );
                    self.move_block_index(&mut txb, &mut tyb, tmp_width, tmp_height, self.m_mode420);
                }
                5 | 13 => {
                    // VQ no-skip (5) / skip (13) 1-colour
                    if code == 5 {
                        self.skip_kbits(4);
                    } else {
                        txb = ((self.b0 & 0xFF00000) >> 20) as usize;
                        tyb = ((self.b0 & 0xFF000) >> 12) as usize;
                        self.skip_kbits(20);
                    }
                    m_vq.bitmap_bits = 0;
                    self.read_vq_colors(&mut m_vq, 1);
                    self.decompress_vq(txb, tyb, &mut m_vq, out, real_width, real_height);
                    self.move_block_index(&mut txb, &mut tyb, tmp_width, tmp_height, self.m_mode420);
                }
                6 | 14 => {
                    // VQ no-skip (6) / skip (14) 2-colour
                    if code == 6 {
                        self.skip_kbits(4);
                    } else {
                        txb = ((self.b0 & 0xFF00000) >> 20) as usize;
                        tyb = ((self.b0 & 0xFF000) >> 12) as usize;
                        self.skip_kbits(20);
                    }
                    m_vq.bitmap_bits = 1;
                    self.read_vq_colors(&mut m_vq, 2);
                    self.decompress_vq(txb, tyb, &mut m_vq, out, real_width, real_height);
                    self.move_block_index(&mut txb, &mut tyb, tmp_width, tmp_height, self.m_mode420);
                }
                7 | 15 => {
                    // VQ no-skip (7) / skip (15) 4-colour
                    if code == 7 {
                        self.skip_kbits(4);
                    } else {
                        txb = ((self.b0 & 0xFF00000) >> 20) as usize;
                        tyb = ((self.b0 & 0xFF000) >> 12) as usize;
                        self.skip_kbits(20);
                    }
                    m_vq.bitmap_bits = 2;
                    self.read_vq_colors(&mut m_vq, 4);
                    self.decompress_vq(txb, tyb, &mut m_vq, out, real_width, real_height);
                    self.move_block_index(&mut txb, &mut tyb, tmp_width, tmp_height, self.m_mode420);
                }
                9 => {
                    // FRAME_END
                    break;
                }
                _ => {
                    // codes 1, 3, 11: unknown; Java logs and advances.
                    self.move_block_index(&mut txb, &mut tyb, tmp_width, tmp_height, self.m_mode420);
                }
            }
            block_count += 1;
            safety += 1;
            if (block_count >= total_mb.max(1) && self.idx >= end_index.max(1)) || safety > 100_000 {
                break;
            }
        }
        self.m_vq = m_vq;
    }

    // ---- bit-reader -----------------------------------------------------

    fn skip_kbits(&mut self, k: i32) {
        if self.newbits - k <= 0 {
            if self.idx > self.words.len().saturating_sub(1) {
                self.idx = self.words.len().saturating_sub(1);
            }
            let refill = if self.idx < self.words.len() { self.words[self.idx] } else { 0 };
            let b0 = (self.b0 << k)
                | ((((self.b1 as u64) | ((refill as u64) >> self.newbits)) >> (32 - k)) as u32);
            let b1 = refill << (k - self.newbits);
            self.b0 = b0;
            self.b1 = b1;
            self.newbits = 32 + self.newbits - k;
            self.idx += 1;
        } else {
            self.b0 = (self.b0 << k) | ((self.b1 as u64 >> (32 - k)) as u32);
            self.b1 <<= k;
            self.newbits -= k;
        }
    }

    fn look_kbits(&self, k: u8) -> u16 {
        ((self.b0 as u64) >> (32 - k)) as u16
    }

    fn get_kbits(&mut self, k: u8) -> i16 {
        let sv = self.look_kbits(k) as i16;
        let val = if (1i32 << (k - 1)) & (sv as i32) == 0 {
            sv.wrapping_add(self.neg_pow2[k as usize])
        } else {
            sv
        };
        self.skip_kbits(k as i32);
        val
    }

    /// Read `n` VQ colour entries. Each: 2-bit index + 1-bit update flag, then
    /// 3 bits (no update) or 27 bits (update with 24-bit colour).
    fn read_vq_colors(&mut self, cache: &mut ColorCache, n: usize) {
        for i in 0..n {
            cache.index[i] = ((self.b0 >> 29) & 3) as u16;
            if (self.b0 >> 31) & 1 == 0 {
                self.skip_kbits(3);
            } else {
                cache.color[cache.index[i] as usize] = ((self.b0 >> 5) & 0xFFFFFF) as u64;
                self.skip_kbits(27);
            }
        }
    }

    fn move_block_index(
        &self,
        txb: &mut usize,
        tyb: &mut usize,
        tmp_width: usize,
        tmp_height: usize,
        mode420: u8,
    ) {
        *txb += 1;
        let div = if mode420 == 1 { 16usize } else { 8 };
        if *txb >= tmp_width / div {
            *tyb += 1;
            if *tyb >= tmp_height / div {
                *tyb = 0;
            }
            *txb = 0;
        }
    }

    // ---- tables --------------------------------------------------------

    fn init_color_table(&mut self) {
        let n2 = 65536 >> 1;
        let mut n3 = 0usize;
        let mut n4 = -128i32;
        while n3 < 256 {
            self.rgb_of_cr_to_r[n3] = (fix_g(1.597656) * n4 + n2) >> 16;
            self.rgb_of_cb_to_b[n3] = (fix_g(2.015625) * n4 + n2) >> 16;
            self.rgb_of_cr_to_g[n3] = (-fix_g(0.8125) * n4 + n2) >> 16;
            self.rgb_of_cb_to_g[n3] = (-fix_g(0.390625) * n4 + n2) >> 16;
            n3 += 1;
            n4 += 1;
        }
        let mut n3 = 0usize;
        let mut n4 = -16i32;
        while n3 < 256 {
            self.rgb_of_y[n3] = (fix_g(1.164) * n4 + n2) >> 16;
            n3 += 1;
            n4 += 1;
        }
    }

    fn init_range_limit_table(&mut self) {
        for n in 0..256usize {
            self.range_limit[256 + n] = n as u8;
        }
        for n in 512..896usize {
            self.range_limit[n] = 255;
        }
        for n in 896..1280usize {
            self.range_limit[n] = 0;
        }
        for n in 1280..1408usize {
            self.range_limit[n] = (n & 0xFF) as u8;
        }
    }

    fn init_huffman_table(&mut self) {
        let (dc0, ac0, dc1, ac1) = (
            std::mem::take(&mut self.m_htdc[0]),
            std::mem::take(&mut self.m_htac[0]),
            std::mem::take(&mut self.m_htdc[1]),
            std::mem::take(&mut self.m_htac[1]),
        );
        self.m_htdc[0] = load_huffman_table(
            dc0,
            &tables::std_dc_luminance_nrcodes,
            &tables::std_dc_luminance_values,
            &tables::DC_LUMINANCE_HUFFMANCODE,
        );
        self.m_htac[0] = load_huffman_table(
            ac0,
            &tables::std_ac_luminance_nrcodes,
            &tables::std_ac_luminance_values,
            &tables::AC_LUMINANCE_HUFFMANCODE,
        );
        self.m_htdc[1] = load_huffman_table(
            dc1,
            &tables::std_dc_chrominance_nrcodes,
            &tables::std_dc_chrominance_values,
            &tables::DC_CHROMINANCE_HUFFMANCODE,
        );
        self.m_htac[1] = load_huffman_table(
            ac1,
            &tables::std_ac_chrominance_nrcodes,
            &tables::std_ac_chrominance_values,
            &tables::AC_CHROMINANCE_HUFFMANCODE,
        );
    }

    fn load_luma_qt(&mut self, qt_ix: usize, selector: usize, scale: i32) {
        let base: &[i8; 64] = luma_qt(selector);
        self.apply_qt(qt_ix, base, scale);
    }

    fn load_chroma_qt(&mut self, qt_ix: usize, selector: usize, scale: i32, mapping_is_luma: bool) {
        let base: &[i8; 64] = if mapping_is_luma {
            luma_qt(selector)
        } else {
            chroma_qt(selector)
        };
        self.apply_qt(qt_ix, base, scale);
    }

    fn apply_qt(&mut self, qt_ix: usize, base: &[i8; 64], scale: i32) {
        const F: [f32; 8] = [1.0, 1.3870399, 1.306563, 1.1758755, 1.0, 0.78569496, 0.5411961, 0.27589938];
        let mut q = [0i32; 64];
        for i in 0..64 {
            let mut n2 = (base[tables::zigzag[i] as usize] as i32) * 16 / scale;
            if n2 <= 0 {
                n2 = 1;
            }
            if n2 > 255 {
                n2 = 255;
            }
            q[i] = n2;
        }
        let mut n = 0usize;
        for row in 0..8usize {
            for col in 0..8usize {
                let v = (q[n] as f64) * (F[row] as f64) * (F[col] as f64);
                self.m_qt[qt_ix][n] = (v as i64) * 65536;
                n += 1;
            }
        }
    }

    // ---- JPEG decode ---------------------------------------------------

    /// Decode one JPEG macro-block (`decompressJPEG`). `pass` selects quant
    /// tables: 0 -> m_qt[0]/[1], 2 -> m_qt[2]/[3]. `by` mirrors the Java third
    /// argument which is the quant-table base index.
    #[allow(clippy::too_many_arguments)]
    fn decompress_jpeg(
        &mut self,
        txb: usize,
        tyb: usize,
        by: usize,
        dc_y: &mut i32,
        dc_cb: &mut i32,
        dc_cr: &mut i32,
        out: &mut [u8],
        real_w: usize,
        real_h: usize,
        m_vq: &mut ColorCache,
    ) {
        let _ = m_vq;
        // Y
        self.decode_huffman_unit(0, 0, dc_y, 0);
        self.inverse_dct(0, by);
        if self.m_mode420 == 1 {
            self.decode_huffman_unit(0, 0, dc_y, 64);
            self.inverse_dct(64, by);
            self.decode_huffman_unit(0, 0, dc_y, 128);
            self.inverse_dct(128, by);
            self.decode_huffman_unit(0, 0, dc_y, 192);
            self.inverse_dct(192, by);
            self.decode_huffman_unit(1, 1, dc_cb, 256);
            self.inverse_dct(256, by + 1);
            self.decode_huffman_unit(1, 1, dc_cr, 320);
            self.inverse_dct(320, by + 1);
        } else {
            self.decode_huffman_unit(1, 1, dc_cb, 64);
            self.inverse_dct(64, by + 1);
            self.decode_huffman_unit(1, 1, dc_cr, 128);
            self.inverse_dct(128, by + 1);
        }
        let differential = by == 2;
        self.convert_yuv_to_rgb(txb, tyb, out, real_w, real_h, differential);
    }

    /// Decode a pass-2 (differential) JPEG macro-block (`decompressJPEGPass2`).
    /// Differential mode is only meaningful in 4:4:4; in 4:2:0 the Java
    /// implementation prints a warning and writes nothing.
    #[allow(clippy::too_many_arguments)]
    fn decompress_jpeg_pass2(
        &mut self,
        txb: usize,
        tyb: usize,
        by: usize,
        dc_y: &mut i32,
        dc_cb: &mut i32,
        dc_cr: &mut i32,
        out: &mut [u8],
        real_w: usize,
        real_h: usize,
    ) {
        self.decode_huffman_unit(0, 0, dc_y, 0);
        self.inverse_dct(0, by);
        self.decode_huffman_unit(1, 1, dc_cb, 64);
        self.inverse_dct(64, by + 1);
        self.decode_huffman_unit(1, 1, dc_cr, 128);
        self.inverse_dct(128, by + 1);
        if self.m_mode420 == 1 {
            // Java prints "Receive Pass 2 data in YUV420 mode" and does nothing.
            return;
        }
        self.convert_yuv_to_rgb(txb, tyb, out, real_w, real_h, true);
    }

    fn decode_huffman_unit(&mut self, dc_table: usize, ac_table: usize, dc_pred: &mut i32, off: usize) {
        for v in self.m_dct_coeff.iter_mut() {
            *v = 0;
        }
        // DC
        let dc_len = self.m_htdc[dc_table].len[(self.b0 >> 16 & 0xFFFF) as usize];
        let dc_minor = self.m_htdc[dc_table].minor_code[dc_len as usize];
        let s2 = self.look_kbits(dc_len);
        self.skip_kbits(dc_len as i32);
        let dc_sym = self.m_htdc[dc_table]
            .v[(((dc_len as u16) << 8) | (s2.wrapping_sub(dc_minor as u16) & 0xFF)) as usize]
            as i32;
        if dc_sym == 0 {
            self.m_dct_coeff[off] = *dc_pred;
        } else {
            let v = dc_pred.wrapping_add(self.get_kbits(dc_sym as u8) as i32);
            self.m_dct_coeff[off] = v;
            *dc_pred = v;
        }
        // AC
        let mut by6: usize = 1;
        loop {
            let ac_len = self.m_htac[ac_table].len[(self.b0 >> 16 & 0xFFFF) as usize];
            let ac_minor = self.m_htac[ac_table].minor_code[ac_len as usize];
            let s2 = self.look_kbits(ac_len);
            self.skip_kbits(ac_len as i32);
            let sym = self.m_htac[ac_table]
                .v[(((ac_len as u16) << 8) | (s2.wrapping_sub(ac_minor as u16) & 0xFF)) as usize]
                as i32;
            let run = (sym & 0xF) as usize;
            let size = ((sym >> 4) & 0xF) as usize;
            if run == 0 {
                if size != 15 {
                    break;
                }
                by6 += 16;
                continue;
            }
            by6 += size;
            let idx = off + tables::dezigzag[by6] as usize;
            self.m_dct_coeff[idx] = self.get_kbits(run as u8) as i32;
            by6 += 1;
            if by6 >= 64 {
                break;
            }
        }
    }

    /// `inverseDCT(n, qt)` — reads DCT coeffs at `m_dct_coeff[n..n+64]`, uses
    /// quant table `m_qt[qt]`, writes 8-bit YUV into `yuv_tile[n..n+64]`.
    fn inverse_dct(&mut self, n: usize, qt: usize) {
        let m = |a: i32, b: i32| (a * b) >> 8;
        let mut n21 = 0usize;
        let mut n20 = 0usize;
        for _ in 0..8usize {
            let base = n + n21;
            let ac = self.m_dct_coeff[base + 8]
                | self.m_dct_coeff[base + 16]
                | self.m_dct_coeff[base + 24]
                | self.m_dct_coeff[base + 32]
                | self.m_dct_coeff[base + 40]
                | self.m_dct_coeff[base + 48]
                | self.m_dct_coeff[base + 56];
            if ac == 0 {
                let v = ((self.m_dct_coeff[base] as i64 * self.m_qt[qt][n20]) >> 16) as i32;
                self.workspace[n21] = v;
                self.workspace[n21 + 8] = v;
                self.workspace[n21 + 16] = v;
                self.workspace[n21 + 24] = v;
                self.workspace[n21 + 32] = v;
                self.workspace[n21 + 40] = v;
                self.workspace[n21 + 48] = v;
                self.workspace[n21 + 56] = v;
                n21 += 1;
                n20 += 1;
                continue;
            }
            let n18 = ((self.m_dct_coeff[base] as i64 * self.m_qt[qt][n20]) >> 16) as i32;
            let n17 = ((self.m_dct_coeff[base + 16] as i64 * self.m_qt[qt][n20 + 16]) >> 16) as i32;
            let n16 = ((self.m_dct_coeff[base + 32] as i64 * self.m_qt[qt][n20 + 32]) >> 16) as i32;
            let n15 = ((self.m_dct_coeff[base + 48] as i64 * self.m_qt[qt][n20 + 48]) >> 16) as i32;
            let n14 = n18 + n16;
            let n13 = n18 - n16;
            let n12 = n17 + n15;
            let n11 = m(n17 - n15, 362) - n12;
            let n18 = n14 + n12;
            let n15 = n14 - n12;
            let n17 = n13 + n11;
            let n16 = n13 - n11;
            let n10 = ((self.m_dct_coeff[base + 8] as i64 * self.m_qt[qt][n20 + 8]) >> 16) as i32;
            let n9 = ((self.m_dct_coeff[base + 24] as i64 * self.m_qt[qt][n20 + 24]) >> 16) as i32;
            let n8 = ((self.m_dct_coeff[base + 40] as i64 * self.m_qt[qt][n20 + 40]) >> 16) as i32;
            let n7 = ((self.m_dct_coeff[base + 56] as i64 * self.m_qt[qt][n20 + 56]) >> 16) as i32;
            let n6 = n8 + n9;
            let n5 = n8 - n9;
            let n4 = n10 + n7;
            let n3 = n10 - n7;
            let n7 = n4 + n6;
            let n13 = m(n4 - n6, 362);
            let n2 = m(n5 + n3, 473);
            let n14 = m(n3, 277) - n2;
            let n11 = m(n5, -669) + n2;
            let n8 = n11 - n7;
            let n9 = n13 - n8;
            let n10 = n14 + n9;
            self.workspace[n21] = n18 + n7;
            self.workspace[n21 + 56] = n18 - n7;
            self.workspace[n21 + 8] = n17 + n8;
            self.workspace[n21 + 48] = n17 - n8;
            self.workspace[n21 + 16] = n16 + n9;
            self.workspace[n21 + 40] = n16 - n9;
            self.workspace[n21 + 32] = n15 + n10;
            self.workspace[n21 + 24] = n15 - n10;
            n21 += 1;
            n20 += 1;
        }
        // columns
        let mut n21 = 0usize;
        for r in 0..8usize {
            let n24 = n + r * 8;
            let n14 = self.workspace[n21] + self.workspace[n21 + 4];
            let n13 = self.workspace[n21] - self.workspace[n21 + 4];
            let n12 = self.workspace[n21 + 2] + self.workspace[n21 + 6];
            let n11 = m(self.workspace[n21 + 2] - self.workspace[n21 + 6], 362) - n12;
            let n18 = n14 + n12;
            let n15 = n14 - n12;
            let n17 = n13 + n11;
            let n16 = n13 - n11;
            let n6 = self.workspace[n21 + 5] + self.workspace[n21 + 3];
            let n5 = self.workspace[n21 + 5] - self.workspace[n21 + 3];
            let n4 = self.workspace[n21 + 1] + self.workspace[n21 + 7];
            let n3 = self.workspace[n21 + 1] - self.workspace[n21 + 7];
            let n7 = n4 + n6;
            let n13 = m(n4 - n6, 362);
            let n2 = m(n5 + n3, 473);
            let n14 = m(n3, 277) - n2;
            let n11 = m(n5, -669) + n2;
            let n8 = n11 - n7;
            let n9 = n13 - n8;
            let n10 = n14 + n9;
            let mut n25 = 128 + ((n18 + n7) >> 3 & 0x3FF);
            self.yuv_tile[n24] = self.range_limit[(n25 + 256) as usize] as u16;
            n25 = 128 + ((n18 - n7) >> 3 & 0x3FF);
            self.yuv_tile[n24 + 7] = self.range_limit[(n25 + 256) as usize] as u16;
            n25 = 128 + ((n17 + n8) >> 3 & 0x3FF);
            self.yuv_tile[n24 + 1] = self.range_limit[(n25 + 256) as usize] as u16;
            n25 = 128 + ((n17 - n8) >> 3 & 0x3FF);
            self.yuv_tile[n24 + 6] = self.range_limit[(n25 + 256) as usize] as u16;
            n25 = 128 + ((n16 + n9) >> 3 & 0x3FF);
            self.yuv_tile[n24 + 2] = self.range_limit[(n25 + 256) as usize] as u16;
            n25 = 128 + ((n16 - n9) >> 3 & 0x3FF);
            self.yuv_tile[n24 + 5] = self.range_limit[(n25 + 256) as usize] as u16;
            n25 = 128 + ((n15 + n10) >> 3 & 0x3FF);
            self.yuv_tile[n24 + 4] = self.range_limit[(n25 + 256) as usize] as u16;
            n25 = 128 + ((n15 - n10) >> 3 & 0x3FF);
            self.yuv_tile[n24 + 3] = self.range_limit[(n25 + 256) as usize] as u16;
            n21 += 8;
        }
    }

    // ---- VQ decode -----------------------------------------------------

    fn decompress_vq(
        &mut self,
        txb: usize,
        tyb: usize,
        m_vq: &mut ColorCache,
        out: &mut [u8],
        real_w: usize,
        real_h: usize,
    ) {
        let bits = m_vq.bitmap_bits;
        let mut n3 = 0usize;
        if bits == 0 {
            for _ in 0..64usize {
                let c = m_vq.color[m_vq.index[0] as usize];
                self.yuv_tile[n3] = ((c >> 16) & 0xFF) as u16;
                self.yuv_tile[n3 + 64] = ((c >> 8) & 0xFF) as u16;
                self.yuv_tile[n3 + 128] = (c & 0xFF) as u16;
                n3 += 1;
            }
        } else {
            for _ in 0..64usize {
                let s = self.look_kbits(bits);
                let c = m_vq.color[m_vq.index[s as usize] as usize];
                self.yuv_tile[n3] = ((c >> 16) & 0xFF) as u16;
                self.yuv_tile[n3 + 64] = ((c >> 8) & 0xFF) as u16;
                self.yuv_tile[n3 + 128] = (c & 0xFF) as u16;
                n3 += 1;
                self.skip_kbits(bits as i32);
            }
        }
        self.convert_yuv_to_rgb(txb, tyb, out, real_w, real_h, false);
    }

    // ---- YUV -> RGB ----------------------------------------------------

    /// Port of `convertYUVtoRGB` (and the differential pass-2 variant when
    /// `differential == true`).
    #[allow(clippy::too_many_arguments)]
    fn convert_yuv_to_rgb(
        &mut self,
        txb: usize,
        tyb: usize,
        out: &mut [u8],
        real_w: usize,
        real_h: usize,
        differential: bool,
    ) {
        let _ = real_h;
        if self.m_mode420 == 0 {
            // 4:4:4 — Y in yuv_tile[0..64], Cb [64..128], Cr [128..192]
            let n9 = txb * 8;
            let n10 = tyb * 8;
            let mut n11 = n10 * real_w + n9;
            let mut n7 = real_w - n9;
            if n7 == 0 || n7 > 8 {
                n7 = 8;
            }
            for i in 0..8usize {
                for n8 in 0..n7 {
                    let n12 = (i << 3) + n8;
                    let n13 = (n11 + n8) * 3;
                    let y = self.yuv_tile[n12] as i32;
                    let cb = self.yuv_tile[64 + n12] as i32;
                    let cr = self.yuv_tile[128 + n12] as i32;
                    if differential {
                        let py = (self.previous_yuv[n13] + (y - 128)).clamp(0, 255);
                        let pc = (self.previous_yuv[n13 + 1] + (cb - 128)).clamp(0, 255);
                        let pr = (self.previous_yuv[n13 + 2] + (cr - 128)).clamp(0, 255);
                        self.previous_yuv[n13] = py;
                        self.previous_yuv[n13 + 1] = pc;
                        self.previous_yuv[n13 + 2] = pr;
                        if n13 + 2 < out.len() {
                            let (r, g, b) = self.ycbcr_to_rgb(py as usize, pc as usize, pr as usize);
                            out[n13] = b;
                            out[n13 + 1] = g;
                            out[n13 + 2] = r;
                        }
                    } else {
                        self.previous_yuv[n13] = y;
                        self.previous_yuv[n13 + 1] = cb;
                        self.previous_yuv[n13 + 2] = cr;
                        if n13 + 2 < out.len() {
                            let (r, g, b) = self.ycbcr_to_rgb(y as usize, cb as usize, cr as usize);
                            out[n13] = b;
                            out[n13 + 1] = g;
                            out[n13 + 2] = r;
                        }
                    }
                }
                n11 += real_w;
            }
        } else {
            // 4:2:0 — 4 Y blocks at yuv_tile[0..256], Cb at [256..320], Cr at [320..384]
            for (i, slot) in self.m_yuv_tile420.iter_mut().enumerate() {
                for (j, s) in slot.iter_mut().enumerate() {
                    *s = self.yuv_tile[i * 64 + j];
                }
            }
            for j in 0..64usize {
                self.yuv_tile[64 + j] = self.yuv_tile[256 + j];
                self.yuv_tile[128 + j] = self.yuv_tile[320 + j];
            }
            let n19 = txb * 16;
            let n20 = tyb * 16;
            let mut n21 = n20 * real_w + n19;
            let mut n22 = [0usize; 4];
            let mut n30 = 16usize;
            if real_h == 608 && tyb == 37 {
                n30 = 8;
            }
            for row in 0..n30 {
                let n28 = (row >> 3) * 2;
                let n29 = (row >> 1) << 3;
                for col in 0..16usize {
                    let n27 = n28 + (col >> 3);
                    let slot = &mut n22[n27];
                    let n32 = n29 + (col >> 1);
                    let y = self.m_yuv_tile420[n27][*slot] as i32;
                    let cb = self.yuv_tile[64 + n32] as i32;
                    let cr = self.yuv_tile[128 + n32] as i32;
                    *slot += 1;
                    let n31 = (n21 + col) * 3;
                    if differential {
                        let py = (self.previous_yuv[n31] + (y - 128)).clamp(0, 255);
                        let pc = (self.previous_yuv[n31 + 1] + (cb - 128)).clamp(0, 255);
                        let pr = (self.previous_yuv[n31 + 2] + (cr - 128)).clamp(0, 255);
                        self.previous_yuv[n31] = py;
                        self.previous_yuv[n31 + 1] = pc;
                        self.previous_yuv[n31 + 2] = pr;
                        if n31 + 2 < out.len() {
                            let (r, g, b) = self.ycbcr_to_rgb(py as usize, pc as usize, pr as usize);
                            out[n31] = b;
                            out[n31 + 1] = g;
                            out[n31 + 2] = r;
                        }
                    } else {
                        self.previous_yuv[n31] = y;
                        self.previous_yuv[n31 + 1] = cb;
                        self.previous_yuv[n31 + 2] = cr;
                        if n31 + 2 < out.len() {
                            let (r, g, b) = self.ycbcr_to_rgb(y as usize, cb as usize, cr as usize);
                            out[n31] = b;
                            out[n31 + 1] = g;
                            out[n31 + 2] = r;
                        }
                    }
                }
                n21 += real_w;
            }
        }
    }

    fn ycbcr_to_rgb(&self, y: usize, cb: usize, cr: usize) -> (u8, u8, u8) {
        let b = self.rgb_of_y[y] + self.rgb_of_cb_to_b[cb];
        let g = self.rgb_of_y[y] + self.rgb_of_cb_to_g[cb] + self.rgb_of_cr_to_g[cr];
        let r = self.rgb_of_y[y] + self.rgb_of_cr_to_r[cr];
        let b = if b >= 0 { b + 256 } else { 0 };
        let g = if g >= 0 { g + 256 } else { 0 };
        let r = if r >= 0 { r + 256 } else { 0 };
        (
            self.range_limit[r as usize],
            self.range_limit[g as usize],
            self.range_limit[b as usize],
        )
    }
}

fn fix_g(d: f64) -> i32 {
    (d * 65536.0 + 0.5) as i32
}

/// Build a Huffman table from JPEG code lengths / symbols / code ranges,
/// mirroring `Decoder.loadHuffmanTable`.
fn load_huffman_table(
    mut table: HuffmanTable,
    nrcodes: &[i8; 17],
    values: &[u16],
    huffcode: &[u32],
) -> HuffmanTable {
    for i in 1..=16usize {
        table.length[i] = nrcodes[i] as u8;
    }
    let mut n = 0usize;
    for by in 1..=16usize {
        for _ in 0..table.length[by] {
            table.v[(by << 8) | n] = values[n];
            n += 1;
        }
    }
    let mut n2: i32 = 0;
    for by in 1..=16usize {
        table.minor_code[by] = n2 as i16;
        for _ in 1..=table.length[by] {
            n2 += 1;
        }
        table.major_code[by] = (n2 - 1) as i16;
        n2 *= 2;
        if table.length[by] != 0 {
            continue;
        }
        table.minor_code[by] = -1;
        table.major_code[by] = 0;
    }
    table.len[0] = 2;
    let mut n = 2usize;
    for i in 1..65535usize {
        if (i as u32) < huffcode[n] {
            table.len[i] = (huffcode[n + 1] & 0xFF) as u8;
        } else {
            n += 2;
            table.len[i] = (huffcode[n + 1] & 0xFF) as u8;
        }
    }
    table
}

fn luma_qt(selector: usize) -> &'static [i8; 64] {
    use tables::*;
    match selector {
        0 => &Tbl_000Y,
        1 => &Tbl_014Y,
        2 => &Tbl_029Y,
        3 => &Tbl_043Y,
        4 => &Tbl_057Y,
        5 => &Tbl_071Y,
        6 => &Tbl_086Y,
        _ => &Tbl_100Y,
    }
}

fn chroma_qt(selector: usize) -> &'static [i8; 64] {
    use tables::*;
    match selector {
        0 => &Tbl_000UV,
        1 => &Tbl_014UV,
        2 => &Tbl_029UV,
        3 => &Tbl_043UV,
        4 => &Tbl_057UV,
        5 => &Tbl_071UV,
        6 => &Tbl_086UV,
        _ => &Tbl_100UV,
    }
}

/// Build the big-endian int word array from compressed payload bytes
/// (`SOCJVVideo.MakeIntArray`).
pub fn make_int_array(bytes: &[u8]) -> Vec<u32> {
    let mut padded;
    let data: &[u8] = match bytes.len() % 4 {
        3 => {
            padded = bytes.to_vec();
            padded.push(0);
            &padded
        }
        2 => {
            padded = bytes.to_vec();
            padded.extend_from_slice(&[0, 0]);
            &padded
        }
        1 => {
            padded = bytes.to_vec();
            padded.extend_from_slice(&[0, 0, 0]);
            &padded
        }
        _ => bytes,
    };
    data.chunks_exact(4)
        .map(|c| {
            ((c[0] as u32) << 24) | ((c[1] as u32) << 16) | ((c[2] as u32) << 8) | c[3] as u32
        })
        .collect()
}
