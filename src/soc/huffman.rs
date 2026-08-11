//! JPEG-style Huffman table used by the SOC decoder, ported from
//! `com.ami.kvm.jviewer.soc.video.HuffmanTable`.

/// A Huffman decoding table. `minor_code[k]` / `major_code[k]` define the code
/// range for each bit length `k` (1..=16); `v` maps `(code - minor_code[len])`
/// to a symbol. `Len` is a 65536-entry fast lookup indexed by the top 16 bits
/// of the bit buffer.
///
/// The two large arrays are heap-allocated so a [`Decoder`](crate::soc::Decoder)
/// (which holds four of these) stays small and can live on the stack.
#[derive(Debug, Clone)]
pub struct HuffmanTable {
    pub length: [u8; 17],
    pub minor_code: [i16; 17],
    pub major_code: [i16; 17],
    pub v: Box<[u16; 65536]>,
    pub len: Box<[u8; 65536]>,
}

impl Default for HuffmanTable {
    fn default() -> Self {
        Self {
            length: [0; 17],
            minor_code: [0; 17],
            major_code: [0; 17],
            v: Box::new([0; 65536]),
            len: Box::new([0; 65536]),
        }
    }
}

impl HuffmanTable {
    pub fn new() -> Self {
        Self::default()
    }
}
