//! End-to-end example: parse a real SOC video frame from a captured stream and
//! decode it to RGB, demonstrating the IVTP framing and the SOC decoder.
//!
//! This example reads raw bytes from `STDIN` as if they were coming from a KVM
//! socket and feeds them through `IvptReader`, then decodes any complete video
//! frame with the SOC `Decoder`. Run with e.g.:
//!
//! ```text
//! cat frame.bin | cargo run --example decode_stdin
//! ```
//!
//! A realistic capture would contain the full IVTP framing; if you only have
//! the raw 86-byte-header + payload of a single frame, prefix it with the IVTP
//! header as shown in the inline test below.

use jviewer::ivtp::{Frame, IvptReader};
use jviewer::soc::{Decoder, VideoEngineInfo, VideoHeader};
use std::io::Read;

fn main() {
    let mut buf = Vec::new();
    std::io::stdin().read_to_end(&mut buf).expect("read stdin");

    let mut reader = IvptReader::new();
    let frames = reader.feed(&buf);
    let mut decoded_any = false;
    for f in frames {
        if let Frame::Video(payload) = f {
            // First 86 bytes are the SOC video header; the rest is the
            // compressed macro-block stream.
            if payload.len() < VideoHeader::HDR_SIZE {
                eprintln!("video frame too short: {} bytes", payload.len());
                continue;
            }
            let (vh, compressed) = VideoHeader::parse(&payload).expect("parse header");
            let info = VideoEngineInfo::from_header(&vh);
            let w = vh.destination_mode_x as usize;
            let h = vh.destination_mode_y as usize;
            let mut rgb = vec![0u8; w * h * 3];
            let mut dec = Decoder::new();
            dec.decode_frame(&info, compressed, &mut rgb);
            println!(
                "decoded frame {}x{} ({} bytes compressed -> {} RGB bytes)",
                w,
                h,
                compressed.len(),
                rgb.len()
            );
            decoded_any = true;
        }
    }
    if !decoded_any {
        eprintln!("no complete video frame found in input");
        std::process::exit(1);
    }
}
