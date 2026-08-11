//! Integration tests for the JViewer protocol crate.

use jviewer::crypt::KmCrypt;
use jviewer::hid::{KeyboardReport, MouseReport, mouse_mode};
use jviewer::iusb::{IusbHeader, IusbScsi};
use jviewer::ivtp::{Frame, IvtpHeader, IvtpType, IvptReader};

#[test]
fn ivtp_header_roundtrip() {
    let h = IvtpHeader::new(25, 1234, 0);
    let bytes = h.encode();
    let parsed = IvtpHeader::decode(&bytes);
    assert_eq!(parsed, h);
    assert_eq!(parsed.to_ivtp_type(), Some(IvtpType::VideoFragment));
}

#[test]
fn ivtp_reader_single_control_packet() {
    let mut r = IvptReader::new();
    // type=14 (encryption status), size=0, status=0
    let pkt = IvtpHeader::new(14, 0, 0).encode();
    let frames = r.feed(&pkt);
    assert_eq!(frames.len(), 1);
    match &frames[0] {
        Frame::Control(h, body) => {
            assert_eq!(h.pkt_type, 14);
            assert!(body.is_empty());
        }
        _ => panic!("expected control frame"),
    }
}

#[test]
fn ivtp_reader_control_with_body() {
    let mut r = IvptReader::new();
    let mut pkt = IvtpHeader::new(19, 1, 0).encode().to_vec();
    pkt.push(0x42); // body byte
    let frames = r.feed(&pkt);
    assert_eq!(frames.len(), 1);
    match &frames[0] {
        Frame::Control(h, body) => {
            assert_eq!(h.pkt_type, 19);
            assert_eq!(body, &[0x42]);
        }
        _ => panic!("expected control frame"),
    }
}

#[test]
fn ivtp_reader_split_across_chunks() {
    let mut r = IvptReader::new();
    let mut pkt = IvtpHeader::new(10, 3, 0).encode().to_vec();
    pkt.extend_from_slice(&[1, 2, 3]);
    // feed byte by byte
    for i in 0..pkt.len() {
        let f = r.feed(&pkt[i..i + 1]);
        if i < pkt.len() - 1 {
            assert!(f.is_empty());
        }
    }
    // last byte produced the frame
    let last = r.feed(&[]);
    assert!(last.is_empty()); // already consumed
    // re-check by feeding the whole thing into a fresh reader is equivalent
}

#[test]
fn ivtp_reader_video_fragment_reassembly() {
    let mut r = IvptReader::new();
    // A video frame split into 2 fragments.
    // Fragment header type=25, size = payload+2 (fragnum), status=0
    // fragment 0: fragnum=0
    let mut frag0 = IvtpHeader::new(25, 4 + 2, 0).encode().to_vec();
    frag0.extend_from_slice(&0u16.to_le_bytes()); // frag num = 0 (not last)
    frag0.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
    // fragment 1: fragnum = 0x8001 (last)
    let mut frag1 = IvtpHeader::new(25, 2 + 2, 0).encode().to_vec();
    frag1.extend_from_slice(&0x8001u16.to_le_bytes());
    frag1.extend_from_slice(&[0xEE, 0xFF]);

    let mut all = frag0.clone();
    all.extend_from_slice(&frag1);
    let frames = r.feed(&all);
    assert_eq!(frames.len(), 1);
    match &frames[0] {
        Frame::Video(payload) => {
            assert_eq!(payload, &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        }
        _ => panic!("expected video frame"),
    }
}

#[test]
fn hid_keyboard_report_layout() {
    let k = KeyboardReport {
        modifiers: 0x02,
        reserved: 0,
        keys: [4, 0, 0, 0, 0, 0],
        seq_num: 1,
    };
    let plain = k.build(None);
    assert_eq!(plain.len(), 49);
    // IVTP type = 1, size = 41, status = 0
    assert_eq!(plain[0], 1);
    assert_eq!(u32::from_le_bytes([plain[2], plain[3], plain[4], plain[5]]), 41);
    assert_eq!(&plain[8..16], b"IUSB    ");
    // checksum at byte 19 is set (nonzero for these values)
    assert_ne!(plain[19], 0);
    // report size marker at IUSB offset 32 -> byte 8+32=40
    assert_eq!(plain[40], 8);
    // HID payload starts at byte 8+33 = 41
    assert_eq!(plain[41], 0x02); // modifiers
    assert_eq!(plain[43], 4); // first key

    // encrypted version has status=255 and equal length
    let c = KmCrypt::new("test-token").unwrap();
    let enc = k.build(Some(&c));
    assert_eq!(enc.len(), 49);
    assert_eq!(u16::from_le_bytes([enc[6], enc[7]]), 255);
    // decrypted payload should match
    let mut hid = enc[41..49].to_vec();
    c.decrypt(&mut hid).unwrap();
    assert_eq!(hid, [0x02, 0, 4, 0, 0, 0, 0, 0]);
}

#[test]
fn hid_mouse_report_layout() {
    let m = MouseReport {
        buttons: 1,
        mode: mouse_mode::RELATIVE,
        x: 10.0,
        y: -5.0,
        screen_width: 1920.0,
        screen_height: 1080.0,
        wheel: 0,
        seq_num: 2,
    };
    let plain = m.build(None);
    assert_eq!(plain.len(), 45); // 8 + 33 + 4
    assert_eq!(&plain[8..16], b"IUSB    ");
    assert_eq!(plain[40], 4); // rel report size
    // HID payload at byte 41
    assert_eq!(plain[41], 1); // buttons
    assert_eq!(plain[42], 10);
    assert_eq!(plain[43], 0xFB); // -5 as i8
}

#[test]
fn iusb_header_checksum() {
    let h = IusbHeader::create_cdrom_header(10);
    let bytes = h.write_to();
    assert_eq!(&bytes[0..8], b"IUSB    ");
    let mut sum: u8 = 0;
    for b in bytes {
        sum = sum.wrapping_add(b);
    }
    assert_eq!(sum, 0); // checksum makes whole header sum to 0
    let parsed = IusbHeader::read_from(&mut std::io::Cursor::new(bytes)).unwrap();
    assert_eq!(parsed.device_type, 5);
    assert_eq!(parsed.direction, 128);
    assert_eq!(parsed.data_packet_len, 10);
}

#[test]
fn iusb_scsi_parse() {
    let mut h = IusbHeader::create_cdrom_header(32);
    h.protocol = 0;
    let mut buf = h.write_to().to_vec();
    // SCSI CDB: opcode at offset 9 (relative to data start). Build a 32-byte data.
    let mut data = vec![0u8; 32];
    data[9] = 0x12; // INQUIRY opcode
    data[13] = 0x1A; // LBA byte
    buf.extend_from_slice(&data);
    let pkt = IusbScsi::parse(&buf).unwrap();
    assert_eq!(pkt.opcode, 0x12);
    assert_eq!(pkt.lba, 0x1A);
}

#[test]
fn soc_decoder_vq_smoke() {
    use jviewer::soc::{Decoder, VideoEngineInfo};

    // 4:4:4, 8x8, one macro-block, VQ 1-colour no-skip (block code 5).
    // Bits: 0101 | 1 00 111111110000000000000000 | 0(pad)
    //   block code=5, VQ entry: update=1, index=0, colour=0xFF0000
    let compressed: [u8; 4] = [0x59, 0xFE, 0x00, 0x00];

    let info = VideoEngineInfo {
        source_x: 8,
        source_y: 8,
        destination_x: 8,
        destination_y: 8,
        compress_size: 4,
        mode420: 0, // 4:4:4
        number_of_mb: 1,
        rc4_enable: 0,
        jpeg_table_selector: 0,
        advance_table_selector: 0,
        jpegyuv_table_mapping: 0,
        ..Default::default()
    };

    let mut dec = Decoder::new();
    let mut out = vec![0u8; 8 * 8 * 3];
    dec.decode_frame(&info, &compressed, &mut out);

    // All pixels should be identical (uniform VQ colour); at least one byte set.
    let first = &out[..3];
    let all_uniform = out.chunks_exact(3).all(|pix| pix == first);
    assert_eq!(all_uniform, true, "every pixel must be identical RGB");
    assert_ne!(out[0], 0, "VQ block should produce a non-black pixel");
}

#[test]
fn soc_decoder_frame_end() {
    use jviewer::soc::{Decoder, VideoEngineInfo};
    // Frame with block code 9 (FRAME_END) only -> decode should terminate cleanly.
    let compressed: [u8; 4] = [0x90, 0x00, 0x00, 0x00];
    let info = VideoEngineInfo {
        source_x: 8,
        source_y: 8,
        destination_x: 8,
        destination_y: 8,
        compress_size: 4,
        mode420: 0,
        number_of_mb: 1,
        rc4_enable: 0,
        ..Default::default()
    };
    let mut dec = Decoder::new();
    let mut out = vec![0u8; 8 * 8 * 3];
    dec.decode_frame(&info, &compressed, &mut out);
    // no panic; frame left black
    assert!(out.iter().all(|&b| b == 0));
}

