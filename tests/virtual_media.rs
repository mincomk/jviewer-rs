//! Tests for the IUSB CD-ROM redirection: the auth handshake and the SCSI
//! responder against a mock BMC virtual-media server.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use jviewer::virtual_media::{self, VMediaOptions, VMediaSession};

/// Read one complete IUSB frame (header + dataPacketLen payload).
fn read_iusb(conn: &mut TcpStream) -> (Vec<u8>, Vec<u8>) {
    let mut header = [0u8; 32];
    conn.read_exact(&mut header).unwrap();
    let data_len = u32::from_le_bytes([header[12], header[13], header[14], header[15]]) as usize;
    let mut data = vec![0u8; data_len];
    if data_len > 0 {
        conn.read_exact(&mut data).unwrap();
    }
    (header.to_vec(), data)
}

/// Build a server->client SCSI request frame with the given opcode at payload
/// byte 9 and LBA at byte 13, wrapped in an IUSB header. `data_len` is the
/// payload length (must be at least 16 for the opcode/LBA fields).
fn build_request(opcode: u8, lba: u8) -> Vec<u8> {
    build_request_len(opcode, lba, 16)
}

/// Like [`build_request`] but with a configurable payload length (the ack uses a
/// 64-byte payload to hold the connection-status byte at 30 and the other-IP
/// string at 31..54).
fn build_request_len(opcode: u8, lba: u8, data_len: usize) -> Vec<u8> {
    let mut hdr = [0u8; 32];
    hdr[0..8].copy_from_slice(b"IUSB    ");
    hdr[8] = 1;
    hdr[10] = 32;
    hdr[11] = 0;
    hdr[12..16].copy_from_slice(&(data_len as u32).to_le_bytes());
    hdr[17] = virtual_media::DEVICE_CDROM;
    hdr[19] = 0; // to remote
    let mut frame = Vec::new();
    frame.extend_from_slice(&hdr);
    frame.resize(32 + data_len, 0);
    frame[32 + 9] = opcode;
    frame[32 + 13] = lba;
    frame
}

/// Write a full ISO image to a temp file and return its path.
fn write_iso(path: &std::path::Path, blocks: u32) {
    let mut data = vec![0u8; blocks as usize * 2048];
    // Fill each block with a distinct byte so READ(10) results are verifiable.
    for b in 0..blocks as usize {
        for i in 0..2048 {
            data[b * 2048 + i] = (b as u8).wrapping_add(1);
        }
    }
    std::fs::write(path, data).unwrap();
}

#[test]
fn vmedia_auth_and_read_flow() {
    // Start a mock BMC virtual-media server.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        // 1. Expect the auth packet: opcode 0xF2 at payload byte 9, token at 31.
        let (hdr, data) = read_iusb(&mut conn);
        assert_eq!(&hdr[0..8], b"IUSB    ");
        assert_eq!(data.get(9).copied(), Some(virtual_media::AUTH_CMD));
        assert_eq!(&data[31..39], b"sess-tok"); // session token

        // 2. Send the CONNECTION_ACCEPTED ack (opcode 0xF1, status at byte 30).
        let mut ack = build_request_len(virtual_media::DEVICE_REDIRECTION_ACK, 0, 64);
        ack[32 + 30] = virtual_media::CONNECTION_ACCEPTED;
        conn.write_all(&ack).unwrap();
        conn.flush().unwrap();

        // 3. Send a READ CAPACITY request, expect an 8-byte response.
        conn.write_all(&build_request(virtual_media::scsi::READ_CAPACITY, 0)).unwrap();
        conn.flush().unwrap();
        let (rhdr, rdata) = read_iusb(&mut conn);
        assert_eq!(&rhdr[0..8], b"IUSB    ");
        assert_eq!(rdata.len(), 8);
        // 32 blocks - 1 = 31, block size 2048.
        let last_block = u32::from_be_bytes([rdata[0], rdata[1], rdata[2], rdata[3]]);
        let block_size = u32::from_be_bytes([rdata[4], rdata[5], rdata[6], rdata[7]]);
        assert_eq!(last_block, 31);
        assert_eq!(block_size, 2048);

        // 4. Send an INQUIRY, expect a 36-byte response.
        conn.write_all(&build_request(virtual_media::scsi::INQUIRY, 0)).unwrap();
        conn.flush().unwrap();
        let (_, idata) = read_iusb(&mut conn);
        assert_eq!(idata.len(), 36);
        assert_eq!(idata[0], 0x05); // CD-ROM peripheral type

        // 5. Send a READ(10) for LBA 2, 1 sector -> expect 2048 bytes of 0x03.
        let mut rd = build_request(virtual_media::scsi::READ_10, 2);
        // LBA (BE) at payload bytes 2..6, transfer length at 7..8.
        rd[32 + 2] = 0;
        rd[32 + 3] = 0;
        rd[32 + 4] = 0;
        rd[32 + 5] = 2; // LBA 2
        rd[32 + 7] = 0;
        rd[32 + 8] = 1; // 1 sector
        conn.write_all(&rd).unwrap();
        conn.flush().unwrap();
        let (_, xdata) = read_iusb(&mut conn);
        assert_eq!(xdata.len(), 2048);
        assert!(xdata.iter().all(|&b| b == 3), "LBA 2 data should be 0x03");

        // Signal done (close the connection).
    });

    // Client side: start redirection against the mock (plain TCP, not tunnel).
    let dir = std::env::temp_dir();
    let iso = dir.join(format!("jviewer_test_{}.iso", std::process::id()));
    write_iso(&iso, 32);

    let opts = VMediaOptions {
        host: "127.0.0.1".into(),
        port,
        single_port_tunnel: false,
        use_ssl: false,
        web_token: String::new(),
        session_token: "sess-tok".into(),
        image_path: iso.to_string_lossy().into_owned(),
    };
    let mut vms = VMediaSession::start(&opts).expect("start redirection");
    // Serve until the server closes (read fails), which happens after READ(10).
    let _ = vms.serve_loop();

    server.join().unwrap();
    std::fs::remove_file(&iso).ok();
}
