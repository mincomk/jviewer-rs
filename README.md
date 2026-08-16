# jviewer

A from-scratch, **safe-Rust reimplementation of the client-side wire protocol**
used by AMI's **JViewer** remote-KVM viewer — the Java KVM client embedded in
Supermicro / ASRock / AMI BMC firmware. The library crate implements the *wire
protocol* layer (so it can be embedded in headless tools, servers, or other KVM
clients); a complete GUI client lives in `client/` (`jviewer-client`).

It was produced by decompiling the two reference jars (`JViewer.jar` and
`JViewer-SOC.jar`, package `com.ami.*`) and re-expressing the protocol
faithfully in Rust. Numeric semantics (signed vs unsigned bytes, wrapping
arithmetic, big-endian word packing) are matched to the original bytecode.

## What's implemented

| Module | Purpose | Origin (Java) |
|--------|---------|---------------|
| `ivtp` | IVTP packet framing on the KVM/video socket: 8-byte LE header, video-frame fragmentation/reassembly, control-message reader, and the `IvptReader` state machine. | `kvmpkts.IVTPPktHdr`, `HeaderReader`, `FragNumReader`, `FragReader`, `CtrlReader`, `NullReader` |
| `crypt` | **Blowfish-ECB/NoPadding** (`KmCrypt`, keyed like `KMCrypt`) for encrypting HID payloads, and **RC4** for the SOC video transport. | `KMCrypt`, `Decoder.rc4` |
| `hid` | USB HID keyboard/mouse report construction (IUSB signature + header + checksum, plain and encrypted variants). | `hid.USBMessage`, `USBMouseRep`, `USBKeyboardRep` |
| `iusb` | IUSB virtual-media header + SCSI packet parsing (CDROM / floppy / hard-disk redirection). | `iusb.protocol.IUSBHeader`, `IUSBSCSI` |
| `soc` | The AMI **SOC video codec**: 86-byte frame header (`VideoHeader`), per-frame engine info, the 8-byte engine-config packet, JPEG-style Huffman tables, and the full `Decoder` (VQ + JPEG macro-blocks, IDCT, YUV→RGB, differential pass-2). | `soc.video.*`, `soc.SOCFrameHdr` |
| `connection` | Connect layer: TCP / trust-all TLS sockets, the single-port `CONNECT` + `JVIEWER <service> cookie <token>` tunnel handshake, and multi-port connect. TLS uses **OpenSSL** with a legacy-capable config (verify-none, TLS 1.0+, `@SECLEVEL=0`) so it can talk to older BMCs that only offer CBC/RSA suites. | `communication.Client`, `gui.SinglePortKVM` |
| `websession` | Standalone web login: the `/rpc/*.asp` requests (create / getsessiontoken / getrole / getvmediacfg / getadvisercfg) and `'KEY' : value` response parsing. | `StandAloneConnectionDialog`, `URLProcessor` |
| `session` | The KVM session state machine: the 23→(21,18,6) handshake, 19→(34,40) validation, encryption enable (14/15), and typed video/control events. | `KVMClient`, `JViewerApp` |
| `keycodes` | Full USB HID keycode table (AWT VK → HID usage) with modifier handling. | `hid.USBKeyProcessorEnglish`, `KeyProcessor` |
| `virtual_media` | IUSB CD-ROM redirection: auth, connection-accept ack, and a SCSI responder serving an ISO image. | `com.ami.iusb.*` |

## Binaries

* **`jviewer-client`** — a complete standalone KVM client: web login → single/multi-port
  connect → KVM handshake → live SOC video + full keyboard/mouse HID → optional
  `--cdrom <image.iso>` virtual media.
  ```sh
  cargo run -p jviewer-client -- --host <ip> --user <u> --password <p>
  cargo run -p jviewer-client -- --host <ip> --user <u> --password <p> --cdrom install.iso
  cargo run -p jviewer-client -- --host <ip> --token <web> --session-token <s> --single-port --ssl
  ```
* **`jviewer-viewer`** — a lightweight GUI that replays a captured IVTP stream or
  connects to a raw IVTP socket (no login/tunnel), for codec validation.

## Quick usage

```rust
use jviewer::ivtp::{Frame, IvptReader};
use jviewer::soc::{Decoder, VideoEngineInfo, VideoHeader};

// Feed raw socket bytes into the framing reader; it yields control packets
// and complete (defragmented) video frames.
let mut reader = IvptReader::new();
let frames = reader.feed(&socket_bytes);
for f in frames {
    if let Frame::Video(payload) = f {
        let (vh, compressed) = VideoHeader::parse(&payload)?;
        let info = VideoEngineInfo::from_header(&vh);
        let w = vh.destination_mode_x as usize;
        let h = vh.destination_mode_y as usize;
        let mut rgb = vec![0u8; w * h * 3];
        Decoder::new().decode_frame(&info, compressed, &mut rgb);
        // rgb is now RGB24, ready for display or saving.
    }
}
```

To send input, build a HID report and write it to the socket:

```rust
use jviewer::hid::{KeyboardReport, MouseReport, mouse_mode};
use jviewer::crypt::KmCrypt;

let key = KeyboardReport { modifiers: 0x02, reserved: 0, keys: [4,0,0,0,0,0], seq_num: 1 };
let bytes = key.build(None);          // or key.build(Some(&KmCrypt::new(token)?))
let mouse = MouseReport { buttons: 0, mode: mouse_mode::RELATIVE, x: 10.0, y: 0.0,
    screen_width: 1920.0, screen_height: 1080.0, wheel: 0, seq_num: 2 };
let bytes = mouse.build(None);
```

## Layout notes

* IVTP header: 8 bytes, little-endian — `u16 type`, `u32 pktSize`, `u16 status`.
  `pktSize` is the length of everything after the 8-byte header.
* Video frames (type 25) are fragmented: each fragment carries a 2-byte
  little-endian fragment number after the IVTP header; bit `0x8000` marks the
  last fragment, and the low 15 bits reset the reassembly buffer when 0.
* SOC frames: 86-byte `VideoHeader` (little-endian) followed by the compressed
  macro-block stream. When `FrameHdr_RC4Enable == 1`, the compressed payload is
  RC4-decrypted with the fixed key `fedcba9876543210` before decoding.
* HID reports: 8-byte IVTP header, then `"IUSB    "` signature and IUSB header
  (checksum in byte 19), then the HID report. Encryption toggles IVTP `status`
  to 255 and encrypts the HID payload with Blowfish-ECB.

## Testing

```sh
cargo test
```

The suite covers IVTP header encode/decode and fragmented-frame reassembly,
Blowfish round-trip and RC4 (RFC 6229 test vector), HID report layout, IUSB
header checksum + SCSI parsing, a hand-built SOC VQ frame decoded to a uniform
RGB output, plus integration tests that run the full client flow against a mock
BMC: the web-login `/rpc/*.asp` parsing, the KVM session handshake (23→21/18/6,
19→34/40, encryption enable), and the IUSB CD-ROM auth + SCSI read loop.

## License & provenance

The protocol is reverse-engineered from AMI's JViewer jars for interoperability.
Use at your own risk; no AMI code is copied — only the wire-format behaviour
described by the decompiled classes.
