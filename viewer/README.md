# jviewer-viewer

A small GUI viewer for the AMI **JViewer** SOC video codec, built on the
[`jviewer`](../) protocol crate. It opens a window and renders decoded video
frames, and (in live mode) forwards keyboard and mouse input back to the server
as USB HID reports.

Built with [`minifb`](https://crates.io/crates/minifb) — a minimal, dependency
light windowing library that shows an RGB buffer and gives you keyboard/mouse
state. No GPU scene graph, no heavy UI framework.

## Build

```sh
cargo build -p jviewer-viewer
```

## Usage

Two modes:

**Replay a captured IVTP stream** — decode a recording of the KVM video socket
and show the frames. Useful for validating the codec without a live BMC.

```sh
cargo run -p jviewer-viewer -- path/to/capture.bin
```

**Live connect** — connect to a TCP socket that streams IVTP (e.g. the KVM
video socket, or a proxy in front of it) and display the live video while
sending input.

```sh
cargo run -p jviewer-viewer -- --host 192.168.1.10 --port 5900
```

Close the window to exit.

## What it does

* Frames raw socket bytes with `jviewer::ivtp::IvptReader`.
* Decodes each complete video frame with `jviewer::soc::Decoder` into RGB24.
* Blits the RGB24 buffer to a `minifb` window at native resolution.
* In live mode, maps keyboard (letters, digits, F-keys, arrows, modifiers,
  keypad, punctuation) and mouse (absolute position + buttons + wheel) to
  `jviewer::hid` reports and writes them back to the socket.

## Limitations

* Video is decoded at native resolution only (no scaling of the window buffer —
  the window matches the frame size; recreated if the resolution changes).
* HID reports are currently sent **plaintext** (no Blowfish). The protocol
  crate supports encryption but this viewer is not yet wired to a session
  token / handshake, which the crate does not implement either. A live
  connection therefore targets a socket that is already serving IVTP (a
  proxied/captured session), not a full raw BMC handshake.
