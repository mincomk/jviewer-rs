//! Connection layer for the JViewer client.
//!
//! Ports the connection mechanics from `com.ami.kvm.jviewer.communication.Client`
//! and `com.ami.kvm.jviewer.gui.SinglePortKVM`:
//!
//! * **Multi-port** — a plain TCP socket (or a trust-all TLS socket) directly to
//!   the KVM port, which then speaks IVTP immediately.
//! * **Single-port** — a socket (plain or trust-all TLS) to the BMC *web* port,
//!   over which the client first performs a text `CONNECT` + `JVIEWER <service>
//!   cookie <token>` tunnel handshake and then speaks IVTP on the same socket.
//!
//! Like the Java original, TLS is **trust-all** and configured for **maximum
//! compatibility with older BMC web servers**: many AMI / ASRock / Supermicro
//! BMCs only offer TLS 1.0/1.1 or legacy CBC/RSA cipher suites, which modern
//! clients (e.g. `rustls`) refuse to negotiate — resulting in a
//! `HandshakeFailure` alert. OpenSSL with a permissive config (verify-none,
//! min protocol TLS 1.0, `@SECLEVEL=0` cipher list) reproduces exactly what the
//! Java `X509TrustManager`-backed client does, so it can talk to those BMCs.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion};

/// A transport that is either a raw TCP stream or an OpenSSL TLS stream wrapping
/// the same TCP socket. Both are `Read + Write + Send`.
#[allow(clippy::large_enum_variant)]
pub enum Transport {
    Tcp(TcpStream),
    Tls(SslStream<TcpStream>),
}

impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Tcp(s) => s.read(buf),
            Transport::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Transport::Tcp(s) => s.write(buf),
            Transport::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Transport::Tcp(s) => s.flush(),
            Transport::Tls(s) => s.flush(),
        }
    }
}

/// The default KVM video port when none is configured (JViewer.java static block).
pub const DEFAULT_KVM_PORT: u16 = 7578;
/// Default HTTPS web port for the BMC web interface / single-port tunnel.
pub const DEFAULT_SEC_WEB_PORT: u16 = 443;

/// Build a trust-all OpenSSL client connector with legacy-TLS compatibility.
///
/// * `verify = NONE` — accepts any (self-signed) BMC certificate, like the Java
///   `X509TrustManager` that accepts everything.
/// * `min = TLS 1.0` — allows TLS 1.0/1.1/1.2/1.3 (older BMCs are often 1.0/1.1
///   only; OpenSSL 3 disables them by default unless the min version is lowered).
/// * cipher list `ALL:@SECLEVEL=0` — re-enables the legacy CBC / RSA suites the
///   BMC's server offers, which modern AEAD-only clients refuse.
fn trust_all_config() -> io::Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_min_proto_version(Some(SslVersion::TLS1))?;
    // Permit every cipher OpenSSL knows, at security level 0, so legacy
    // CBC/RSA suites used by old BMCs are offered.
    builder.set_cipher_list("ALL:@SECLEVEL=0")?;
    Ok(builder.build())
}

/// Connect a plain TCP socket to `host:port`.
pub fn connect_tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    let addr = (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no address for host"))?;
    let sock = TcpStream::connect(addr)?;
    sock.set_nodelay(true)?;
    Ok(sock)
}

/// Connect a trust-all TLS socket to `host:port`.
pub fn connect_tls(host: &str, port: u16) -> io::Result<Transport> {
    let tcp = connect_tcp(host, port)?;
    wrap_tls(host, tcp)
}

/// Wrap an existing TCP stream in a trust-all TLS client connection for `host`
/// and perform the handshake.
pub fn wrap_tls(host: &str, tcp: TcpStream) -> io::Result<Transport> {
    let connector = trust_all_config()?;
    // `connect` sets SNI to `host`; this is harmless for IP literals and needed
    // for hostnames. It performs the TLS handshake and returns the stream.
    let stream = connector
        .connect(host, tcp)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("TLS handshake: {e}")))?;
    Ok(Transport::Tls(stream))
}

/// Parameters needed to establish a connection, matching the fields the Java
/// client collects from the web login / command line.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    /// BMC host (IP or hostname).
    pub host: String,
    /// Whether to use the single-port tunnel through the web port.
    pub single_port: bool,
    /// KVM video port (multi-port mode only).
    pub kvm_port: u16,
    /// Web port used for the single-port tunnel / HTTPS (default 443).
    pub sec_web_port: u16,
    /// Whether the KVM channel is SSL (trust-all).
    pub use_ssl: bool,
    /// The web session token (required for single-port tunnel cookie).
    pub web_token: String,
    /// Which service to request on the single-port tunnel ("VIDEO" or "CDMEDIA").
    pub service: String,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            host: String::new(),
            single_port: false,
            kvm_port: DEFAULT_KVM_PORT,
            sec_web_port: DEFAULT_SEC_WEB_PORT,
            use_ssl: false,
            web_token: String::new(),
            service: "VIDEO".to_string(),
        }
    }
}

/// Establish the KVM video transport for the given options, returning a socket
/// ready to speak IVTP. In single-port mode this performs the tunnel handshake.
pub fn connect_video(opts: &ConnectOptions) -> io::Result<Transport> {
    if opts.single_port {
        connect_single_port(opts)
    } else {
        connect_multi_port(opts)
    }
}

/// Multi-port: direct TCP/TLS socket to the KVM port, no tunnel handshake.
fn connect_multi_port(opts: &ConnectOptions) -> io::Result<Transport> {
    if opts.use_ssl {
        connect_tls(&opts.host, opts.kvm_port)
    } else {
        Ok(Transport::Tcp(connect_tcp(&opts.host, opts.kvm_port)?))
    }
}

/// Single-port: socket to the web port, then the `CONNECT` + `JVIEWER` text
/// tunnel handshake, returning the (wrapped) socket ready for IVTP.
fn connect_single_port(opts: &ConnectOptions) -> io::Result<Transport> {
    let mut raw: Transport = if opts.use_ssl {
        connect_tls(&opts.host, opts.sec_web_port)?
    } else {
        Transport::Tcp(connect_tcp(&opts.host, opts.sec_web_port)?)
    };
    do_tunnel_handshake(&mut raw, &opts.host, opts.sec_web_port, &opts.service, &opts.web_token)?;
    Ok(raw)
}

/// Read until the peer has no immediately-buffered data, with a small silence
/// timeout, accumulating everything. Mirrors the Java `ReadFromConnectedSock`
/// loop (`while available() != 0 read`), made robust for Rust by using a short
/// read timeout on the underlying TCP socket.
fn read_until_silence(sock: &mut Transport, silence: Duration) -> io::Result<Vec<u8>> {
    let prev = current_read_timeout(sock);
    set_transport_read_timeout(sock, Some(silence))?;

    let mut out = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        match sock.read(&mut buf) {
            Ok(0) => break, // EOF
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => break,
            Err(e) => {
                let _ = set_transport_read_timeout(sock, prev);
                return Err(e);
            }
        }
    }
    let _ = set_transport_read_timeout(sock, prev);
    Ok(out)
}

/// Read the current read timeout of the underlying socket (None on failure).
fn current_read_timeout(t: &Transport) -> Option<Duration> {
    let tcp = match t {
        Transport::Tcp(s) => s,
        Transport::Tls(s) => s.get_ref(),
    };
    tcp.read_timeout().unwrap_or(None)
}

/// Configure (or clear) a read timeout on the raw TCP socket of a `Transport`.
pub fn set_transport_read_timeout(t: &mut Transport, dur: Option<Duration>) -> io::Result<()> {
    match t {
        Transport::Tcp(s) => s.set_read_timeout(dur),
        Transport::Tls(s) => s.get_mut().set_read_timeout(dur),
    }
}

/// Perform the single-port tunnel handshake. Ports `SinglePortKVM.doTunnelHandshake`:
///
/// ```text
/// CONNECT <host>:<secWebPort> HTTP/1.1\n cookie <webSessionToken>\r\n\r\n
/// JVIEWER <service> cookie <webSessionToken>\r\n\r\n
/// ```
///
/// then reads until the peer has no more buffered data, erroring if the reply
/// contains "ERROR".
pub fn do_tunnel_handshake(
    sock: &mut Transport,
    host: &str,
    sec_web_port: u16,
    service: &str,
    web_token: &str,
) -> io::Result<()> {
    let connect_line = format!(
        "CONNECT {}:{} HTTP/1.1\n cookie {}\r\n\r\n",
        host, sec_web_port, web_token
    );
    sock.write_all(connect_line.as_bytes())?;
    let viewer_line = format!("JVIEWER {} cookie {}\r\n\r\n", service, web_token);
    sock.write_all(viewer_line.as_bytes())?;
    sock.flush()?;

    // Read until silence. Use a 500ms silence window (generous for the two
    // short replies the BMC sends).
    let reply = read_until_silence(sock, Duration::from_millis(500))?;
    let text = String::from_utf8_lossy(&reply);
    if text.contains("ERROR") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("tunnel handshake rejected by server: {}", text.trim()),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};
    use std::sync::Arc;

    /// A tiny in-process TCP server helper for handshake tests.
    struct EchoServer(std::net::TcpListener);

    impl EchoServer {
        fn start() -> (Self, u16) {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            (EchoServer(l), port)
        }
    }

    #[test]
    fn tunnel_handshake_sends_expected_lines() {
        let (server, port) = EchoServer::start();
        let handle = std::thread::spawn(move || {
            let (mut c, _) = server.0.accept().unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            c.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            loop {
                match c.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.len() > 200 {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => break,
                    Err(_) => break,
                }
            }
            c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").unwrap();
            let _ = c.flush();
            buf
        });

        let mut sock = Transport::Tcp(connect_tcp("127.0.0.1", port).unwrap());
        do_tunnel_handshake(&mut sock, "10.0.0.5", 443, "VIDEO", "tok123").unwrap();
        let got = handle.join().unwrap();
        let text = String::from_utf8_lossy(&got);
        assert!(text.contains("CONNECT 10.0.0.5:443 HTTP/1.1"));
        assert!(text.contains("cookie tok123"));
        assert!(text.contains("JVIEWER VIDEO cookie tok123"));
    }

    #[test]
    fn tunnel_handshake_errors_on_error_reply() {
        let (server, port) = EchoServer::start();
        let handle = std::thread::spawn(move || {
            let (mut c, _) = server.0.accept().unwrap();
            let mut tmp = [0u8; 512];
            c.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            let _ = c.read(&mut tmp);
            c.write_all(b"ERROR: session invalid\r\n\r\n").unwrap();
            let _ = c.flush();
        });

        let mut sock = Transport::Tcp(connect_tcp("127.0.0.1", port).unwrap());
        let res = do_tunnel_handshake(&mut sock, "10.0.0.5", 443, "VIDEO", "bad");
        assert!(res.is_err());
        let _ = handle.join();
    }

    /// Build a self-signed cert + key in-memory for a TLS test server.
    fn test_cert() -> (openssl::x509::X509, openssl::pkey::PKey<openssl::pkey::Private>) {
        use openssl::asn1::Asn1Time;
        use openssl::bn::{BigNum, MsbOption};
        use openssl::hash::MessageDigest;
        use openssl::rsa::Rsa;
        use openssl::x509::extension::BasicConstraints;
        use openssl::x509::{X509NameBuilder, X509};

        let rsa = Rsa::generate(2048).unwrap();
        let key = openssl::pkey::PKey::from_rsa(rsa).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "test-bmc").unwrap();
        let name = name.build();

        let mut serial = BigNum::new().unwrap();
        serial.rand(159, MsbOption::MAYBE_ZERO, false).unwrap();
        let serial = serial.to_asn1_integer().unwrap();

        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder.set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref()).unwrap();
        builder.set_not_after(Asn1Time::days_from_now(2).unwrap().as_ref()).unwrap();
        builder.append_extension(BasicConstraints::new().critical().build().unwrap()).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        (builder.build(), key)
    }

    /// Start a TLS server that only offers legacy CBC cipher suites (the way an
    /// old AMI/ASRock BMC web server behaves: TLS 1.2 but no AEAD/ECDHE suites),
    /// and return its port. `connect_tls` must negotiate this where rustls can't.
    fn start_legacy_tls_server() -> (u16, std::sync::mpsc::Receiver<()>) {
        let (cert, key) = test_cert();
        let cert_der = cert.to_pem().unwrap();
        let key_der = key.private_key_to_pem_pkcs8().unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        // Build a plain acceptor (NOT mozilla_intermediate_v5, which raises the
        // security level and disables legacy suites) configured like an old BMC:
        // TLS 1.2 only, with only the AES128-SHA (CBC/RSA) cipher at SECLEVEL 0.
        let mut builder = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        builder.set_certificate(&cert).unwrap();
        builder.set_private_key(&key).unwrap();
        builder.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        builder.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
        // Drop every AEAD/ECDHE suite so only the CBC/RSA one remains.
        builder.set_cipher_list("AES128-SHA:@SECLEVEL=0").unwrap();
        let acceptor = Arc::new(builder.build());

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for _ in 0..1 {
                if let Ok((stream, _)) = listener.accept() {
                    if let Ok(mut tls) = acceptor.accept(stream) {
                        let _ = tls.write_all(b"LEGACY-TLS-OK\r\n");
                        let _ = tls.flush();
                    }
                }
            }
            let _ = tx.send(());
        });
        let _ = cert_der;
        let _ = key_der;
        (port, rx)
    }

    #[test]
    fn tls_connects_to_legacy_cbc_only_server() {
        let (port, done) = start_legacy_tls_server();
        let mut transport = connect_tls("127.0.0.1", port).unwrap();
        // After the TLS handshake the server sends a marker; read it back.
        let mut buf = [0u8; 64];
        let mut n = 0;
        while n < buf.len() {
            match transport.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(
            text.contains("LEGACY-TLS-OK"),
            "should connect to a legacy CBC-only server, got {:?}",
            text
        );
        let _ = done.recv_timeout(Duration::from_secs(5));
    }
}
