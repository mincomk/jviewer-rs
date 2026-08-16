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
//! Like the Java original, TLS is **trust-all** (the BMC uses a self-signed
//! certificate); this matches `Client` / `SinglePortKVM` which install an
//! `X509TrustManager` that accepts everything.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};

/// A transport that is either a raw TCP stream or a rustls TLS stream wrapping
/// the same TCP socket. Both are `Read + Write + Send`.
#[allow(clippy::large_enum_variant)]
pub enum Transport {
    Tcp(TcpStream),
    Tls(StreamOwned<ClientConnection, TcpStream>),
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

/// A trust-all `ServerCertVerifier` matching the Java `X509TrustManager` that
/// accepts every certificate.
#[derive(Debug)]
struct TrustAllVerifier;

impl ServerCertVerifier for TrustAllVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

/// Build a trust-all rustls client config.
fn trust_all_config() -> io::Result<Arc<ClientConfig>> {
    let cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TrustAllVerifier))
        .with_no_client_auth();
    Ok(Arc::new(cfg))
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

/// Wrap an existing TCP stream in a trust-all TLS client connection for `host`.
pub fn wrap_tls(host: &str, tcp: TcpStream) -> io::Result<Transport> {
    let config = trust_all_config()?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid hostname for TLS"))?;
    let conn = ClientConnection::new(config, server_name)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("TLS setup: {e}")))?;
    let stream = StreamOwned::new(conn, tcp);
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
        Transport::Tls(s) => &s.sock,
    };
    tcp.read_timeout().unwrap_or(None)
}

/// Configure (or clear) a read timeout on the raw TCP socket of a `Transport`.
pub fn set_transport_read_timeout(t: &mut Transport, dur: Option<Duration>) -> io::Result<()> {
    match t {
        Transport::Tcp(s) => s.set_read_timeout(dur),
        // rustls exposes `StreamOwned::sock` as a public field (`pub sock`), so
        // we can reach the underlying socket through it.
        Transport::Tls(s) => s.sock.set_read_timeout(dur),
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
            // read whatever arrives until socket closes or silence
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
            // read the request lines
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
}
