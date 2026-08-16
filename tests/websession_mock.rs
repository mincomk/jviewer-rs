//! End-to-end test of the standalone web login against a real (in-process) HTTPS
//! BMC. This exercises the full `websession::login` path over a TLS socket: it
//! verifies the client sends **POST** requests (Java `setDoOutput(true)`), opens a
//! **fresh connection per request**, sends the `SessionCookie` cookie, and parses
//! the `'KEY' : value` responses.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use jviewer::websession;

/// Build a self-signed cert + key for the mock BMC.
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

    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&serial).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref()).unwrap();
    b.set_not_after(Asn1Time::days_from_now(2).unwrap().as_ref()).unwrap();
    b.append_extension(BasicConstraints::new().critical().build().unwrap()).unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    (b.build(), key)
}

/// Response body for each `/rpc/*.asp` endpoint.
fn response_for(path: &str) -> &'static str {
    if path.starts_with("/rpc/WEBSES/create.asp") {
        "HAPI_STATUS: 0\n'SESSION_COOKIE' : 'web-tok-123'\n"
    } else if path.starts_with("/rpc/getsessiontoken.asp") {
        "'SESSION_TOKEN' : 'sess-tok-456'\n"
    } else if path.starts_with("/rpc/getrole.asp") {
        "'CURPRIV' : 4\n"
    } else if path.starts_with("/rpc/getvmediacfg.asp") {
        "'V_SINGLE_PORT_ENABLED' : '1'\n'V_STR_SECURE_CHANNEL' : '1'\n\
         'V_STR_CD_PORT' : '9000'\n'V_STR_FD_PORT' : '9001'\n'V_STR_HD_PORT' : '9002'\n"
    } else if path.starts_with("/rpc/getadvisercfg.asp") {
        "'V_STR_KVM_PORT' : '7578'\n'V_STR_WEB_PORT' : '443'\n'V_STR_SECURE_CHANNEL' : '1'\n"
    } else {
        "HAPI_STATUS: -1\n"
    }
}

/// Start a TLS BMC that serves the login endpoints, and return its port plus a
/// channel that receives the observed request lines (for asserting POST / cookie).
fn start_tls_bmc() -> (u16, mpsc::Receiver<String>) {
    let (cert, key) = test_cert();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut builder = openssl::ssl::SslAcceptor::mozilla_intermediate(
        openssl::ssl::SslMethod::tls(),
    )
    .unwrap();
    builder.set_certificate(&cert).unwrap();
    builder.set_private_key(&key).unwrap();
    let acceptor = Arc::new(builder.build());

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        // Serve 5 requests (one per login step).
        for _ in 0..5 {
            let (stream, _) = listener.accept().unwrap();
            let mut tls = match acceptor.accept(stream) {
                Ok(s) => s,
                Err(_) => continue,
            };
            // Read the request headers (until blank line).
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            loop {
                match tls.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let req = String::from_utf8_lossy(&buf).to_string();
            let _ = tx.send(req.clone());

            // Extract request line: e.g. "POST /rpc/getrole.asp HTTP/1.1".
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            let body = response_for(&path);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
            let _ = tls.shutdown();
        }
    });
    (port, rx)
}

#[test]
fn login_uses_post_and_fresh_connection_per_request() {
    let (port, rx) = start_tls_bmc();
    let web = websession::login("127.0.0.1", port, "admin", "secret").expect("login succeeds");

    assert_eq!(web.web_token, "web-tok-123");
    assert_eq!(web.session_token, "sess-tok-456");
    assert_eq!(web.privileges, 4);
    assert!(web.single_port);
    assert!(web.secure_channel);
    assert_eq!(web.kvm_port, 7578);
    assert_eq!(web.cd_port, 9000);

    // We expect 5 requests, each a POST on its own connection, with the session
    // cookie set after create.asp. Verify the observed request lines.
    let mut reqs: Vec<String> = Vec::new();
    while let Ok(r) = rx.recv_timeout(Duration::from_secs(3)) {
        reqs.push(r);
        if reqs.len() == 5 {
            break;
        }
    }
    assert_eq!(reqs.len(), 5, "expected 5 login requests, got {reqs:?}");

    // Request 1: create.asp, no cookie yet.
    let first = reqs[0].lines().next().unwrap().to_string();
    assert!(first.starts_with("POST "), "expected POST, got: {first}");
    assert!(first.contains("/rpc/WEBSES/create.asp"));
    assert!(first.contains("WEBVAR_USERNAME=admin"));
    assert!(first.contains("WEBVAR_PASSWORD=secret"));
    assert!(!reqs[0].contains("Cookie:"), "create.asp should have no cookie");

    // Requests 2..5: cookie must be present.
    for (i, r) in reqs.iter().enumerate().skip(1) {
        let line = r.lines().next().unwrap().to_string();
        assert!(line.starts_with("POST "), "req {i} expected POST, got: {line}");
        assert!(r.contains("Cookie: SessionCookie=web-tok-123"), "req {i} missing cookie: {r}");
    }

    // 2nd request should be getsessiontoken.asp.
    assert!(reqs[1].contains("/rpc/getsessiontoken.asp"));
    // 5th request getadvisercfg.asp.
    assert!(reqs[4].contains("/rpc/getadvisercfg.asp"));
}
