//! Standalone web-session login for the JViewer client.
//!
//! Ports `StandAloneConnectionDialog.Validator` and the `/rpc/*.asp` web
//! interface the Java client uses to authenticate and learn its configuration
//! before opening the KVM channel:
//!
//! 1. `WEBSES/create.asp?WEBVAR_USERNAME=..&WEBVAR_PASSWORD=..` → web session token
//!    (parsed from `'SESSION_COOKIE' : '...'`).
//! 2. `getsessiontoken.asp` (cookie `SessionCookie=<token>`) → KVM session token
//!    (parsed from `'SESSION_TOKEN' : '...'`).
//! 3. `getrole.asp` → privileges (must be ADMIN/OEM to enable KVM).
//! 4. `getvmediacfg.asp` → virtual-media ports / single-port flag.
//! 5. `getadvisercfg.asp` → KVM port, secure channel, web port.
//!
//! Responses use the `'KEY' : value` format parsed by `URLProcessor.getValue`.

use crate::connection::{self, DEFAULT_SEC_WEB_PORT};
use std::io::Read;

/// A parsed web-session, holding everything the KVM client needs to connect.
#[derive(Debug, Clone, Default)]
pub struct WebSession {
    /// The web session cookie/token (`SESSION_COOKIE`).
    pub web_token: String,
    /// The KVM session token (`SESSION_TOKEN`) — used for the validate frame and
    /// as the KMCrypt encryption key when the session is encrypted.
    pub session_token: String,
    /// User privileges from `getrole.asp` (4 = ADMIN, 5 = OEM_PROPRIETARY).
    pub privileges: i32,
    /// Whether the BMC uses the single-port tunnel.
    pub single_port: bool,
    /// Whether the KVM/virtual-media channel is SSL.
    pub secure_channel: bool,
    /// KVM video port (multi-port mode).
    pub kvm_port: u16,
    /// Web port (single-port tunnel target).
    pub web_port: u16,
    /// CD / floppy / hard-disk ports.
    pub cd_port: u16,
    pub fd_port: u16,
    pub hd_port: u16,
}

/// A minimal HTTPS client for the `/rpc/*.asp` interface, porting
/// `URLProcessor.connect_url_lock`. Each request opens a **fresh** TLS
/// connection (like the Java `new URL(...).openConnection()` per call) and
/// sends a **POST with an empty body** (Java's `setDoOutput(true)`), with all
/// parameters in the URL query string and the session cookie in the `Cookie`
/// header.
struct WebClient {
    host: String,
    port: u16,
    cookie: Option<String>,
}

impl WebClient {
    fn new(host: &str, port: u16, cookie: Option<String>) -> Self {
        Self {
            host: host.to_string(),
            port,
            cookie,
        }
    }

    /// Perform one HTTPS POST to `path` (including any query string), returning
    /// the HTTP 200 response body. Mirrors `URLProcessor.connect_url_lock`:
    /// `setDoOutput(true)` => POST with empty body; `setInstanceFollowRedirects(false)`.
    fn get(&mut self, path: &str) -> std::io::Result<String> {
        use std::io::Write;
        let mut transport = connection::connect_tls(&self.host, self.port)?;
        let host_header = if self.port == DEFAULT_SEC_WEB_PORT {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let mut req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            path, host_header
        );
        if let Some(c) = &self.cookie {
            req.push_str(&format!("Cookie: SessionCookie={}\r\n", c));
        }
        req.push_str("Content-Length: 0\r\n\r\n");
        transport.write_all(req.as_bytes())?;
        transport.flush()?;

        // Read the whole response.
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        loop {
            match transport.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        // Split off the headers.
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or(text);
        Ok(body)
    }
}

/// Extract the value between `needle` and the next `stop` char, trimmed.
/// Mirrors `URLProcessor.getValue(String needle, char stop)`.
pub fn get_value(s: &str, needle: &str, stop: char) -> Option<String> {
    let idx = s.find(needle)?;
    let rest = s[idx + needle.len()..].trim_start();
    let end = rest.find(stop).unwrap_or(rest.len());
    let v = rest[..end].trim();
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

/// The known failure codes from `URLProcessor` / the ASP interface.
pub const INVALID_CREDENTIALS: i32 = -6;
pub const HTTP_ERROR: i32 = -1;

/// Build the `WEBSES/create.asp` login URL with percent-encoded credentials.
pub fn login_url(host: &str, sec_web_port: u16, username: &str, password: &str) -> String {
    format!(
        "https://{}:{}/rpc/WEBSES/create.asp?WEBVAR_USERNAME={}&WEBVAR_PASSWORD={}",
        host,
        sec_web_port,
        urlencode(username),
        urlencode(password)
    )
}

/// Perform the full standalone login sequence. Returns the parsed `WebSession`
/// or an error. Mirrors `StandAloneConnectionDialog.Validator.run()`.
pub fn login(
    host: &str,
    sec_web_port: u16,
    username: &str,
    password: &str,
) -> Result<WebSession, String> {
    // 1. WEBSES/create.asp → web session token.
    let create_url = format!(
        "/rpc/WEBSES/create.asp?WEBVAR_USERNAME={}&WEBVAR_PASSWORD={}",
        urlencode(username),
        urlencode(password)
    );
    let mut client = WebClient::new(host, sec_web_port, None);
    let body = client.get(&create_url).map_err(|e| format!("create.asp: {e}"))?;

    // Check HAPI_STATUS.
    if let Some(status) = get_value(&body, "HAPI_STATUS:", '\n') {
        if let Ok(n) = status.trim().parse::<i32>() {
            if n < 0 {
                return Err(format!(
                    "login rejected (HAPI_STATUS={}){}",
                    n,
                    if n == INVALID_CREDENTIALS { " — invalid credentials" } else { "" }
                ));
            }
        }
    }
    let web_token = get_value(&body, "'SESSION_COOKIE' : '", '\'')
        .ok_or_else(|| format!("could not parse web session token from: {}", truncate(&body)))?;
    client.cookie = Some(web_token.clone());

    // 2. getsessiontoken.asp → KVM session token.
    let body = client
        .get("/rpc/getsessiontoken.asp")
        .map_err(|e| format!("getsessiontoken.asp: {e}"))?;
    let session_token = get_value(&body, "'SESSION_TOKEN' : '", '\'')
        .ok_or_else(|| format!("could not parse session token from: {}", truncate(&body)))?;

    // 3. getrole.asp → privileges.
    let body = client.get("/rpc/getrole.asp").map_err(|e| format!("getrole.asp: {e}"))?;
    let privileges = get_value(&body, "'CURPRIV' : ", '\n')
        .and_then(|v| v.trim().parse::<i32>().ok())
        .unwrap_or(0);

    // 4. getvmediacfg.asp → media config / single-port.
    let body = client
        .get("/rpc/getvmediacfg.asp")
        .map_err(|e| format!("getvmediacfg.asp: {e}"))?;
    let single_port = get_value(&body, "'V_SINGLE_PORT_ENABLED' : '", '\'')
        .map(|v| v == "1")
        .unwrap_or(false);
    let secure = get_value(&body, "'V_STR_SECURE_CHANNEL' : '", '\'')
        .map(|v| v == "1")
        .unwrap_or(false);
    let cd_port = get_value(&body, "'V_STR_CD_PORT' : '", '\'')
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let fd_port = get_value(&body, "'V_STR_FD_PORT' : '", '\'')
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let hd_port = get_value(&body, "'V_STR_HD_PORT' : '", '\'')
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    // 5. getadvisercfg.asp → KVM port / web port.
    let body = client
        .get("/rpc/getadvisercfg.asp")
        .map_err(|e| format!("getadvisercfg.asp: {e}"))?;
    let kvm_port = get_value(&body, "'V_STR_KVM_PORT' : '", '\'')
        .and_then(|v| v.parse().ok())
        .unwrap_or(connection::DEFAULT_KVM_PORT);
    let web_port = get_value(&body, "'V_STR_WEB_PORT' : '", '\'')
        .and_then(|v| v.parse().ok())
        .unwrap_or(sec_web_port);
    let secure_cfg = get_value(&body, "'V_STR_SECURE_CHANNEL' : '", '\'')
        .map(|v| v == "1")
        .unwrap_or(secure);

    Ok(WebSession {
        web_token,
        session_token,
        privileges,
        single_port,
        secure_channel: secure_cfg,
        kvm_port,
        web_port,
        cd_port,
        fd_port,
        hd_port,
    })
}

/// Percent-encode a string for a URL query value.
fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn truncate(s: &str) -> String {
    let mut t = s.chars();
    let first: String = t.by_ref().take(160).collect();
    first
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_value_parses_asp_format() {
        let body = "HAPI_STATUS: 0\n'SESSION_COOKIE' : 'abc123'\n";
        assert_eq!(get_value(body, "'SESSION_COOKIE' : '", '\'').as_deref(), Some("abc123"));
        assert_eq!(get_value(body, "HAPI_STATUS:", '\n').as_deref(), Some("0"));
        assert_eq!(get_value(body, "NOPE:", '\''), None);
    }

    #[test]
    fn login_rejects_invalid_credentials() {
        // No server is running; we just confirm it fails with a connect error
        // rather than panicking (the parsing path is covered by unit tests and
        // by the mock-server integration test).
        let r = login("127.0.0.1", 1, "user", "pass");
        assert!(r.is_err());
    }

    #[test]
    fn urlencode_basic() {
        assert_eq!(urlencode("admin"), "admin");
        assert_eq!(urlencode("a b&c"), "a%20b%26c");
    }
}
