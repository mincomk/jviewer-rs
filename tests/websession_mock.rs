//! Tests for the standalone web login: ASP response parsing and request URL
//! construction.
//!
//! The real `websession::login` uses trust-all HTTPS, which is covered
//! structurally by the connection layer; here we exercise the byte-accurate
//! parser against the exact `'KEY' : value` response shapes the BMC returns,
//! plus the URL encoding used for the login request.

use jviewer::websession;

#[test]
fn parses_websession_tokens_and_config() {
    // Same bodies the mock BMC would serve for each /rpc/*.asp endpoint.
    let create = "HAPI_STATUS: 0\n'SESSION_COOKIE' : 'web-tok-123'\n";
    let sess = "'SESSION_TOKEN' : 'sess-tok-456'\n";
    let role = "'CURPRIV' : 4\n";
    let vmed = "'V_SINGLE_PORT_ENABLED' : '1'\n'V_STR_SECURE_CHANNEL' : '1'\n\
               'V_STR_CD_PORT' : '9000'\n'V_STR_FD_PORT' : '9001'\n'V_STR_HD_PORT' : '9002'\n";
    let adv = "'V_STR_KVM_PORT' : '7578'\n'V_STR_WEB_PORT' : '443'\n'V_STR_SECURE_CHANNEL' : '1'\n";

    let web_token = websession::get_value(create, "'SESSION_COOKIE' : '", '\'').unwrap();
    let session_token = websession::get_value(sess, "'SESSION_TOKEN' : '", '\'').unwrap();
    let privs: i32 = websession::get_value(role, "'CURPRIV' : ", '\n').unwrap().trim().parse().unwrap();
    let single_port = websession::get_value(vmed, "'V_SINGLE_PORT_ENABLED' : '", '\'') == Some("1".into());
    let secure = websession::get_value(vmed, "'V_STR_SECURE_CHANNEL' : '", '\'') == Some("1".into());
    let cd_port: u16 = websession::get_value(vmed, "'V_STR_CD_PORT' : '", '\'') .unwrap().parse().unwrap();
    let kvm_port: u16 = websession::get_value(adv, "'V_STR_KVM_PORT' : '", '\'') .unwrap().parse().unwrap();

    assert_eq!(web_token, "web-tok-123");
    assert_eq!(session_token, "sess-tok-456");
    assert_eq!(privs, 4);
    assert!(single_port);
    assert!(secure);
    assert_eq!(cd_port, 9000);
    assert_eq!(kvm_port, 7578);
}

#[test]
fn login_request_url_encodes_credentials() {
    // Verify the create.asp URL is built with percent-encoded credentials.
    let u = websession::login_url("10.0.0.5", 443, "admin", "s3cret p@ss");
    assert!(u.starts_with("https://10.0.0.5:443/rpc/WEBSES/create.asp"));
    assert!(u.contains("WEBVAR_USERNAME=admin"));
    assert!(u.contains("WEBVAR_PASSWORD=s3cret%20p%40ss"));
}

#[test]
fn invalid_credentials_detected() {
    let bad = "HAPI_STATUS: -6\n'SESSION_COOKIE' : 'x'\n";
    let status: i32 = websession::get_value(bad, "HAPI_STATUS:", '\n')
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(status, websession::INVALID_CREDENTIALS);
}
