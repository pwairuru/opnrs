use super::*;
use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const TEST_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDTTCCAjWgAwIBAgIUYcHptkCmUmlWozihfWWHdWJUVI8wDQYJKoZIhvcNAQEL
BQAwGDEWMBQGA1UEAwwNT1BOcnMgVGVzdCBDQTAeFw0yNjEyMTcyMTU0NDVaFw0z
NjEyMTQyMTU0NDVaMBQxEjAQBgNVBAMMCTEyNy4wLjAuMTCCASIwDQYJKoZIhvcN
AQEBBQADggEPADCCAQoCggEBAJihMamNsDEGPrKVjz3BQizXkTZBcdl4Q8uziWa1
rH6Cu9usrB5DCYGtzS98G45/Se31JIA1lzY6GCwFAyaoCGcBBk7Slco+irPZJyYq
aGH7s5KyuBp4lzEUFnBl/Pc1+j8RB/PnFlBy3/cwZEZ+uEfyoThKADJ1ANf6QzQz
dFBIcK2i9ib1Pj1592rDMtWcL393z/BNH+MTcTR5YhT0fQkXheZFanf/fGlxIyb+
5mS1CNf/PvrFdUfwc+xEaY15fIhZkK4wFA5KM1Uca4JMkBZ4LhbVNVl/TBExZ3Ux
Rw73+Jt4Jb0GZGUFHctLuSgwF60Gn2+xPTxUx4TxrID5aaMCAwEAAaOBkjCBjzAa
BgNVHREEEzARhwR/AAABgglsb2NhbGhvc3QwDAYDVR0TAQH/BAIwADAOBgNVHQ8B
Af8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHQYDVR0OBBYEFEM/nKe0lXTg
Re5eugY3oGOD07UcMB8GA1UdIwQYMBaAFLCj0zjnqCZ8dKFbTFMXwBWrCKmuMA0G
CSqGSIb3DQEBCwUAA4IBAQA7J2PAOT2MMJKvejZv4YbJwOMymJmliohBNoeScCIJ
thy/J1kji5+Qzv/uvxU/P8U9+592LfAiKWAqegPkaB6GStLVcaHimG71jPSI6ZEj
Io8Ii/Ngjsq2Tq8diKkvEx5JyF/s6SfL09fkhQXKz3ZnspnYlSZ6bojlbhg2R4zN
oiQORxeJVaDHwuvI66txiS0GBQBmOlE9X7/DFVp1iBfcmA8XL5/b49WnyEK9P3DU
crhzLwguzOEyRkk6DlQh2TjWvkwXe8BW+JCtAoLCYbiaFgGywUrKZp1V6rfxB2i0
4zja4dGoUBywhz4cOS5VjkFzjokUq1TS1jJYWNJNJSCx
-----END CERTIFICATE-----
"#;
const TEST_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCYoTGpjbAxBj6y
lY89wUIs15E2QXHZeEPLs4lmtax+grvbrKweQwmBrc0vfBuOf0nt9SSANZc2Ohgs
BQMmqAhnAQZO0pXKPoqz2ScmKmhh+7OSsrgaeJcxFBZwZfz3Nfo/EQfz5xZQct/3
MGRGfrhH8qE4SgAydQDX+kM0M3RQSHCtovYm9T49efdqwzLVnC9/d8/wTR/jE3E0
eWIU9H0JF4XmRWp3/3xpcSMm/uZktQjX/z76xXVH8HPsRGmNeXyIWZCuMBQOSjNV
HGuCTJAWeC4W1TVZf0wRMWd1MUcO9/ibeCW9BmRlBR3LS7koMBetBp9vsT08VMeE
8ayA+WmjAgMBAAECggEAQ1R0kn3hGDdPiDtGxbDPzvVHZz5GiW8uxRkNx2PkVKi6
U2VgRjc/Zdf0WHqws1M+mzzVncNGUdMd36lUYwSkNEA09qeaEW42hLEKPqFdi7/b
zx6M7Yx98dYRMgMjrTBAFPsf3X33D4UlfKd5zMlQ5NhJO4oVfSy1MxGA/PGn4VPt
BOMeqRvqO1FjNM5BdIazixbN5P02KLhBYXY8/DA2at9/CPWAuS8lAQM+ICosHR9V
Q30hzKkLok4uq5jiIfAHDk1NJ2uS6mLqTSzKCO1XmTopBxxoEbzN3kUMGFptyjiH
lVHWQ7oQlSH9ckHfYSd2qrNoRgUCdM5JzGMBvW1UjQKBgQDJ3ozXSirC5ly6P1UL
11RMhjclwYs/ejs8JKSfXtdCLjseGe76CsDJQfSjB+hrHLIfYxRguv00Zh3at3i0
N/CpiVKu+BPleBsKHixCmN8KXaPEpasKnXjbyyfWD+Y3+m1Co3zQZaXy6sf9GGei
oNpuft+NFzQ+t2nf/CuFcyeGNQKBgQDBjo4T4V5Gsh14DZkxmVZ7u0vN7WX09Bxp
Tu9BRVl6UT0X1HGpd+uyVXIRcvjiz3KgZXm0SHqo3wInbCtiNvGZm+f/AqQeoWVj
BwzJMDOqA2PnTIl1HnCV/q9q0fOeqnB+PvxQxYiLYFnNvUVBld8QbDYtqek+6e2I
jg7GZzbLdwKBgGXjVAbdwlN43diLWquNVVkCbRc7ZsL1OKyUehqOTetzVhdNU5cU
klWCWq1msmJNq4G4CnMALgiiefMIo32itm97hiYVxEUPp+YlcIV0jy62MJByZbAH
5xZYpZSflb0vQrJdvgOZKnc/FQ2jobstoNIga0jVK2N0Q5Xvuy+x/YL5AoGBAJMA
n+t9aMqskDETstu2p7ZFY6c8vAi0NbfNWWzrLK/3bzzf/otFJt9EgeO6vEgWYepr
52kC+xWyecJTJwfqzsdpX2OQL/GLhqMVQaKzVymydXe/603mFn/09Glel3ZT4Cgh
0iPOQowIW2wkaasMFmQ0q1k3CIzdwafKrHIHBdi1AoGBAIrbmnkL3Z0xZL80Zp2j
c3u0suT0geD92Vo0vAsdb5ZXMCJl+QRg6IZ2ppaebr0aB8afvDBgVG3IJogr/kic
zGYBpvqsfcZ+Pe91EsVdmgM0DHCYfq2jQApVTuXwQ6W1Xd72cBxtUp3BQ0KMZSEE
hb10wJqXPNhbZsgusoZlraG8
-----END PRIVATE KEY-----
"#;
const TEST_CA_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDITCCAgmgAwIBAgIUW23hMQJY5J5DIiVsj8C9Mceqz6owDQYJKoZIhvcNAQEL
BQAwGDEWMBQGA1UEAwwNT1BOcnMgVGVzdCBDQTAeFw0yNjEyMTcyMTU0NDVaFw0z
NjEyMTQyMTU0NDVaMBgxFjAUBgNVBAMMDU9QTnJzIFRlc3QgQ0EwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQDC1S9/id9SNqm1JKol9RNTkeP1APEBTKye
aERZO6GgNM2MDVeyf9+WC6Imuv0Y95f0++Am5r6grOJEv/33wPniFjH2WsVqc/C9
rwkrWhquodRunccMyrZyi+VBK2n+gylua5go+tQ+xjOGLFWWSvetohNuXxQQxguB
Rsk/VygFTpVxG5R3IyLRwQKudXpjVulYThNahewky7MzFPqd7ugXKyHXv9OJNNJl
BfDcuhjsz51Ea9HsaXdjYMbpC9YaC5tJIA0ltk2cRYGHdlRh7FgexTndS3oU4pqH
npOyI/YTmKHyAuebcMtcpy9rWGya5Z2rYPMrqcaAWSB4BYaQa1GHAgMBAAGjYzBh
MB0GA1UdDgQWBBSwo9M456gmfHShW0xTF8AVqwiprjAfBgNVHSMEGDAWgBSwo9M4
56gmfHShW0xTF8AVqwiprjAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIB
BjANBgkqhkiG9w0BAQsFAAOCAQEAlCf4akOIbdDLAiJvpBrmPqBn6qwnyRBgHuSB
OMXwI6+5ym9tU9zasgJDfaQwXH9xLLEIHNAAmquUAycCC+3Et61ZODBMqr0JZkB0
JTZQk8E7Ta9viO3aXJESk5i5TXP3tJVl7JXIdrTtDFnG7opIUQvq7OpXaGkGidBu
xiGGinHzftMCMEoVyHqR3/Y1XlK5QXkVEoejfOSuG91pdkoaHgxVfs4M3KUzZf88
q3pi5SYhBTWchTbNWukw64Y2CPUZmYaXt0fhpXalLfY9SC+t5AVv4CpaLYFVYgWI
skaZnU+h5cuWzITkQY9nU7fRiAr2ziG5iU2i3XbkNNMiN0WRJw==
-----END CERTIFICATE-----
"#;

struct TestStream(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>);

impl Read for TestStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for TestStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[allow(deprecated)]
fn test_server_config() -> Arc<rustls::ServerConfig> {
    let mut cert_reader = BufReader::new(TEST_CERT_PEM.as_bytes());
    let certs = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .expect("test cert");
    let mut key_reader = BufReader::new(TEST_KEY_PEM.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .expect("test key parse")
        .expect("test key");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocols")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server cert");
    Arc::new(cfg)
}

fn accept_test_stream(
    listener: &TcpListener,
    config: Arc<rustls::ServerConfig>,
) -> Result<TestStream, String> {
    let (mut tcp, _) = listener
        .accept()
        .map_err(|err| format!("server accept: {err}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|err| format!("server timeout: {err}"))?;
    let mut conn =
        rustls::ServerConnection::new(config).map_err(|err| format!("server TLS setup: {err}"))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)
            .map_err(|err| format!("server TLS handshake: {err}"))?;
    }
    Ok(TestStream(Box::new(rustls::StreamOwned::new(conn, tcp))))
}

fn test_ca_path() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        let path =
            std::env::temp_dir().join(format!("opnrs-ldap-test-ca-{}.pem", std::process::id()));
        std::fs::write(&path, TEST_CA_PEM).expect("write test CA");
        path.to_string_lossy().into_owned()
    })
}

use crate::aaa::{AuthConfig, GroupRoleMapping};
use crate::{authenticate_external, AuthBackend, AuthBackendError};

// ---------------------------------------------------------------------------
// Mock LDAP server helpers (minimal BER over local TCP)
// ---------------------------------------------------------------------------

fn read_frame(stream: &mut TestStream) -> Result<Vec<u8>, String> {
    let mut tag = [0u8; 1];
    stream
        .read_exact(&mut tag)
        .map_err(|err| format!("server read tag: {err}"))?;
    if tag[0] != 0x30 {
        return Err(format!("server expected SEQUENCE, got 0x{:02x}", tag[0]));
    }
    let mut first = [0u8; 1];
    stream
        .read_exact(&mut first)
        .map_err(|err| format!("server read length: {err}"))?;
    let len = if first[0] & 0x80 == 0 {
        usize::from(first[0])
    } else {
        let count = usize::from(first[0] & 0x7f);
        if count == 0 || count > 4 {
            return Err("server bad BER length".into());
        }
        let mut len_bytes = [0u8; 4];
        stream
            .read_exact(&mut len_bytes[..count])
            .map_err(|err| format!("server read length bytes: {err}"))?;
        let mut len = 0usize;
        for &byte in &len_bytes[..count] {
            len = (len << 8) | usize::from(byte);
        }
        len
    };
    let mut body = vec![0u8; len];
    stream
        .read_exact(&mut body)
        .map_err(|err| format!("server read body: {err}"))?;
    Ok(encode_tlv(0x30, &body))
}

fn split_message(frame: &[u8]) -> Result<(i32, u8, Vec<u8>), String> {
    let mut outer = BerReader::new(frame);
    let (tag, body) = outer.read_tlv().map_err(|err| err.to_string())?;
    if tag != 0x30 || outer.remaining() != 0 {
        return Err("server bad message envelope".into());
    }
    let mut seq = BerReader::new(body);
    let id = seq.read_integer(0x02).map_err(|err| err.to_string())? as i32;
    let (op_tag, op_body) = seq.read_tlv().map_err(|err| err.to_string())?;
    if seq.remaining() != 0 {
        return Err("server trailing message bytes".into());
    }
    Ok((id, op_tag, op_body.to_vec()))
}

fn parse_bind_body(body: &[u8]) -> Result<(String, String), String> {
    let mut reader = BerReader::new(body);
    let version = reader.read_integer(0x02).map_err(|err| err.to_string())?;
    if version != 3 {
        return Err(format!("server expected LDAP v3, got {version}"));
    }
    let dn = String::from_utf8_lossy(reader.read_octet_string().map_err(|err| err.to_string())?)
        .into_owned();
    let (tag, password) = reader.read_tlv().map_err(|err| err.to_string())?;
    if tag != 0x80 {
        return Err("server expected simple auth tag 0x80".into());
    }
    Ok((dn, String::from_utf8_lossy(password).into_owned()))
}

struct SearchBody {
    base_dn: String,
    filter_tag: u8,
    filter_content: Vec<u8>,
    attributes: Vec<String>,
}

fn parse_search_body(body: &[u8]) -> Result<SearchBody, String> {
    let mut reader = BerReader::new(body);
    let base_dn =
        String::from_utf8_lossy(reader.read_octet_string().map_err(|err| err.to_string())?)
            .into_owned();
    let scope = reader.read_integer(0x0a).map_err(|err| err.to_string())?;
    if scope != 2 {
        return Err("server expected wholeSubtree scope".into());
    }
    let _deref = reader.read_integer(0x0a).map_err(|err| err.to_string())?;
    let _size = reader.read_integer(0x02).map_err(|err| err.to_string())?;
    let _time = reader.read_integer(0x02).map_err(|err| err.to_string())?;
    let _types = reader.read_expected(0x01).map_err(|err| err.to_string())?;
    let (filter_tag, filter_content) = reader.read_tlv().map_err(|err| err.to_string())?;
    let filter_content = filter_content.to_vec();
    let attrs_content = reader.read_expected(0x30).map_err(|err| err.to_string())?;
    let mut attrs_reader = BerReader::new(attrs_content);
    let mut attributes = Vec::new();
    while attrs_reader.remaining() > 0 {
        attributes.push(
            String::from_utf8_lossy(
                attrs_reader
                    .read_octet_string()
                    .map_err(|err| err.to_string())?,
            )
            .into_owned(),
        );
    }
    Ok(SearchBody {
        base_dn,
        filter_tag,
        filter_content,
        attributes,
    })
}

fn parse_equality_filter(content: &[u8]) -> Result<(String, Vec<u8>), String> {
    let mut reader = BerReader::new(content);
    let attr = String::from_utf8_lossy(reader.read_octet_string().map_err(|err| err.to_string())?)
        .into_owned();
    let value = reader
        .read_octet_string()
        .map_err(|err| err.to_string())?
        .to_vec();
    Ok((attr, value))
}

fn write_message(stream: &mut TestStream, message: &[u8]) -> Result<(), String> {
    stream
        .write_all(message)
        .map_err(|err| format!("server write: {err}"))?;
    stream.flush().map_err(|err| format!("server flush: {err}"))
}

fn result_message(message_id: i32, op_tag: u8, code: i64, diagnostic: &str) -> Vec<u8> {
    let mut body = encode_enum(code);
    body.extend_from_slice(&encode_octet_string(0x04, b""));
    body.extend_from_slice(&encode_octet_string(0x04, diagnostic.as_bytes()));
    encode_message(message_id, encode_tlv(op_tag, &body))
}

fn send_bind_response(
    stream: &mut TestStream,
    message_id: i32,
    code: i64,
    diagnostic: &str,
) -> Result<(), String> {
    write_message(stream, &result_message(message_id, 0x61, code, diagnostic))
}

fn send_search_done(
    stream: &mut TestStream,
    message_id: i32,
    code: i64,
    diagnostic: &str,
) -> Result<(), String> {
    write_message(stream, &result_message(message_id, 0x65, code, diagnostic))
}

fn search_entry_message(message_id: i32, dn: &str, attributes: &[(&str, &[&str])]) -> Vec<u8> {
    let mut body = encode_octet_string(0x04, dn.as_bytes());
    let mut attrs_seq = Vec::new();
    for (name, values) in attributes {
        let mut vals = Vec::new();
        for value in *values {
            vals.extend_from_slice(&encode_octet_string(0x04, value.as_bytes()));
        }
        let mut attr = encode_octet_string(0x04, name.as_bytes());
        attr.extend_from_slice(&encode_tlv(0x31, &vals));
        attrs_seq.extend_from_slice(&encode_tlv(0x30, &attr));
    }
    body.extend_from_slice(&encode_tlv(0x30, &attrs_seq));
    encode_message(message_id, encode_tlv(0x64, &body))
}

fn send_search_entry(
    stream: &mut TestStream,
    message_id: i32,
    dn: &str,
    attributes: &[(&str, &[&str])],
) -> Result<(), String> {
    write_message(stream, &search_entry_message(message_id, dn, attributes))
}

fn spawn_server<F>(connections: usize, handler: F) -> (SocketAddr, JoinHandle<Result<(), String>>)
where
    F: Fn(&mut TestStream, usize) -> Result<(), String> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock LDAP");
    let addr = listener.local_addr().expect("mock addr");
    let server_config = test_server_config();
    let handle = thread::spawn(move || {
        for index in 0..connections {
            let mut stream = accept_test_stream(&listener, server_config.clone())?;
            handler(&mut stream, index)?;
        }
        Ok(())
    });
    (addr, handle)
}

#[derive(Clone)]
struct MockBehavior {
    service_dn: String,
    service_password: String,
    base_dn: String,
    filter_attr: String,
    filter_value: Vec<u8>,
    group_attribute: String,
    groups: Vec<String>,
    user_dn: String,
    user_password: String,
    search_done_code: i64,
    search_entries: usize,
    bind_code_override: Option<i64>,
}

impl MockBehavior {
    fn new() -> Self {
        Self {
            service_dn: "cn=svc,dc=example,dc=com".into(),
            service_password: "svc-pass".into(),
            base_dn: "dc=example,dc=com".into(),
            filter_attr: "uid".into(),
            filter_value: b"alice".to_vec(),
            group_attribute: "memberOf".into(),
            groups: vec![
                "CN=admins,OU=Groups,DC=example,DC=com".into(),
                "CN=helpdesk,OU=Groups,DC=example,DC=com".into(),
            ],
            user_dn: "uid=alice,ou=People,dc=example,dc=com".into(),
            user_password: "alice-secret".into(),
            search_done_code: 0,
            search_entries: 1,
            bind_code_override: None,
        }
    }

    fn spawn(self, connections: usize) -> (SocketAddr, JoinHandle<Result<(), String>>) {
        spawn_server(connections, move |stream, index| {
            if index == 0 {
                let frame = read_frame(stream)?;
                let (id, op, body) = split_message(&frame)?;
                if op != 0x60 {
                    return Err(format!("expected bind request, got 0x{op:02x}"));
                }
                let (dn, password) = parse_bind_body(&body)?;
                let service_ok = dn == self.service_dn && password == self.service_password;
                let code = self
                    .bind_code_override
                    .unwrap_or(if service_ok { 0 } else { 49 });
                send_bind_response(stream, id, code, "")?;
                if code != 0 {
                    return Ok(());
                }

                let frame = read_frame(stream)?;
                let (search_id, op, body) = split_message(&frame)?;
                if op != 0x63 {
                    return Err(format!("expected search request, got 0x{op:02x}"));
                }
                let search = parse_search_body(&body)?;
                if search.base_dn != self.base_dn {
                    return Err(format!("unexpected base_dn {}", search.base_dn));
                }
                if search.filter_tag != 0xa3 {
                    return Err(format!(
                        "expected equality filter, got 0x{:02x}",
                        search.filter_tag
                    ));
                }
                let (attr, value) = parse_equality_filter(&search.filter_content)?;
                if attr != self.filter_attr || value != self.filter_value {
                    return Err(format!(
                        "unexpected filter {attr}={:?}",
                        String::from_utf8_lossy(&value)
                    ));
                }
                if !search
                    .attributes
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(&self.group_attribute))
                {
                    return Err("group attribute was not requested".into());
                }

                if self.search_done_code != 0 {
                    send_search_done(stream, search_id, self.search_done_code, "")?;
                    return Ok(());
                }
                let group_refs: Vec<&str> = self.groups.iter().map(String::as_str).collect();
                for _ in 0..self.search_entries {
                    let result = send_search_entry(
                        stream,
                        search_id,
                        &self.user_dn,
                        &[(&self.group_attribute, group_refs.as_slice())],
                    );
                    if self.search_entries <= 1 {
                        result?;
                    }
                }
                let _ = send_search_done(stream, search_id, 0, "");
                Ok(())
            } else {
                let frame = read_frame(stream)?;
                let (id, op, body) = split_message(&frame)?;
                if op != 0x60 {
                    return Err(format!("expected user bind request, got 0x{op:02x}"));
                }
                let (dn, password) = parse_bind_body(&body)?;
                let code = if dn == self.user_dn && password == self.user_password {
                    0
                } else {
                    49
                };
                send_bind_response(stream, id, code, "")
            }
        })
    }
}

fn ldap_config(addr: SocketAddr) -> LdapConfig {
    LdapConfig {
        enabled: true,
        url: format!("ldaps://{}", addr),
        bind_dn: Some("cn=svc,dc=example,dc=com".into()),
        bind_password: Some("svc-pass".into()),
        base_dn: "dc=example,dc=com".into(),
        user_filter: "(uid={username})".into(),
        group_attribute: "memberOf".into(),
        timeout_secs: 2,
        tls_ca_path: Some(test_ca_path().to_string()),
        verify_tls: true,
        description: String::new(),
    }
}

fn mappings() -> Vec<GroupRoleMapping> {
    vec![
        GroupRoleMapping {
            attribute_value: "CN=admins,OU=Groups,DC=example,DC=com".into(),
            role: Role::Admin,
        },
        GroupRoleMapping {
            attribute_value: "helpdesk".into(),
            role: Role::Operator,
        },
    ]
}

// ---------------------------------------------------------------------------
// BER and filter unit tests
// ---------------------------------------------------------------------------

#[test]
fn ber_length_and_integer_encoding() {
    let mut out = Vec::new();
    encode_length(0, &mut out);
    assert_eq!(out, vec![0]);
    let mut out = Vec::new();
    encode_length(127, &mut out);
    assert_eq!(out, vec![127]);
    let mut out = Vec::new();
    encode_length(128, &mut out);
    assert_eq!(out, vec![0x81, 0x80]);
    let mut out = Vec::new();
    encode_length(300, &mut out);
    assert_eq!(out, vec![0x82, 0x01, 0x2c]);

    assert_eq!(encode_integer(0x02, 0), vec![0x02, 0x01, 0x00]);
    assert_eq!(encode_integer(0x02, 127), vec![0x02, 0x01, 0x7f]);
    assert_eq!(encode_integer(0x02, 128), vec![0x02, 0x02, 0x00, 0x80]);
    assert_eq!(encode_integer(0x0a, 2), vec![0x0a, 0x01, 0x02]);
    for value in [
        0i64,
        1,
        127,
        128,
        255,
        256,
        32767,
        32768,
        i64::from(i32::MAX),
    ] {
        let encoded = encode_integer(0x02, value);
        let mut reader = BerReader::new(&encoded);
        assert_eq!(reader.read_integer(0x02).unwrap(), value);
        assert_eq!(reader.remaining(), 0);
    }
    assert!(decode_integer(&[]).is_err());
    assert!(decode_integer(&[0u8; 9]).is_err());

    // Long-form TLV round trip.
    let data = vec![0x5au8; 300];
    let tlv = encode_tlv(0x04, &data);
    assert_eq!(&tlv[..3], &[0x04, 0x82, 0x01]);
    let mut reader = BerReader::new(&tlv);
    assert_eq!(reader.read_octet_string().unwrap(), data.as_slice());

    // Truncated/invalid TLVs are rejected.
    assert!(BerReader::new(&[0x04]).read_tlv().is_err());
    assert!(BerReader::new(&[0x04, 0x05, 0x01]).read_tlv().is_err());
    assert!(BerReader::new(&[0x04, 0x80]).read_tlv().is_err());
    assert!(BerReader::new(&[0x04, 0x85, 1, 2, 3, 4, 5])
        .read_tlv()
        .is_err());
}

#[test]
fn filter_escaping_rfc4515() {
    assert_eq!(escape_ldap_filter_value("alice"), "alice");
    assert_eq!(
        escape_ldap_filter_value("Alice@Example.COM"),
        "Alice@Example.COM"
    );
    assert_eq!(
        escape_ldap_filter_value("a*b(c)\\d"),
        "a\\2ab\\28c\\29\\5cd"
    );
    assert_eq!(
        escape_ldap_filter_value("*)(uid=*)"),
        "\\2a\\29\\28uid=\\2a\\29"
    );
    assert_eq!(escape_ldap_filter_value("a\0b"), "a\\00b");
    assert_eq!(
        escape_ldap_filter_value("line\nbreak\t"),
        "line\\0abreak\\09"
    );
    assert_eq!(escape_ldap_filter_value("zoë"), "zoë");
    assert_eq!(escape_ldap_filter_value(""), "");
}

#[test]
fn filter_parser_and_encoder() {
    let equality = parse_filter_str("(uid=alice)").unwrap();
    assert_eq!(
        equality,
        LdapFilter::Equality {
            attr: "uid".into(),
            value: b"alice".to_vec()
        }
    );
    let encoded = encode_filter(&equality);
    assert_eq!(encoded[0], 0xa3);
    let mut reader = BerReader::new(&encoded);
    let (tag, content) = reader.read_tlv().unwrap();
    assert_eq!(tag, 0xa3);
    let (attr, value) = parse_equality_filter(content).unwrap();
    assert_eq!(attr, "uid");
    assert_eq!(value, b"alice");

    // Filter escaping turns filter syntax characters into literal bytes.
    let escaped = escape_ldap_filter_value("a*b)(uid=*)");
    let parsed = parse_filter_str(&format!("(uid={escaped})")).unwrap();
    assert_eq!(
        parsed,
        LdapFilter::Equality {
            attr: "uid".into(),
            value: b"a*b)(uid=*)".to_vec()
        }
    );
    let encoded = encode_filter(&parsed);
    let mut reader = BerReader::new(&encoded);
    let (_, content) = reader.read_tlv().unwrap();
    let (attr, value) = parse_equality_filter(content).unwrap();
    assert_eq!(attr, "uid");
    assert_eq!(value, b"a*b)(uid=*)");

    // Raw filter-escape sequences decode to raw assertion bytes.
    assert_eq!(
        parse_filter_str("(cn=foo\\2abar\\5c)").unwrap(),
        LdapFilter::Equality {
            attr: "cn".into(),
            value: b"foo*bar\\".to_vec()
        }
    );
    assert_eq!(
        parse_filter_str("(uid=*)").unwrap(),
        LdapFilter::Present { attr: "uid".into() }
    );
    let encoded = encode_filter(&parse_filter_str("(uid=*)").unwrap());
    assert_eq!(encoded, vec![0x87, 0x03, b'u', b'i', b'd']);

    assert_eq!(
        parse_filter_str("(cn=foo*bar*baz)").unwrap(),
        LdapFilter::Substrings {
            attr: "cn".into(),
            initial: Some(b"foo".to_vec()),
            any: vec![b"bar".to_vec()],
            final_part: Some(b"baz".to_vec()),
        }
    );
    assert_eq!(
        parse_filter_str("(cn=*bar)").unwrap(),
        LdapFilter::Substrings {
            attr: "cn".into(),
            initial: None,
            any: vec![],
            final_part: Some(b"bar".to_vec()),
        }
    );
    assert_eq!(
        parse_filter_str("(cn=foo*)").unwrap(),
        LdapFilter::Substrings {
            attr: "cn".into(),
            initial: Some(b"foo".to_vec()),
            any: vec![],
            final_part: None,
        }
    );
    assert_eq!(
        parse_filter_str("(cn=*mid*)").unwrap(),
        LdapFilter::Substrings {
            attr: "cn".into(),
            initial: None,
            any: vec![b"mid".to_vec()],
            final_part: None,
        }
    );
    let encoded = encode_filter(&parse_filter_str("(cn=foo*bar*baz)").unwrap());
    assert_eq!(encoded[0], 0xa4);

    assert_eq!(
        parse_filter_str("(&(objectClass=person)(uid=alice))").unwrap(),
        LdapFilter::And(vec![
            LdapFilter::Equality {
                attr: "objectClass".into(),
                value: b"person".to_vec()
            },
            LdapFilter::Equality {
                attr: "uid".into(),
                value: b"alice".to_vec()
            },
        ])
    );
    assert_eq!(
        encode_filter(&parse_filter_str("(&(objectClass=person)(uid=alice))").unwrap())[0],
        0xa0
    );
    assert_eq!(
        parse_filter_str("(|(cn=foo*bar)(uid=*))").unwrap(),
        LdapFilter::Or(vec![
            LdapFilter::Substrings {
                attr: "cn".into(),
                initial: Some(b"foo".to_vec()),
                any: vec![],
                final_part: Some(b"bar".to_vec()),
            },
            LdapFilter::Present { attr: "uid".into() },
        ])
    );
    assert_eq!(
        encode_filter(&parse_filter_str("(|(cn=foo)(uid=*))").unwrap())[0],
        0xa1
    );
    assert_eq!(
        parse_filter_str("(!(uid=alice))").unwrap(),
        LdapFilter::Not(Box::new(LdapFilter::Equality {
            attr: "uid".into(),
            value: b"alice".to_vec()
        }))
    );
    assert_eq!(
        parse_filter_str("(cn>=a)").unwrap(),
        LdapFilter::GreaterOrEqual {
            attr: "cn".into(),
            value: b"a".to_vec()
        }
    );
    assert_eq!(
        parse_filter_str("(cn<=z)").unwrap(),
        LdapFilter::LessOrEqual {
            attr: "cn".into(),
            value: b"z".to_vec()
        }
    );
    assert_eq!(
        parse_filter_str("(cn~=alice)").unwrap(),
        LdapFilter::Approx {
            attr: "cn".into(),
            value: b"alice".to_vec()
        }
    );
    assert_eq!(
        parse_filter_str("(uid=)").unwrap(),
        LdapFilter::Equality {
            attr: "uid".into(),
            value: vec![]
        }
    );
    assert!(matches!(
        parse_filter_str("(memberOf=CN=admins,OU=Groups)").unwrap(),
        LdapFilter::Equality { .. }
    ));
}

#[test]
fn filter_parser_rejects_malformed_or_unsafe_input() {
    for bad in [
        "",
        "uid=alice",
        "(uid=alice",
        "uid=alice)",
        "(uid=alice)extra",
        "(=alice)",
        "(&)",
        "(|)",
        "(!)",
        "(&())",
        "(uid=a**b)",
        "(uid=** )",
        "(uid=a\\2)",
        "(uid=a\\zz)",
        "(uid=a(b))",
        "(uid=a*b\\2)",
        "(cn:dn:foo=bar)",
        "(1uid=alice)",
        "((uid=alice))",
    ] {
        assert!(
            parse_filter_str(bad).is_err(),
            "should reject filter {bad:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// LDAP client tests
// ---------------------------------------------------------------------------

#[test]
fn ldap_auth_success_service_bind_search_and_user_bind() {
    let behavior = MockBehavior::new();
    let (addr, handle) = behavior.spawn(2);
    let config = ldap_config(addr);
    let outcome = authenticate_ldap(&config, &mappings(), "alice", "alice-secret").unwrap();
    assert!(outcome.authenticated);
    assert_eq!(outcome.username, "alice");
    assert_eq!(
        outcome.dn.as_deref(),
        Some("uid=alice,ou=People,dc=example,dc=com")
    );
    assert_eq!(
        outcome.groups,
        vec![
            "CN=admins,OU=Groups,DC=example,DC=com",
            "CN=helpdesk,OU=Groups,DC=example,DC=com"
        ]
    );
    assert_eq!(outcome.role, Some(Role::Admin));
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_auth_success_anonymous_search() {
    let mut behavior = MockBehavior::new();
    behavior.service_dn = String::new();
    behavior.service_password = String::new();
    let (addr, handle) = behavior.spawn(2);
    let mut config = ldap_config(addr);
    config.bind_dn = None;
    config.bind_password = None;
    let outcome = authenticate_ldap(&config, &[], "alice", "alice-secret").unwrap();
    assert!(outcome.authenticated);
    assert_eq!(outcome.role, None);
    assert_eq!(outcome.groups.len(), 2);
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_auth_default_role_mapping_without_mappings() {
    let behavior = MockBehavior::new();
    let (addr, handle) = behavior.spawn(2);
    let config = ldap_config(addr);
    let outcome = authenticate_ldap(&config, &[], "alice", "alice-secret").unwrap();
    assert!(outcome.authenticated);
    assert_eq!(outcome.role, None);
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_auth_search_with_compound_filter() {
    let behavior = MockBehavior::new();
    let expected_user_dn = behavior.user_dn.clone();
    let (addr, handle) = spawn_server(2, move |stream, index| {
        let frame = read_frame(stream)?;
        let (id, op, body) = split_message(&frame)?;
        assert_eq!(op, 0x60);
        let (dn, pw) = parse_bind_body(&body)?;
        if index == 0 {
            assert_eq!(dn, "cn=svc,dc=example,dc=com");
            assert_eq!(pw, "svc-pass");
            send_bind_response(stream, id, 0, "")?;
            let frame = read_frame(stream)?;
            let (search_id, op, body) = split_message(&frame)?;
            assert_eq!(op, 0x63);
            let search = parse_search_body(&body)?;
            assert_eq!(search.filter_tag, 0xa0); // AND
                                                 // The AND content should contain two equality filters.
            let mut reader = BerReader::new(&search.filter_content);
            let (t1, c1) = reader.read_tlv().map_err(|e| e.to_string())?;
            let (t2, c2) = reader.read_tlv().map_err(|e| e.to_string())?;
            assert_eq!(t1, 0xa3);
            assert_eq!(t2, 0xa3);
            assert_eq!(
                parse_equality_filter(c1)?,
                ("objectClass".into(), b"person".to_vec())
            );
            assert_eq!(
                parse_equality_filter(c2)?,
                ("uid".into(), b"alice".to_vec())
            );
            send_search_entry(
                stream,
                search_id,
                &expected_user_dn,
                &[("memberOf", &["CN=admins,OU=Groups,DC=example,DC=com"])],
            )?;
            send_search_done(stream, search_id, 0, "")?;
        } else {
            assert_eq!(dn, expected_user_dn);
            assert_eq!(pw, "alice-secret");
            send_bind_response(stream, id, 0, "")?;
        }
        Ok(())
    });
    let mut config = ldap_config(addr);
    config.user_filter = "(&(objectClass=person)(uid={username}))".into();
    let outcome = authenticate_ldap(&config, &mappings(), "alice", "alice-secret").unwrap();
    assert_eq!(outcome.role, Some(Role::Admin));
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_auth_filter_escaping_prevents_injection() {
    let username = "a*b)(uid=*";
    let mut behavior = MockBehavior::new();
    behavior.filter_value = username.as_bytes().to_vec();
    behavior.user_dn = "uid=weird,ou=People,dc=example,dc=com".into();
    behavior.user_password = "weird-pass".into();
    let (addr, handle) = behavior.spawn(2);
    let config = ldap_config(addr);
    let outcome = authenticate_ldap(&config, &[], username, "weird-pass").unwrap();
    assert!(outcome.authenticated);
    assert_eq!(outcome.username, username);
    assert_eq!(
        outcome.dn.as_deref(),
        Some("uid=weird,ou=People,dc=example,dc=com")
    );
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_auth_invalid_user_password() {
    let behavior = MockBehavior::new();
    let (addr, handle) = behavior.spawn(2);
    let config = ldap_config(addr);
    let err = authenticate_ldap(&config, &mappings(), "alice", "wrong-user-password").unwrap_err();
    assert_eq!(err, LdapError::InvalidCredentials);
    let text = err.to_string();
    assert!(!text.contains("wrong-user-password"));
    assert!(!text.contains("svc-pass"));
    assert!(!text.contains("alice-secret"));
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_auth_wrong_service_password() {
    let behavior = MockBehavior::new();
    let (addr, handle) = behavior.spawn(1);
    let mut config = ldap_config(addr);
    config.bind_password = Some("wrong-service-secret".into());
    let err = authenticate_ldap(&config, &mappings(), "alice", "alice-secret").unwrap_err();
    assert_eq!(err, LdapError::InvalidCredentials);
    assert!(!err.to_string().contains("wrong-service-secret"));
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_auth_service_bind_other_error_is_protocol() {
    let mut behavior = MockBehavior::new();
    behavior.bind_code_override = Some(53); // unwillingToPerform
    let (addr, handle) = behavior.spawn(1);
    let config = ldap_config(addr);
    let err = authenticate_ldap(&config, &mappings(), "alice", "alice-secret").unwrap_err();
    assert!(matches!(err, LdapError::Protocol(_)));
    assert!(err.to_string().contains("53"));
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_auth_no_such_user_empty_search_and_code_32() {
    let mut empty = MockBehavior::new();
    empty.search_entries = 0;
    let (addr, handle) = empty.spawn(1);
    let config = ldap_config(addr);
    assert_eq!(
        authenticate_ldap(&config, &[], "alice", "alice-secret").unwrap_err(),
        LdapError::NoSuchUser
    );
    handle.join().unwrap().unwrap();

    let mut missing = MockBehavior::new();
    missing.search_done_code = 32;
    let (addr, handle) = missing.spawn(1);
    let config = ldap_config(addr);
    assert_eq!(
        authenticate_ldap(&config, &[], "alice", "alice-secret").unwrap_err(),
        LdapError::NoSuchUser
    );
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_auth_search_protocol_error() {
    let mut behavior = MockBehavior::new();
    behavior.search_done_code = 50; // insufficientAccessRights
    let (addr, handle) = behavior.spawn(1);
    let config = ldap_config(addr);
    let err = authenticate_ldap(&config, &[], "alice", "alice-secret").unwrap_err();
    assert!(matches!(err, LdapError::Protocol(_)));
    assert!(err.to_string().contains("50"));
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_auth_rejects_duplicate_entries() {
    let mut behavior = MockBehavior::new();
    behavior.search_entries = 2;
    let (addr, handle) = behavior.spawn(1);
    let config = ldap_config(addr);
    let err = authenticate_ldap(&config, &[], "alice", "alice-secret").unwrap_err();
    assert!(matches!(err, LdapError::Protocol(_)));
    assert!(err.to_string().contains("more than one"));
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_auth_unexpected_response_tag_is_protocol_error() {
    let (addr, handle) = spawn_server(1, move |stream, _| {
        let frame = read_frame(stream)?;
        let (id, _, _) = split_message(&frame)?;
        // Send a search done message where a bind response is expected.
        send_search_done(stream, id, 0, "")?;
        Ok(())
    });
    let config = ldap_config(addr);
    let err = authenticate_ldap(&config, &[], "alice", "alice-secret").unwrap_err();
    assert!(matches!(err, LdapError::Protocol(_)));
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_auth_empty_credentials_rejected_before_network() {
    let config = LdapConfig {
        enabled: true,
        url: "ldap://127.0.0.1:1".into(),
        base_dn: "dc=example,dc=com".into(),
        timeout_secs: 1,
        ..Default::default()
    };
    assert_eq!(
        authenticate_ldap(&config, &[], "alice", "").unwrap_err(),
        LdapError::InvalidCredentials
    );
    assert_eq!(
        authenticate_ldap(&config, &[], "", "password").unwrap_err(),
        LdapError::InvalidCredentials
    );
}

#[test]
fn ldap_auth_invalid_config_errors() {
    let base = LdapConfig {
        enabled: true,
        url: "ldap://127.0.0.1:1".into(),
        base_dn: "dc=example,dc=com".into(),
        timeout_secs: 1,
        ..Default::default()
    };
    let mut bad_url = base.clone();
    bad_url.url = "http://example.com".into();
    assert!(matches!(
        authenticate_ldap(&bad_url, &[], "alice", "password").unwrap_err(),
        LdapError::InvalidConfig(_)
    ));

    let mut bad_filter = base.clone();
    bad_filter.user_filter = "(uid=alice)".into();
    assert!(matches!(
        authenticate_ldap(&bad_filter, &[], "alice", "password").unwrap_err(),
        LdapError::InvalidConfig(_)
    ));

    let mut bad_base = base.clone();
    bad_base.base_dn = "".into();
    assert!(matches!(
        authenticate_ldap(&bad_base, &[], "alice", "password").unwrap_err(),
        LdapError::InvalidConfig(_)
    ));

    let mut bad_bind = base.clone();
    bad_bind.bind_dn = Some("cn=svc,dc=example,dc=com".into());
    bad_bind.bind_password = None;
    assert!(matches!(
        authenticate_ldap(&bad_bind, &[], "alice", "password").unwrap_err(),
        LdapError::InvalidConfig(_)
    ));

    let mut bad_attr = base;
    bad_attr.group_attribute = "".into();
    assert!(matches!(
        authenticate_ldap(&bad_attr, &[], "alice", "password").unwrap_err(),
        LdapError::InvalidConfig(_)
    ));
}

#[test]
fn ldap_auth_connection_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let mut config = ldap_config(addr);
    config.timeout_secs = 1;
    let err = authenticate_ldap(&config, &[], "alice", "alice-secret").unwrap_err();
    assert!(matches!(err, LdapError::Connection(_)), "got {err:?}");
    assert!(!err.to_string().contains("alice-secret"));
}

#[test]
fn ldap_auth_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let mut stream = accept_test_stream(&listener, test_server_config()).unwrap();
        let _ = read_frame(&mut stream);
        thread::sleep(Duration::from_millis(1500));
        let _ = send_bind_response(&mut stream, 1, 0, "");
    });
    let mut config = ldap_config(addr);
    config.timeout_secs = 1;
    let started = Instant::now();
    let err = authenticate_ldap(&config, &[], "alice", "alice-secret").unwrap_err();
    assert_eq!(err, LdapError::Timeout);
    assert!(started.elapsed() >= Duration::from_millis(900));
    handle.join().unwrap();
}

#[test]
fn ldap_tls_config_errors() {
    let mut config = LdapConfig {
        enabled: true,
        url: "ldaps://127.0.0.1:1".into(),
        base_dn: "dc=example,dc=com".into(),
        timeout_secs: 1,
        tls_ca_path: Some("/nonexistent/opnrs-test-ca.pem".into()),
        verify_tls: true,
        ..Default::default()
    };
    let err = authenticate_ldap(&config, &[], "alice", "password").unwrap_err();
    assert!(matches!(err, LdapError::Tls(_)), "got {err:?}");
    assert!(err.to_string().contains("CA file"));

    let empty_ca = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(empty_ca.path(), b"not a certificate\n").unwrap();
    config.tls_ca_path = Some(empty_ca.path().to_string_lossy().into_owned());
    let err = authenticate_ldap(&config, &[], "alice", "password").unwrap_err();
    assert!(matches!(err, LdapError::Tls(_)));
    assert!(err.to_string().contains("no CA certificates"));

    let invalid_pem = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        invalid_pem.path(),
        b"-----BEGIN CERTIFICATE-----\n!!!notbase64!!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    config.tls_ca_path = Some(invalid_pem.path().to_string_lossy().into_owned());
    let err = authenticate_ldap(&config, &[], "alice", "password").unwrap_err();
    assert!(matches!(err, LdapError::Tls(_)));
}

#[test]
fn ldap_tls_handshake_against_plain_server_is_tls_error() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        let _ = stream.flush();
    });
    let config = LdapConfig {
        enabled: true,
        url: format!("ldaps://{}", addr),
        base_dn: "dc=example,dc=com".into(),
        timeout_secs: 2,
        verify_tls: true,
        tls_ca_path: Some(test_ca_path().to_string()),
        ..Default::default()
    };
    let err = authenticate_ldap(&config, &[], "alice", "password").unwrap_err();
    assert!(matches!(err, LdapError::Tls(_)), "got {err:?}");
    let _ = handle.join();
}

#[test]
fn ldap_rejects_plaintext_and_disabled_tls_verification() {
    let plain = LdapConfig {
        enabled: true,
        url: "ldap://127.0.0.1:1".into(),
        ..Default::default()
    };
    let err = authenticate_ldap(&plain, &[], "alice", "password").unwrap_err();
    assert!(matches!(err, LdapError::InvalidConfig(_)), "got {err:?}");

    let no_verify = LdapConfig {
        verify_tls: false,
        tls_ca_path: Some(test_ca_path().to_string()),
        ..Default::default()
    };
    assert!(matches!(
        ldap_tls_client_config(&no_verify),
        Err(LdapError::InvalidConfig(_))
    ));

    let config = LdapConfig {
        verify_tls: true,
        tls_ca_path: Some("/nonexistent/opnrs-test-ca.pem".into()),
        ..Default::default()
    };
    assert!(matches!(
        ldap_tls_client_config(&config),
        Err(LdapError::Tls(_))
    ));
}

#[test]
fn ldap_error_display_has_no_secrets() {
    let errors = [
        LdapError::Connection("refused".into()),
        LdapError::Timeout,
        LdapError::Tls("handshake".into()),
        LdapError::Protocol("bad packet".into()),
        LdapError::InvalidCredentials,
        LdapError::NoSuchUser,
        LdapError::InvalidConfig("bad url".into()),
    ];
    for err in errors {
        let text = err.to_string();
        assert!(!text.is_empty());
        assert!(!text.to_lowercase().contains("password"));
        assert!(!text.to_lowercase().contains("secret"));
    }
}

// ---------------------------------------------------------------------------
// Orchestration through LDAP
// ---------------------------------------------------------------------------

#[test]
fn authenticate_external_via_ldap_maps_role_and_backend() {
    let behavior = MockBehavior::new();
    let (addr, handle) = behavior.spawn(2);
    let ldap = ldap_config(addr);
    let config = AuthConfig {
        enabled: true,
        ldap: Some(ldap),
        default_external_role: Role::Viewer,
        group_role_mappings: mappings(),
        ..Default::default()
    };
    let result = authenticate_external(&config, "alice", "alice-secret").unwrap();
    assert_eq!(result.username, "alice");
    assert_eq!(result.backend, AuthBackend::Ldap);
    assert_eq!(result.backend.as_str(), "ldap");
    assert_eq!(result.role, Role::Admin);
    assert_eq!(result.groups.len(), 2);
    handle.join().unwrap().unwrap();
}

#[test]
fn authenticate_external_via_ldap_uses_default_role_when_unmapped() {
    let behavior = MockBehavior::new();
    let (addr, handle) = behavior.spawn(2);
    let config = AuthConfig {
        enabled: true,
        ldap: Some(ldap_config(addr)),
        default_external_role: Role::Operator,
        group_role_mappings: vec![GroupRoleMapping {
            attribute_value: "not-present".into(),
            role: Role::Admin,
        }],
        ..Default::default()
    };
    let result = authenticate_external(&config, "alice", "alice-secret").unwrap();
    assert_eq!(result.role, Role::Operator);
    assert_eq!(result.backend, AuthBackend::Ldap);
    handle.join().unwrap().unwrap();
}

#[test]
fn authenticate_external_via_ldap_bad_password_is_invalid_credentials() {
    let behavior = MockBehavior::new();
    let (addr, handle) = behavior.spawn(2);
    let config = AuthConfig {
        enabled: true,
        ldap: Some(ldap_config(addr)),
        ..Default::default()
    };
    let err = authenticate_external(&config, "alice", "wrong-password").unwrap_err();
    assert_eq!(err, AuthBackendError::InvalidCredentials);
    assert!(!err.to_string().contains("wrong-password"));
    handle.join().unwrap().unwrap();
}

#[test]
fn authenticate_external_via_ldap_unknown_user_is_invalid_credentials() {
    let mut behavior = MockBehavior::new();
    behavior.search_entries = 0;
    let (addr, handle) = behavior.spawn(1);
    let config = AuthConfig {
        enabled: true,
        ldap: Some(ldap_config(addr)),
        ..Default::default()
    };
    let err = authenticate_external(&config, "alice", "alice-secret").unwrap_err();
    assert_eq!(err, AuthBackendError::InvalidCredentials);
    handle.join().unwrap().unwrap();
}

#[test]
fn ldap_group_matches_helper() {
    assert!(ldap_group_matches(
        "CN=admins,OU=Groups,DC=example,DC=com",
        "admins"
    ));
    assert!(!ldap_group_matches("CN=users,OU=Groups", "admins"));
}

#[test]
fn ldap_auth_logs_never_contain_passwords_or_bind_secrets() {
    let mut behavior = MockBehavior::new();
    behavior.service_password = "service-log-secret-123".into();
    behavior.user_password = "user-log-secret-456".into();
    let (addr, handle) = behavior.spawn(2);
    let mut config = ldap_config(addr);
    config.bind_password = Some("service-log-secret-123".into());
    let (result, logs) = crate::test_support::capture_logs(|| {
        authenticate_ldap(&config, &mappings(), "alice", "user-log-secret-456")
    });
    assert!(result.is_ok());
    assert!(!logs.is_empty(), "expected LDAP auth events to be captured");
    let combined = logs.join("\n");
    assert!(combined.contains("LDAP authentication succeeded"));
    assert!(!combined.contains("service-log-secret-123"));
    assert!(!combined.contains("user-log-secret-456"));
    handle.join().unwrap().unwrap();

    // Failure path (wrong user password) also logs without secret material.
    let mut behavior = MockBehavior::new();
    behavior.service_password = "service-log-secret-123".into();
    let (addr, handle) = behavior.spawn(2);
    let mut config = ldap_config(addr);
    config.bind_password = Some("service-log-secret-123".into());
    let (result, logs) = crate::test_support::capture_logs(|| {
        authenticate_ldap(&config, &mappings(), "alice", "wrong-user-log-secret-789")
    });
    assert_eq!(result.unwrap_err(), LdapError::InvalidCredentials);
    assert!(
        !logs.is_empty(),
        "expected LDAP failure events to be captured"
    );
    let combined = logs.join("\n");
    assert!(combined.contains("LDAP user bind failed"));
    assert!(!combined.contains("service-log-secret-123"));
    assert!(!combined.contains("wrong-user-log-secret-789"));
    assert!(!combined.contains("alice-secret"));
    handle.join().unwrap().unwrap();
}

#[test]
fn parse_ldap_message_accepts_optional_controls() {
    // LDAPMessage with a BindResponse and a controls element [0].
    let mut body = encode_integer(0x02, 1);
    let mut bind_body = encode_enum(0);
    bind_body.extend_from_slice(&encode_octet_string(0x04, b""));
    bind_body.extend_from_slice(&encode_octet_string(0x04, b""));
    body.extend_from_slice(&encode_tlv(0x61, &bind_body));
    let mut control = encode_octet_string(0x04, b"1.2.3.4");
    control.extend_from_slice(&encode_octet_string(0x04, b"value"));
    let controls = encode_tlv(0x30, &control);
    body.extend_from_slice(&encode_tlv(0xa0, &controls));
    let message = encode_tlv(0x30, &body);
    match parse_ldap_message(&message).unwrap() {
        LdapMessage::Bind {
            message_id,
            result_code,
            ..
        } => {
            assert_eq!(message_id, 1);
            assert_eq!(result_code, 0);
        }
        other => panic!("unexpected parse result: {other:?}"),
    }
    // Malformed trailing bytes are still rejected.
    let mut bad = body.clone();
    bad.extend_from_slice(&encode_tlv(0x04, b"junk"));
    let bad_message = encode_tlv(0x30, &bad);
    assert!(matches!(
        parse_ldap_message(&bad_message),
        Err(LdapError::Protocol(_))
    ));
}
