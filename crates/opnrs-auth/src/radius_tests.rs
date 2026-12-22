use super::*;
use std::net::UdpSocket;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::aaa::{AuthConfig, LdapConfig};
use crate::{authenticate_external, AuthBackend, AuthBackendError};

// ---------------------------------------------------------------------------
// Mock RADIUS helpers
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ParsedRequest {
    code: u8,
    id: u8,
    length: u16,
    auth: [u8; 16],
    attrs: Vec<(u8, Vec<u8>)>,
    raw: Vec<u8>,
}

fn parse_attributes_vec(attributes: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let mut attrs = Vec::new();
    let mut pos = 0usize;
    while pos < attributes.len() {
        if pos + 2 > attributes.len() {
            return Err("truncated attribute header".into());
        }
        let attr_type = attributes[pos];
        let attr_len = usize::from(attributes[pos + 1]);
        if attr_len < 2 || pos + attr_len > attributes.len() {
            return Err("malformed attribute length".into());
        }
        attrs.push((attr_type, attributes[pos + 2..pos + attr_len].to_vec()));
        pos += attr_len;
    }
    Ok(attrs)
}

fn parse_request(raw: &[u8]) -> Result<ParsedRequest, String> {
    if raw.len() < HEADER_LEN {
        return Err("request shorter than header".into());
    }
    if raw[0] != CODE_ACCESS_REQUEST {
        return Err(format!("unexpected request code {}", raw[0]));
    }
    let length = u16::from_be_bytes([raw[2], raw[3]]);
    if usize::from(length) != raw.len() {
        return Err(format!(
            "request length field {length} does not match datagram {}",
            raw.len()
        ));
    }
    let mut auth = [0u8; 16];
    auth.copy_from_slice(&raw[4..20]);
    Ok(ParsedRequest {
        code: raw[0],
        id: raw[1],
        length,
        auth,
        attrs: parse_attributes_vec(&raw[20..])?,
        raw: raw.to_vec(),
    })
}

impl ParsedRequest {
    fn attr(&self, attr_type: u8) -> Option<&[u8]> {
        self.attrs
            .iter()
            .find(|(t, _)| *t == attr_type)
            .map(|(_, v)| v.as_slice())
    }
}

fn decrypt_pap(encrypted: &[u8], secret: &[u8], request_auth: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(encrypted.len());
    let mut previous = request_auth.to_vec();
    for chunk_start in (0..encrypted.len()).step_by(16) {
        let chunk = &encrypted[chunk_start..chunk_start + 16];
        let mut input = Vec::new();
        input.extend_from_slice(secret);
        input.extend_from_slice(&previous);
        let digest = md5(&input);
        let mut plain = [0u8; 16];
        for i in 0..16 {
            plain[i] = chunk[i] ^ digest[i];
        }
        out.extend_from_slice(&plain);
        previous = chunk.to_vec();
    }
    out
}

fn verify_pap_request(
    request: &ParsedRequest,
    secret: &[u8],
    expected_user: &str,
    expected_password: &str,
) -> Result<(), String> {
    let user = request.attr(ATTR_USER_NAME).ok_or("missing User-Name")?;
    if user != expected_user.as_bytes() {
        return Err(format!(
            "unexpected User-Name {:?}",
            String::from_utf8_lossy(user)
        ));
    }
    let encrypted = request
        .attr(ATTR_USER_PASSWORD)
        .ok_or("missing User-Password")?;
    if encrypted.is_empty() || encrypted.len() % 16 != 0 {
        return Err("User-Password length is not a non-zero multiple of 16".into());
    }
    if encrypted == expected_password.as_bytes() {
        return Err("User-Password was sent in plaintext".into());
    }
    let decrypted = decrypt_pap(encrypted, secret, &request.auth);
    let mut expected = expected_password.as_bytes().to_vec();
    let padded_len = expected.len().div_ceil(16) * 16;
    expected.resize(padded_len, 0);
    if decrypted != expected {
        return Err("PAP User-Password did not decrypt to the expected password".into());
    }
    Ok(())
}

fn response_packet(
    code: u8,
    id: u8,
    request_auth: &[u8; 16],
    secret: &[u8],
    attrs: &[(u8, &[u8])],
    corrupt_authenticator: bool,
) -> Vec<u8> {
    let mut packet = vec![code, id, 0, 0];
    packet.extend_from_slice(&[0u8; 16]);
    for (attr_type, value) in attrs {
        packet.push(*attr_type);
        packet.push((value.len() + 2) as u8);
        packet.extend_from_slice(value);
    }
    let msg_auth_offset = packet.len() + 2;
    packet.push(80);
    packet.push(18);
    packet.extend_from_slice(&[0u8; 16]);
    let len = packet.len() as u16;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    // RFC 3579 section 3.2: response Message-Authenticator uses the Request
    // Authenticator from the Access-Request, with the attribute value zeroed.
    let mut msg_input = packet.clone();
    msg_input[4..20].copy_from_slice(request_auth);
    msg_input[msg_auth_offset..msg_auth_offset + 16].fill(0);
    let msg_auth = hmac_md5(secret, &msg_input);
    packet[msg_auth_offset..msg_auth_offset + 16].copy_from_slice(&msg_auth);
    let mut input = Vec::new();
    input.extend_from_slice(&packet[..4]);
    input.extend_from_slice(request_auth);
    input.extend_from_slice(&packet[20..]);
    input.extend_from_slice(secret);
    let mut authenticator = md5(&input);
    if corrupt_authenticator {
        authenticator[0] ^= 0xff;
    }
    packet[4..20].copy_from_slice(&authenticator);
    packet
}

fn spawn_udp_server<F>(handler: F) -> (SocketAddr, JoinHandle<Result<(), String>>)
where
    F: FnOnce(UdpSocket) -> Result<(), String> + Send + 'static,
{
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind mock RADIUS");
    let addr = socket.local_addr().expect("mock addr");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let handle = thread::spawn(move || handler(socket));
    (addr, handle)
}

fn recv_request(socket: &UdpSocket) -> Result<(ParsedRequest, SocketAddr), String> {
    let mut buffer = [0u8; 4096];
    let (received, peer) = socket
        .recv_from(&mut buffer)
        .map_err(|err| format!("server recv: {err}"))?;
    let request = parse_request(&buffer[..received])?;
    Ok((request, peer))
}

fn radius_config(addr: SocketAddr, secret: &str) -> RadiusConfig {
    RadiusConfig {
        enabled: true,
        server: "127.0.0.1".into(),
        port: addr.port(),
        secret: secret.into(),
        nas_identifier: Some("opnrs-fw".into()),
        timeout_secs: 2,
        retries: 0,
        group_attribute: Some(25),
        description: String::new(),
        ..RadiusConfig::default()
    }
}

fn mappings() -> Vec<GroupRoleMapping> {
    vec![
        GroupRoleMapping {
            attribute_value: "admins".into(),
            role: Role::Admin,
        },
        GroupRoleMapping {
            attribute_value: "operators".into(),
            role: Role::Operator,
        },
    ]
}

// ---------------------------------------------------------------------------
// PAP and packet unit tests
// ---------------------------------------------------------------------------

#[test]
fn pap_encryption_known_vectors_and_padding() {
    let mut auth = [0u8; 16];
    for (i, byte) in auth.iter_mut().enumerate() {
        *byte = i as u8;
    }
    let encrypted = encrypt_user_password(b"password", b"secret", &auth).unwrap();
    assert_eq!(encrypted.len(), 16);
    let hex: String = encrypted.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "266fba37e7fda103ca5efb706cd4e707");

    // Exactly 16 bytes does not add a second block.
    let encrypted16 = encrypt_user_password(b"sixteen-byte-pw!", b"secret", &auth).unwrap();
    assert_eq!(encrypted16.len(), 16);
    let hex16: String = encrypted16.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex16, "2567b130f5f7bd4aa8278f1541a49026");

    // 17 bytes pads to two blocks; decryption recovers the padded password.
    let long = b"seventeen-bytes!!";
    assert_eq!(long.len(), 17);
    let encrypted32 = encrypt_user_password(long, b"secret", &auth).unwrap();
    assert_eq!(encrypted32.len(), 32);
    let mut expected = long.to_vec();
    expected.resize(32, 0);
    assert_eq!(decrypt_pap(&encrypted32, b"secret", &auth), expected);

    // Each password block chains on the previous ciphertext block.
    let single = encrypt_user_password(&long[..16], b"secret", &auth).unwrap();
    let double = encrypt_user_password(&long[..17], b"secret", &auth).unwrap();
    assert_eq!(&double[..16], &single[..]);

    assert!(matches!(
        encrypt_user_password(b"", b"secret", &auth),
        Err(RadiusError::InvalidConfig(_))
    ));
    assert!(matches!(
        encrypt_user_password(b"password", b"", &auth),
        Err(RadiusError::InvalidConfig(_))
    ));
    assert!(matches!(
        encrypt_user_password(&[b'x'; 129], b"secret", &auth),
        Err(RadiusError::InvalidConfig(_))
    ));
    assert!(encrypt_user_password(&[b'x'; 128], b"secret", &auth).is_ok());
}

#[test]
fn build_access_request_layout() {
    let config = RadiusConfig {
        enabled: true,
        server: "127.0.0.1".into(),
        port: 1812,
        secret: "shared-secret-123456".into(),
        nas_identifier: Some("nas-1".into()),
        timeout_secs: 5,
        retries: 1,
        group_attribute: Some(25),
        description: String::new(),
        ..RadiusConfig::default()
    };
    let auth = [0x42u8; 16];
    let request = build_access_request(&config, "alice", "secret-pw", 7, &auth).unwrap();
    let parsed = parse_request(&request).unwrap();
    assert_eq!(parsed.code, 1);
    assert_eq!(parsed.id, 7);
    assert_eq!(usize::from(parsed.length), request.len());
    assert_eq!(parsed.auth, auth);
    assert_eq!(parsed.attr(ATTR_USER_NAME), Some(b"alice".as_slice()));
    assert_eq!(parsed.attr(ATTR_NAS_IDENTIFIER), Some(b"nas-1".as_slice()));
    assert_eq!(parsed.attr(80).map(|v| v.len()), Some(16));
    verify_pap_request(&parsed, b"shared-secret-123456", "alice", "secret-pw").unwrap();

    // Without NAS-Identifier the attribute is omitted.
    let mut no_nas = config.clone();
    no_nas.nas_identifier = None;
    let request = build_access_request(&no_nas, "alice", "secret-pw", 7, &auth).unwrap();
    let parsed = parse_request(&request).unwrap();
    assert!(parsed.attr(ATTR_NAS_IDENTIFIER).is_none());

    // Oversized username is rejected locally.
    assert!(matches!(
        build_access_request(&config, &"u".repeat(254), "pw", 1, &auth),
        Err(RadiusError::InvalidConfig(_))
    ));
    assert!(matches!(
        build_access_request(&config, "", "pw", 1, &auth),
        Err(RadiusError::InvalidConfig(_))
    ));
}

#[test]
fn response_authenticator_uses_request_authenticator_and_secret() {
    let request_auth = [0x11u8; 16];
    let secret = b"shared-secret-123456";
    let packet = response_packet(
        CODE_ACCESS_ACCEPT,
        9,
        &request_auth,
        secret,
        &[(25, b"admins")],
        false,
    );
    assert!(response_authenticator_matches(
        &packet,
        packet.len(),
        &request_auth,
        secret
    ));
    assert!(!response_authenticator_matches(
        &packet,
        packet.len(),
        &[0x22u8; 16],
        secret
    ));
    assert!(!response_authenticator_matches(
        &packet,
        packet.len(),
        &request_auth,
        b"wrong-secret"
    ));
    let corrupt = response_packet(
        CODE_ACCESS_ACCEPT,
        9,
        &request_auth,
        secret,
        &[(25, b"admins")],
        true,
    );
    assert!(!response_authenticator_matches(
        &corrupt,
        corrupt.len(),
        &request_auth,
        secret
    ));
}

// ---------------------------------------------------------------------------
// RADIUS client tests
// ---------------------------------------------------------------------------

#[test]
fn radius_auth_accept_with_class_mapping() {
    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        verify_pap_request(&request, b"shared-secret-123456", "alice", "alice-secret")?;
        if request.attr(ATTR_NAS_IDENTIFIER) != Some(b"opnrs-fw".as_slice()) {
            return Err("missing NAS-Identifier".into());
        }
        let response = response_packet(
            CODE_ACCESS_ACCEPT,
            request.id,
            &request.auth,
            b"shared-secret-123456",
            &[
                (25, b"admins"),
                (25, b"operators"),
                (18, b"Welcome ignored"),
            ],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = radius_config(addr, "shared-secret-123456");
    let outcome = authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap();
    assert!(outcome.authenticated);
    assert_eq!(outcome.username, "alice");
    assert_eq!(outcome.classes, vec!["admins", "operators"]);
    assert_eq!(outcome.role, Some(Role::Admin));
    handle.join().unwrap().unwrap();
}

#[test]
fn radius_auth_custom_group_attribute_and_disabled_group_attribute() {
    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        verify_pap_request(&request, b"shared-secret-123456", "alice", "alice-secret")?;
        let response = response_packet(
            CODE_ACCESS_ACCEPT,
            request.id,
            &request.auth,
            b"shared-secret-123456",
            &[(18, b"custom-group"), (25, b"admins")],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let mut config = radius_config(addr, "shared-secret-123456");
    config.group_attribute = Some(18);
    let custom_mappings = vec![GroupRoleMapping {
        attribute_value: "custom-group".into(),
        role: Role::Operator,
    }];
    let outcome = authenticate_radius(&config, &custom_mappings, "alice", "alice-secret").unwrap();
    assert_eq!(outcome.classes, vec!["custom-group"]);
    assert_eq!(outcome.role, Some(Role::Operator));
    handle.join().unwrap().unwrap();

    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        verify_pap_request(&request, b"shared-secret-123456", "alice", "alice-secret")?;
        let response = response_packet(
            CODE_ACCESS_ACCEPT,
            request.id,
            &request.auth,
            b"shared-secret-123456",
            &[(25, b"admins")],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    config.server = "127.0.0.1".into();
    config.port = addr.port();
    config.group_attribute = None;
    let outcome = authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap();
    assert!(outcome.classes.is_empty());
    assert_eq!(outcome.role, None);
    handle.join().unwrap().unwrap();
}

#[test]
fn radius_auth_accept_without_mapping_has_no_role() {
    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        verify_pap_request(&request, b"shared-secret-123456", "alice", "alice-secret")?;
        let response = response_packet(
            CODE_ACCESS_ACCEPT,
            request.id,
            &request.auth,
            b"shared-secret-123456",
            &[(25, b"guests")],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = radius_config(addr, "shared-secret-123456");
    let outcome = authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap();
    assert_eq!(outcome.classes, vec!["guests"]);
    assert_eq!(outcome.role, None);
    handle.join().unwrap().unwrap();
}

#[test]
fn radius_auth_reject() {
    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        verify_pap_request(&request, b"shared-secret-123456", "alice", "wrong-password")?;
        let response = response_packet(
            CODE_ACCESS_REJECT,
            request.id,
            &request.auth,
            b"shared-secret-123456",
            &[],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = radius_config(addr, "shared-secret-123456");
    let err = authenticate_radius(&config, &mappings(), "alice", "wrong-password").unwrap_err();
    assert_eq!(err, RadiusError::Rejected);
    let text = err.to_string();
    assert!(!text.contains("wrong-password"));
    assert!(!text.contains("shared-secret-123456"));
    handle.join().unwrap().unwrap();
}

#[test]
fn radius_auth_challenge() {
    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        verify_pap_request(&request, b"shared-secret-123456", "alice", "alice-secret")?;
        let response = response_packet(
            CODE_ACCESS_CHALLENGE,
            request.id,
            &request.auth,
            b"shared-secret-123456",
            &[(18, b"Enter token")],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = radius_config(addr, "shared-secret-123456");
    let err = authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap_err();
    assert_eq!(err, RadiusError::Challenge);
    handle.join().unwrap().unwrap();
}

#[test]
fn radius_auth_bad_authenticator_is_rejected_before_code() {
    for code in [CODE_ACCESS_ACCEPT, CODE_ACCESS_REJECT] {
        let (addr, handle) = spawn_udp_server(move |socket| {
            let (request, peer) = recv_request(&socket)?;
            verify_pap_request(&request, b"shared-secret-123456", "alice", "alice-secret")?;
            let response = response_packet(
                code,
                request.id,
                &request.auth,
                b"shared-secret-123456",
                &[(25, b"admins")],
                true,
            );
            socket.send_to(&response, peer).map_err(|e| e.to_string())?;
            Ok(())
        });
        let config = radius_config(addr, "shared-secret-123456");
        let err = authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap_err();
        assert_eq!(err, RadiusError::BadAuthenticator);
        handle.join().unwrap().unwrap();
    }
}

#[test]
fn radius_auth_response_signed_with_wrong_secret_is_bad_authenticator() {
    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        verify_pap_request(&request, b"shared-secret-123456", "alice", "alice-secret")?;
        let response = response_packet(
            CODE_ACCESS_ACCEPT,
            request.id,
            &request.auth,
            b"other-secret",
            &[(25, b"admins")],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = radius_config(addr, "shared-secret-123456");
    let err = authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap_err();
    assert_eq!(err, RadiusError::BadAuthenticator);
    handle.join().unwrap().unwrap();
}

#[test]
fn radius_auth_identifier_mismatch_is_invalid_response() {
    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        let response = response_packet(
            CODE_ACCESS_ACCEPT,
            request.id.wrapping_add(1),
            &request.auth,
            b"shared-secret-123456",
            &[],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = radius_config(addr, "shared-secret-123456");
    let err = authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap_err();
    assert!(
        matches!(err, RadiusError::InvalidResponse(_)),
        "got {err:?}"
    );
    handle.join().unwrap().unwrap();
}

#[test]
fn radius_auth_malformed_responses() {
    // Shorter than the 20-byte header.
    let (addr, handle) = spawn_udp_server(|socket| {
        let (_request, peer) = recv_request(&socket)?;
        socket
            .send_to(&[2u8; 10], peer)
            .map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = radius_config(addr, "shared-secret-123456");
    assert!(matches!(
        authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap_err(),
        RadiusError::InvalidResponse(_)
    ));
    handle.join().unwrap().unwrap();

    // Length field larger than the datagram.
    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        let mut response = response_packet(
            CODE_ACCESS_ACCEPT,
            request.id,
            &request.auth,
            b"shared-secret-123456",
            &[],
            false,
        );
        response[2..4].copy_from_slice(&100u16.to_be_bytes());
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = radius_config(addr, "shared-secret-123456");
    assert!(matches!(
        authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap_err(),
        RadiusError::InvalidResponse(_)
    ));
    handle.join().unwrap().unwrap();

    // Malformed TLV length inside an otherwise correctly signed packet.
    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        let mut response = vec![CODE_ACCESS_ACCEPT, request.id, 0, 0];
        response.extend_from_slice(&[0u8; 16]);
        response.extend_from_slice(&[25, 1]); // attribute length < 2
        let len = response.len() as u16;
        response[2..4].copy_from_slice(&len.to_be_bytes());
        let mut input = Vec::new();
        input.extend_from_slice(&response[..4]);
        input.extend_from_slice(&request.auth);
        input.extend_from_slice(&response[20..]);
        input.extend_from_slice(b"shared-secret-123456");
        let auth = md5(&input);
        response[4..20].copy_from_slice(&auth);
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = radius_config(addr, "shared-secret-123456");
    assert!(matches!(
        authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap_err(),
        RadiusError::InvalidResponse(_)
    ));
    handle.join().unwrap().unwrap();

    // Unexpected response code with a valid authenticator.
    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        let response = response_packet(
            5,
            request.id,
            &request.auth,
            b"shared-secret-123456",
            &[],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = radius_config(addr, "shared-secret-123456");
    let err = authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap_err();
    assert!(
        matches!(err, RadiusError::InvalidResponse(_)),
        "got {err:?}"
    );
    assert!(err.to_string().contains("code 5"));
    handle.join().unwrap().unwrap();
}

#[test]
fn radius_auth_timeout() {
    let (addr, handle) = spawn_udp_server(|socket| {
        let (_request, _peer) = recv_request(&socket)?;
        thread::sleep(Duration::from_millis(1300));
        Ok(())
    });
    let mut config = radius_config(addr, "shared-secret-123456");
    config.timeout_secs = 1;
    config.retries = 0;
    let started = Instant::now();
    let err = authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap_err();
    assert_eq!(err, RadiusError::Timeout);
    assert!(started.elapsed() >= Duration::from_millis(900));
    handle.join().unwrap().unwrap();
}

#[test]
fn radius_auth_retransmits_same_packet_and_succeeds() {
    let (addr, handle) = spawn_udp_server(|socket| {
        let (first, _peer) = recv_request(&socket)?;
        let (second, peer) = recv_request(&socket)?;
        if first.raw != second.raw {
            return Err("retransmission did not reuse the same request packet".into());
        }
        if first.id != second.id || first.auth != second.auth {
            return Err("retransmission changed identifier or authenticator".into());
        }
        verify_pap_request(&second, b"shared-secret-123456", "alice", "alice-secret")?;
        let response = response_packet(
            CODE_ACCESS_ACCEPT,
            second.id,
            &second.auth,
            b"shared-secret-123456",
            &[(25, b"admins")],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let mut config = radius_config(addr, "shared-secret-123456");
    config.timeout_secs = 1;
    config.retries = 1;
    let outcome = authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap();
    assert!(outcome.authenticated);
    assert_eq!(outcome.role, Some(Role::Admin));
    handle.join().unwrap().unwrap();
}

#[test]
fn radius_auth_invalid_config_and_empty_credentials() {
    let addr = "127.0.0.1:1812".parse::<SocketAddr>().unwrap();
    let base = radius_config(addr, "shared-secret-123456");
    let mut bad = base.clone();
    bad.server = "".into();
    assert!(matches!(
        authenticate_radius(&bad, &[], "alice", "pw").unwrap_err(),
        RadiusError::InvalidConfig(_)
    ));
    let mut bad = base.clone();
    bad.server = "bad host".into();
    assert!(matches!(
        authenticate_radius(&bad, &[], "alice", "pw").unwrap_err(),
        RadiusError::InvalidConfig(_)
    ));
    let mut bad = base.clone();
    bad.port = 0;
    assert!(matches!(
        authenticate_radius(&bad, &[], "alice", "pw").unwrap_err(),
        RadiusError::InvalidConfig(_)
    ));
    let mut bad = base.clone();
    bad.secret = "".into();
    assert!(matches!(
        authenticate_radius(&bad, &[], "alice", "pw").unwrap_err(),
        RadiusError::InvalidConfig(_)
    ));
    let mut bad = base.clone();
    bad.timeout_secs = 0;
    assert!(matches!(
        authenticate_radius(&bad, &[], "alice", "pw").unwrap_err(),
        RadiusError::InvalidConfig(_)
    ));
    let mut bad = base.clone();
    bad.retries = MAX_RADIUS_RETRIES + 1;
    assert!(matches!(
        authenticate_radius(&bad, &[], "alice", "pw").unwrap_err(),
        RadiusError::InvalidConfig(_)
    ));
    let mut bad = base.clone();
    bad.group_attribute = Some(0);
    assert!(matches!(
        authenticate_radius(&bad, &[], "alice", "pw").unwrap_err(),
        RadiusError::InvalidConfig(_)
    ));
    let mut bad = base.clone();
    bad.nas_identifier = Some("n".repeat(254));
    assert!(matches!(
        authenticate_radius(&bad, &[], "alice", "pw").unwrap_err(),
        RadiusError::InvalidConfig(_)
    ));

    let mut bad = base.clone();
    bad.server = "127.0.0.1".into();
    bad.port = 1;
    bad.timeout_secs = 1;
    assert_eq!(
        authenticate_radius(&bad, &[], "alice", "").unwrap_err(),
        RadiusError::Rejected
    );
    assert_eq!(
        authenticate_radius(&bad, &[], "", "password").unwrap_err(),
        RadiusError::Rejected
    );
}

#[test]
fn radius_auth_unreachable_server_never_leaks_secret() {
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let mut config = radius_config(addr, "super-shared-secret-123456-123456");
    config.timeout_secs = 1;
    config.retries = 0;
    let err = authenticate_radius(&config, &mappings(), "alice", "alice-secret").unwrap_err();
    assert!(
        matches!(err, RadiusError::Connection(_) | RadiusError::Timeout),
        "got {err:?}"
    );
    let text = err.to_string();
    assert!(!text.contains("super-shared-secret-123456-123456"));
    assert!(!text.contains("alice-secret"));
}

#[test]
fn radius_error_display_and_config_debug_redaction() {
    let config = RadiusConfig {
        secret: "radius-top-secret".into(),
        ..Default::default()
    };
    let debug = format!("{config:?}");
    assert!(!debug.contains("radius-top-secret"));
    assert!(debug.contains(crate::aaa::REDACTED));

    let errors = [
        RadiusError::Connection("refused".into()),
        RadiusError::Timeout,
        RadiusError::Rejected,
        RadiusError::Challenge,
        RadiusError::InvalidResponse("bad".into()),
        RadiusError::BadAuthenticator,
        RadiusError::InvalidConfig("bad config".into()),
    ];
    for err in errors {
        let text = err.to_string();
        assert!(!text.to_lowercase().contains("password"));
        assert!(!text.contains("radius-top-secret"));
        assert!(!text.to_lowercase().contains("secret"));
    }
}

// ---------------------------------------------------------------------------
// Orchestration with RADIUS and fallback
// ---------------------------------------------------------------------------

#[test]
fn authenticate_external_falls_back_to_radius_when_ldap_unreachable() {
    let behavior_addr = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        verify_pap_request(&request, b"shared-secret-123456", "alice", "alice-secret")?;
        let response = response_packet(
            CODE_ACCESS_ACCEPT,
            request.id,
            &request.auth,
            b"shared-secret-123456",
            &[(25, b"operators")],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });

    // Reserve and drop a TCP listener so LDAP fails immediately with a
    // connection error.
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_ldap_addr = tcp.local_addr().unwrap();
    drop(tcp);

    let config = AuthConfig {
        enabled: true,
        ldap: Some(LdapConfig {
            enabled: true,
            url: format!("ldaps://{}", dead_ldap_addr),
            base_dn: "dc=example,dc=com".into(),
            timeout_secs: 1,
            ..Default::default()
        }),
        radius: Some(radius_config(behavior_addr.0, "shared-secret-123456")),
        default_external_role: Role::Viewer,
        group_role_mappings: mappings(),
        ..Default::default()
    };
    let result = authenticate_external(&config, "alice", "alice-secret").unwrap();
    assert_eq!(result.backend, AuthBackend::Radius);
    assert_eq!(result.username, "alice");
    assert_eq!(result.role, Role::Operator);
    assert_eq!(result.groups, vec!["operators"]);
    behavior_addr.1.join().unwrap().unwrap();
}

#[test]
fn authenticate_external_falls_back_from_bad_ldap_config_to_radius_reject() {
    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        verify_pap_request(&request, b"shared-secret-123456", "alice", "wrong-password")?;
        let response = response_packet(
            CODE_ACCESS_REJECT,
            request.id,
            &request.auth,
            b"shared-secret-123456",
            &[],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = AuthConfig {
        enabled: true,
        ldap: Some(LdapConfig {
            enabled: true,
            url: "not-a-url".into(),
            base_dn: "dc=example,dc=com".into(),
            ..Default::default()
        }),
        radius: Some(radius_config(addr, "shared-secret-123456")),
        ..Default::default()
    };
    let err = authenticate_external(&config, "alice", "wrong-password").unwrap_err();
    assert_eq!(err, AuthBackendError::InvalidCredentials);
    handle.join().unwrap().unwrap();
}

#[test]
fn authenticate_external_radius_default_role_when_no_mapping_matches() {
    let (addr, handle) = spawn_udp_server(|socket| {
        let (request, peer) = recv_request(&socket)?;
        verify_pap_request(&request, b"shared-secret-123456", "alice", "alice-secret")?;
        let response = response_packet(
            CODE_ACCESS_ACCEPT,
            request.id,
            &request.auth,
            b"shared-secret-123456",
            &[(25, b"guests")],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = AuthConfig {
        enabled: true,
        radius: Some(radius_config(addr, "shared-secret-123456")),
        default_external_role: Role::Operator,
        group_role_mappings: mappings(),
        ..Default::default()
    };
    let result = authenticate_external(&config, "alice", "alice-secret").unwrap();
    assert_eq!(result.backend, AuthBackend::Radius);
    assert_eq!(result.role, Role::Operator);
    assert_eq!(result.groups, vec!["guests"]);
    handle.join().unwrap().unwrap();
}

#[test]
fn authenticate_external_all_backends_unavailable() {
    let config = AuthConfig {
        enabled: true,
        ldap: Some(LdapConfig {
            enabled: true,
            url: "bad-url".into(),
            base_dn: "dc=example,dc=com".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let err = authenticate_external(&config, "alice", "secret").unwrap_err();
    assert!(matches!(err, AuthBackendError::Unavailable(_)));
    assert!(!err.to_string().contains("secret"));
}

#[test]
fn radius_auth_logs_never_contain_passwords_or_secrets() {
    let secret = "radius-log-shared-secret-123456-123";
    let password = "radius-user-password-456";
    let (addr, handle) = spawn_udp_server(move |socket| {
        let (request, peer) = recv_request(&socket)?;
        verify_pap_request(&request, secret.as_bytes(), "alice", password)?;
        let response = response_packet(
            CODE_ACCESS_ACCEPT,
            request.id,
            &request.auth,
            secret.as_bytes(),
            &[(25, b"admins")],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = radius_config(addr, secret);
    let (result, logs) = crate::test_support::capture_logs(|| {
        authenticate_radius(&config, &mappings(), "alice", password)
    });
    assert!(result.is_ok());
    assert!(
        !logs.is_empty(),
        "expected RADIUS auth events to be captured"
    );
    let combined = logs.join("\n");
    assert!(combined.contains("RADIUS authentication succeeded"));
    assert!(!combined.contains(secret));
    assert!(!combined.contains(password));
    handle.join().unwrap().unwrap();

    // Rejected password path logs without either value.
    let secret = "radius-log-shared-secret-123456-123";
    let password = "radius-wrong-password-789";
    let (addr, handle) = spawn_udp_server(move |socket| {
        let (request, peer) = recv_request(&socket)?;
        verify_pap_request(&request, secret.as_bytes(), "alice", password)?;
        let response = response_packet(
            CODE_ACCESS_REJECT,
            request.id,
            &request.auth,
            secret.as_bytes(),
            &[],
            false,
        );
        socket.send_to(&response, peer).map_err(|e| e.to_string())?;
        Ok(())
    });
    let config = radius_config(addr, secret);
    let (result, logs) = crate::test_support::capture_logs(|| {
        authenticate_radius(&config, &mappings(), "alice", password)
    });
    assert_eq!(result.unwrap_err(), RadiusError::Rejected);
    assert!(
        !logs.is_empty(),
        "expected RADIUS failure events to be captured"
    );
    let combined = logs.join("\n");
    assert!(combined.contains("RADIUS credentials rejected"));
    assert!(!combined.contains(secret));
    assert!(!combined.contains(password));
    handle.join().unwrap().unwrap();
}
