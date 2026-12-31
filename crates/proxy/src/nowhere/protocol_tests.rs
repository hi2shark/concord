use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use concord_common::{Address, Host};

use super::*;

fn socket(text: &str) -> Result<SocketAddr, ProtocolError> {
    text.parse().map_err(|_| ProtocolError::InvalidTarget)
}

fn encode(target: TargetRef<'_>) -> Result<Vec<u8>, ProtocolError> {
    let mut output = vec![0; TARGET_MAX_ENCODED_LEN];
    let len = encode_target_ref_into(target, &mut output)?;
    output.truncate(len);
    Ok(output)
}

#[test]
fn borrowed_and_owned_target_encodings_match_for_each_kind() -> Result<(), ProtocolError> {
    let max_domain = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    let targets = [
        Target::ip(socket("192.0.2.1:443")?)?,
        Target::ip(socket("[2001:db8::1]:53")?)?,
        Target::domain("example.com", 8080)?,
        Target::domain(max_domain, 1)?,
    ];
    for target in targets {
        let borrowed = TargetRef::from(&target);
        let mut owned_wire = vec![0; TARGET_MAX_ENCODED_LEN];
        let mut borrowed_wire = vec![0; TARGET_MAX_ENCODED_LEN];
        let owned_len = encode_target_into(&target, &mut owned_wire)?;
        let borrowed_len = encode_target_ref_into(borrowed, &mut borrowed_wire)?;
        assert_eq!(owned_len, borrowed_len);
        assert_eq!(owned_wire, borrowed_wire);

        owned_wire.truncate(owned_len);
        owned_wire.extend_from_slice(b"payload");
        let (decoded, used) = decode_target_ref(&owned_wire)?;
        assert_eq!(decoded, borrowed);
        assert_eq!(used, owned_len);
        assert_eq!(decoded.to_owned(), target);
        assert_eq!(decode_target(&owned_wire)?, (target.clone(), owned_len));
        assert_eq!(address_of_ref(borrowed), address_of_ref(decoded));
    }
    Ok(())
}

#[test]
fn address_conversion_is_borrowed_and_preserves_domains() -> Result<(), ProtocolError> {
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 5353);
    let socket = Address::Socket(address);
    assert_eq!(TargetRef::try_from(&socket)?, TargetRef::Ip(address));
    let domain = Address::Domain(Host::from("example.com"), 53);
    let borrowed = TargetRef::try_from(&domain)?;
    assert_eq!(
        borrowed,
        TargetRef::Domain {
            host: "example.com",
            port: 53
        }
    );
    assert_eq!(address_of_ref(borrowed), domain);
    Ok(())
}

#[test]
fn borrowed_targets_reject_invalid_constructors_and_short_output() -> Result<(), ProtocolError> {
    for target in [
        TargetRef::Ip(socket("127.0.0.1:0")?),
        TargetRef::Domain { host: "", port: 53 },
        TargetRef::Domain {
            host: "a..b",
            port: 53,
        },
        TargetRef::Domain {
            host: "example.com",
            port: 0,
        },
    ] {
        assert!(target.encoded_len().is_err());
        assert!(encode(target).is_err());
    }
    let target = TargetRef::domain("example.com", 53)?;
    let mut short = vec![0; target.encoded_len()? - 1];
    assert!(encode_target_ref_into(target, &mut short).is_err());
    Ok(())
}

#[test]
fn borrowed_target_rejects_malformed_and_invalid_wire_input() {
    let mut invalid_max_domain = vec![TARGET_ATYP_DOMAIN, DOMAIN_LEN_MAX as u8];
    invalid_max_domain.extend(std::iter::repeat_n(b'a', DOMAIN_LEN_MAX));
    invalid_max_domain.extend_from_slice(&53u16.to_be_bytes());
    assert_eq!(invalid_max_domain.len(), TARGET_MAX_ENCODED_LEN);
    let mut bad_label = invalid_max_domain.clone();
    if let Some(byte) = bad_label.get_mut(2) {
        *byte = b'-';
    }
    for wire in [
        vec![],
        vec![TARGET_ATYP_IPV4],
        vec![TARGET_ATYP_IPV4, 192, 0, 2, 1, 0, 0],
        vec![TARGET_ATYP_IPV6, 0, 1],
        vec![TARGET_ATYP_DOMAIN, 0, 0, 53],
        vec![TARGET_ATYP_DOMAIN, 1, b'a', 0],
        vec![TARGET_ATYP_DOMAIN, 3, b'a', b'.', b'.', 0, 53],
        vec![TARGET_ATYP_DOMAIN, 64, b'a', 0, 53],
        vec![0xff],
        bad_label,
        invalid_max_domain,
    ] {
        assert!(decode_target_ref(&wire).is_err());
        assert!(decode_target(&wire).is_err());
    }
}
