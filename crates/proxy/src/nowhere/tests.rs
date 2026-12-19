use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use concord_common::Stream;
use quinn::udp::RecvMeta;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

use super::datagram::*;
use super::morph::cipher::TcpCipher;
use super::morph::udp::{
    DatagramDecoder, can_fit_morph_datagram, decode_received, quic_datagram_payload_limit,
};
use super::morph::*;
use super::protocol::*;
use super::reassembly::*;

fn hex<const N: usize>(value: &str) -> [u8; N] {
    assert_eq!(value.len(), N * 2);
    std::array::from_fn(|index| u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap())
}

fn encoded(target: &Target) -> Vec<u8> {
    let mut output = vec![0; TARGET_MAX_ENCODED_LEN];
    let len = encode_target_into(target, &mut output).unwrap();
    output.truncate(len);
    output
}

#[test]
fn auth_root_and_role_keys_match_v3_6_2() {
    let key = b"0123456789abcdef0123456789abcdef";
    let salt = Sha256::digest(AUTH_ROOT_SALT_LABEL);
    assert_eq!(
        salt.as_slice(),
        hex::<32>("ac19b63a0ed76832917590b43802fe8ca5b13a7e09dbb78d3a6194b5b78223e5").as_slice()
    );
    assert_eq!(
        super::protocol::hmac_sha256(&salt, key).unwrap(),
        hex("ec0a6b441f3cf02652e0e7d0c11806607bd1f74b69f83c6d3d329752c4995ff2")
    );
    let credentials = Credentials::from_shared_key(b"0123456789abcdef0123456789abcdef").unwrap();
    assert_eq!(
        credentials.vector_key,
        hex("1b5bddc7018f44cece1942211f94e5302c86827fda2e29bb4676ab667e5c95fb")
    );
    assert_eq!(
        credentials.egress_key,
        hex("ed65a35aa30c34a39c0c64ec1e0fd6d2d29aab3b25e9b62076caf0227566b9ce")
    );
}

#[test]
fn auth_frames_and_role_verification_match_v3_6_2() {
    let credentials = Credentials::from_shared_key(b"0123456789abcdef0123456789abcdef").unwrap();
    let exporter = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let vectors = [
        (
            ConnectionRole::Vector,
            AuthTransport::TlsTcp,
            "1a26d8eb72ead8a223b54fd1f04f8e32",
        ),
        (
            ConnectionRole::Vector,
            AuthTransport::Quic,
            "7cbb323bd019bb51370c92a50a36a08f",
        ),
        (
            ConnectionRole::Egress,
            AuthTransport::TlsTcp,
            "4c96702866b5d287ca58c7caffef0e0e",
        ),
        (
            ConnectionRole::Egress,
            AuthTransport::Quic,
            "6da768d4a7db51fde70970347401554c",
        ),
    ];
    for (role, transport, expected) in vectors {
        let frame = encode_auth_frame(
            match role {
                ConnectionRole::Vector => &credentials.vector_key,
                ConnectionRole::Egress => &credentials.egress_key,
            },
            transport,
            &exporter,
        )
        .unwrap();
        assert_eq!(frame, hex(expected));
        assert_eq!(
            validate_auth_frame(&frame, &credentials, transport, &exporter).unwrap(),
            role
        );
    }
    assert!(validate_auth_frame(&[], &credentials, AuthTransport::TlsTcp, &exporter).is_err());
}

#[test]
fn handshake_timeout_matches_all_reference_endpoints() {
    for (key, millis) in [
        ("0123456789abcdef0123456789abcdef", 9100),
        ("fedcba9876543210fedcba9876543210", 24700),
        ("00000000000000000000000000000000", 18600),
        ("ffffffffffffffffffffffffffffffff", 24300),
        ("00000000000000000000000000000005", 3000),
        ("0000000000000000000000000000002a", 30000),
    ] {
        assert_eq!(
            derive_handshake_timeout(key.as_bytes()).unwrap(),
            Duration::from_millis(millis)
        );
    }
}

#[test]
fn target_wire_vectors_and_trailing_payload() {
    let cases = [
        (
            Target::ip("192.0.2.1:443".parse::<SocketAddr>().unwrap()).unwrap(),
            "01c000020101bb",
        ),
        (
            Target::ip("[2001:db8::1]:53".parse::<SocketAddr>().unwrap()).unwrap(),
            "0420010db80000000000000000000000010035",
        ),
    ];
    for (target, expected) in cases {
        let expected: Vec<u8> = expected
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(encoded(&target), expected);
        let mut wire = encoded(&target);
        let used = wire.len();
        wire.extend_from_slice(b"payload");
        assert_eq!(decode_target(&wire).unwrap(), (target, used));
    }
    let domain = Target::domain("xn--bcher-kva.example", 8080).unwrap();
    let mut expected = vec![0x03, 21];
    expected.extend_from_slice(b"xn--bcher-kva.example");
    expected.extend_from_slice(&8080u16.to_be_bytes());
    assert_eq!(encoded(&domain), expected);
}

#[test]
fn target_rejects_malformed_and_invalid_domains() {
    for domain in [
        "",
        "a..b",
        "-a.example",
        "a-.example",
        &"a".repeat(64),
        "under_score.example",
        "caf\u{e9}.example",
    ] {
        assert!(Target::domain(domain, 443).is_err(), "{domain}");
    }
    for wire in [
        vec![],
        vec![1],
        vec![1, 0, 0, 1],
        vec![3, 0, 0, 1],
        vec![3, 5, b'a', b'.', b'c', 0, 1],
        vec![4, 0],
    ] {
        assert!(decode_target(&wire).is_err());
    }
}

#[test]
fn flow_request_byte_vectors_and_udp_socket_boundary() {
    let target = Target::domain("example.com", 443).unwrap();
    let mut tcp = encoded(&target);
    tcp.insert(0, 0);
    let mut output = vec![0xa5; TARGET_MAX_ENCODED_LEN + 1];
    let len = encode_flow_request_into(FlowRequest::Tcp(&target), &mut output).unwrap();
    assert_eq!(&output[..len], tcp.as_slice());
    assert_eq!(
        encode_flow_request_into(FlowRequest::UdpSocket, &mut [0xa5; 1]).unwrap(),
        1
    );
    assert_eq!(
        encode_flow_request_into(FlowRequest::UdpTarget(&target), &mut output).unwrap(),
        len
    );
}

#[tokio::test]
async fn udp_socket_request_does_not_consume_first_payload_byte() {
    let mut input = &[1, 0xde, 0xad, 0xbe, 0xef][..];
    let request = read_flow_request(&mut input, false).await.unwrap();
    assert_eq!(request, DecodedFlowRequest::UdpSocket);
    assert_eq!(input, &[0xde, 0xad, 0xbe, 0xef]);
}

#[tokio::test]
async fn udp_target_request_decodes_address_only() {
    let target = Target::domain("example.com", 53).unwrap();
    let mut wire = encoded(&target);
    wire.insert(0, 1);
    wire.extend_from_slice(b"payload");
    let mut input = wire.as_slice();
    assert_eq!(
        read_flow_request(&mut input, true).await.unwrap(),
        DecodedFlowRequest::UdpTarget(target)
    );
    assert_eq!(input, b"payload");
}

#[test]
fn setup_result_and_udp_stream_id_vectors() {
    for (result, byte) in [
        (SetupResult::Ready, 0),
        (SetupResult::InvalidRequest, 1),
        (SetupResult::FlowLimit, 2),
        (SetupResult::DialFailed, 3),
        (SetupResult::InternalError, 4),
    ] {
        assert_eq!(encode_setup_result(result), [byte]);
        assert_eq!(decode_setup_result(&[byte]).unwrap(), result);
    }
    for (raw, server, id) in [
        (0, false, 1),
        (4, false, 2),
        (1, true, 1),
        (4294967288, false, MAX_FLOW_ID),
        (4294967289, true, MAX_FLOW_ID),
    ] {
        assert_eq!(udp_flow_id(raw, server).unwrap(), id);
    }
    for (raw, server) in [(2, false), (4294967292, false), (4294967293, true)] {
        assert!(udp_flow_id(raw, server).is_err());
    }
}

#[test]
fn udp_data_close_and_fragment_wire_vectors() {
    assert_eq!(encode_udp_data_header(1).unwrap(), [0, 0, 0, 1]);
    assert_eq!(encode_udp_close(2).unwrap(), [0x80, 0, 0, 2]);
    let header = encode_udp_fragment_header(3, 4, 1, 2, 10).unwrap();
    assert_eq!(header, [0x40, 0, 0, 3, 0, 0, 0, 4, 1, 2, 0, 10]);
    let mut frame = header.to_vec();
    frame.extend_from_slice(b"abcde");
    match decode_udp_frame(&frame).unwrap() {
        UdpFrame::Fragment { flow_id, fragment } => {
            assert_eq!(flow_id, 3);
            assert_eq!(fragment.packet_id, 4);
            assert_eq!(fragment.fragment_index, 1);
            assert_eq!(fragment.fragment_count, 2);
            assert_eq!(fragment.total_len, 10);
            assert_eq!(fragment.payload, b"abcde");
        }
        _ => panic!("expected fragment"),
    }
}

#[test]
fn udp_fragmentation_plan_reassembles_out_of_order() {
    let payload = [0x61; 4111];
    let frames: Vec<Vec<u8>> = encode_udp_fragments(1, 1, &payload, 1200)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(frames.len(), 4);
    let mut reassembler = DatagramReassembler::default();
    let now = Instant::now();
    for (index, frame) in frames.iter().enumerate().rev() {
        let OwnedUdpFrame::Fragment { fragment, .. } =
            decode_udp_frame_owned(Bytes::copy_from_slice(frame)).unwrap()
        else {
            panic!("fragment")
        };
        let result = reassembler.push_with(1, fragment, now, |_| Some(()));
        if index == 0 {
            assert!(
                matches!(result, ReassemblyOutcome::Complete { payload, .. } if payload.as_ref() == payload)
            );
        } else {
            assert!(matches!(result, ReassemblyOutcome::Pending { .. }));
        }
    }
}

#[test]
fn reassembly_conflicts_limits_expiry_and_flow_removal() {
    let now = Instant::now();
    let fragment = |id, index, count, total, payload: &'static [u8]| OwnedUdpFragment {
        packet_id: id,
        fragment_index: index,
        fragment_count: count,
        total_len: total,
        payload: Bytes::from_static(payload),
    };
    let mut reassembler = DatagramReassembler::default();
    assert!(matches!(
        reassembler.push_with(1, fragment(1, 0, 2, 4, b"ab"), now, |_| Some(())),
        ReassemblyOutcome::Pending { .. }
    ));
    assert!(matches!(
        reassembler.push_with(1, fragment(1, 0, 2, 5, b"ab"), now, |_| Some(())),
        ReassemblyOutcome::Dropped(ReassemblyDropReason::MetadataConflict)
    ));
    reassembler.push_with(1, fragment(1, 0, 2, 4, b"ab"), now, |_| Some(()));
    assert!(matches!(
        reassembler.push_with(1, fragment(1, 0, 2, 4, b"ac"), now, |_| Some(())),
        ReassemblyOutcome::Dropped(ReassemblyDropReason::DuplicateConflict)
    ));
    reassembler.push_with(1, fragment(1, 0, 2, 4, b"ab"), now, |_| Some(()));
    assert!(matches!(
        reassembler.push_with(2, fragment(2, 0, 2, 4, b"zz"), now, |_| None),
        ReassemblyOutcome::Dropped(ReassemblyDropReason::ByteLimit)
    ));
    assert!(matches!(
        reassembler.push_with(0, fragment(3, 0, 2, 4, b"zz"), now, |_| Some(())),
        ReassemblyOutcome::Dropped(ReassemblyDropReason::InvalidLength)
    ));
    assert!(!reassembler.expire(now + REASSEMBLY_TTL));
    assert!(reassembler.expire(now + REASSEMBLY_TTL + Duration::from_nanos(1)));
    reassembler.push_with(1, fragment(1, 0, 2, 4, b"ab"), now, |_| Some(()));
    reassembler.remove_flow(1);
}

#[test]
fn reassembly_evicts_oldest_slot_at_capacity() {
    let now = Instant::now();
    let mut reassembler = DatagramReassembler::new(ReassemblyConfig {
        max_slots: 1,
        max_bytes: 100,
        ttl: Duration::from_secs(10),
    });
    let fragment = |id| OwnedUdpFragment {
        packet_id: id,
        fragment_index: 0,
        fragment_count: 2,
        total_len: 4,
        payload: Bytes::from_static(b"ab"),
    };
    assert!(matches!(
        reassembler.push_with(1, fragment(1), now, |_| Some(())),
        ReassemblyOutcome::Pending {
            evicted_partial: false
        }
    ));
    assert!(matches!(
        reassembler.push_with(1, fragment(2), now, |_| Some(())),
        ReassemblyOutcome::Pending {
            evicted_partial: true
        }
    ));
    assert!(matches!(
        reassembler.push_with(1, fragment(1), now, |_| Some(())),
        ReassemblyOutcome::Pending {
            evicted_partial: true
        }
    ));
}

#[test]
fn morph_root_and_directional_keys_match_v3_6_2() {
    let keys = MorphKeys::derive(b"test portal key").unwrap();
    assert_eq!(
        keys.tcp_c2s,
        hex("f3d2fabc455a59c400d09d400b5a0b9b221e2b157589fc87674b902111ea1014")
    );
    assert_eq!(
        keys.tcp_s2c,
        hex("190cfc4c689b24d4bfc8431f46d9f2d1bcbf6222eed612a3ea12d04ff4e4af8c")
    );
    assert_eq!(
        keys.udp_c2s,
        hex("20221bde5d70b44211a22c7e62967945d7d85bcde0d17a3b28d1fa686f8e5c1f")
    );
    assert_eq!(
        keys.udp_s2c,
        hex("78938ee9245028e7de63ac27b0ab64c68df2961a2cf39da1394f0f242bf8b389")
    );
}

#[test]
fn aes_tcp_and_udp_match_v3_6_2_vectors_at_offsets() {
    let keys = MorphKeys::derive(b"0123456789abcdef0123456789abcdef").unwrap();
    let nonce: [u8; 12] = std::array::from_fn(|index| index as u8);
    let plain: [u8; 37] = std::array::from_fn(|index| index as u8);
    for (key, offset, expected) in [
        (
            &keys.tcp_c2s,
            0,
            "8e59faa695f33a1a5ffc8369938132d677a1536e730205de8b4767a560fd155b7ed13833e3",
        ),
        (
            &keys.tcp_s2c,
            0,
            "17a4869bfb790fa12b676b42a6ad4f40f8eaff0566051e81313ca1a59486b0f766ba989ce2",
        ),
        (
            &keys.tcp_c2s,
            (1 << 40) + 19,
            "dda378cb6a89ab5e74c5081119eb5fe3a06c0ee6563feacd15afa86af9b77425f0519188a2",
        ),
    ] {
        let mut cipher = TcpCipher::new(MorphCipher::Aes, key, &nonce).unwrap();
        cipher.try_seek(offset).unwrap();
        let mut actual = plain;
        let (first, second) = actual.split_at_mut(21);
        cipher.try_apply_keystream(first).unwrap();
        cipher.try_apply_keystream(second).unwrap();
        assert_eq!(actual, hex(expected));
    }
    for (key, expected) in [
        (
            &keys.udp_c2s,
            "4378463322b3680c1d1ad62068c536c0fc5e1eac063187dcb2cf48d0ab609405aa9f4fea6b",
        ),
        (
            &keys.udp_s2c,
            "2813cf0312ebdcc2beb4ff955b4667eb3ab282761d5d5ecc3b1b111d8531262cb6ea62744a",
        ),
    ] {
        let mut actual = [0; 37];
        MorphCipher::Aes
            .apply_datagram(MorphGrade::Full, false, key, &nonce, &plain, &mut actual)
            .unwrap();
        assert_eq!(actual, hex(expected));
    }
}

#[test]
fn core_datagram_masks_only_protocol_ranges() {
    let key = [12; 32];
    let nonce = [5; 12];
    for cipher in [MorphCipher::ChaCha, MorphCipher::Aes] {
        for first in [0x40, 0xc0] {
            for len in [1, 40, 41, 42, 139] {
                let mut plain = vec![0x27; len];
                plain[0] = first;
                let mut full = vec![0; len];
                cipher
                    .apply_datagram(MorphGrade::Full, false, &key, &nonce, &plain, &mut full)
                    .unwrap();
                let mut core = vec![0; len];
                cipher
                    .apply_datagram(MorphGrade::Core, false, &key, &nonce, &plain, &mut core)
                    .unwrap();
                if first & 0x80 == 0 && len > 41 {
                    full[25..len - 16].copy_from_slice(&plain[25..len - 16]);
                }
                assert_eq!(core, full);
                let mut opened = vec![0; len];
                cipher
                    .apply_datagram(MorphGrade::Core, true, &key, &nonce, &core, &mut opened)
                    .unwrap();
                assert_eq!(opened, plain);
            }
        }
    }
}

#[test]
fn tcp_cipher_limit_is_enforced_without_partial_masking() {
    let mut cipher = TcpCipher::new(MorphCipher::ChaCha, &[7; 32], &[8; 12]).unwrap();
    let mut input = [0u8; 65];
    cipher.try_seek(CHACHA_STREAM_LIMIT - 64).unwrap();
    cipher.try_apply_keystream(&mut input[..64]).unwrap();
    let before = input;
    assert!(cipher.try_apply_keystream(&mut input).is_err());
    assert_eq!(input, before);
    let mut aes = TcpCipher::new(MorphCipher::Aes, &[7; 32], &[8; 12]).unwrap();
    assert!(aes.try_seek(TCP_STREAM_LIMIT + 1).is_err());
    assert_eq!(aes.limit(), TCP_STREAM_LIMIT);
}

#[test]
fn authenticated_tcp_prelude_matches_independent_vectors() {
    let keys = MorphKeys::derive(b"0123456789abcdef0123456789abcdef").unwrap();
    let mut prelude = [0; 64];
    for (index, byte) in prelude[..32].iter_mut().enumerate() {
        *byte = index as u8;
    }
    for (index, byte) in prelude[32..].iter_mut().enumerate() {
        *byte = (((0xf00f_aa55u32 >> (31 - index)) & 1) << 7) as u8;
    }
    let nonce = hex("000102030405060708090a0b");
    let authentication = AuthenticatedPrelude {
        identity: 0x0123_4567_89ab_cdef,
        counter: 1,
    };
    keys.encode_prelude(&mut prelude, &nonce, authentication)
        .unwrap();
    assert_eq!(
        &prelude[32..],
        &hex::<32>("898f9c840e570537225e187fb7e4c990df489547d61b9e515bad2a8f4dd84d86")
    );
    assert_eq!(keys.decode_prelude(&prelude, &nonce), Some(authentication));
    for bit in 0..64 * 8 {
        let mut changed = prelude;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(keys.decode_prelude(&changed, &nonce).is_none(), "bit {bit}");
    }
    assert!(
        !AuthenticatedPrelude {
            identity: 0,
            counter: 0
        }
        .is_valid()
    );
}

#[test]
fn udp_prelude_fade_policy_preserves_distribution() {
    for value in 0..=u8::MAX {
        let mut calls = 0;
        let prelude: [u8; 12] = PreludePolicy::Fade
            .generate_udp_with(|bytes| {
                calls += 1;
                bytes.fill(if calls == 1 { value } else { 94 });
                Ok(())
            })
            .unwrap();
        let ascii = 0x20 + if value < 190 { value % 95 } else { 94 };
        assert_eq!(&prelude[..2], &[ascii; 2]);
        assert_eq!(&prelude[2..10], &[value & 0x7f; 8]);
        assert_eq!(&prelude[10..], &[value; 2]);
    }
    let low: [u8; 12] = PreludePolicy::Low7
        .generate_udp_with(|bytes| {
            bytes.fill(0xff);
            Ok(())
        })
        .unwrap();
    assert_eq!(low, [0x7f; 12]);
    let full: [u8; 12] = PreludePolicy::Full8
        .generate_udp_with(|bytes| {
            bytes.fill(0xff);
            Ok(())
        })
        .unwrap();
    assert_eq!(full, [0xff; 12]);
}

#[test]
fn tcp_prelude_fade_bounds_match_v3_6_2() {
    for (boundaries, a, b) in [([0, 0], 8, 16), ([4, 16], 12, 32)] {
        let mut calls = 0;
        let prelude: [u8; 64] = PreludePolicy::Fade
            .generate_tcp_with(|bytes| {
                calls += 1;
                if calls == 1 {
                    bytes.fill(0xff);
                } else if calls == 2 {
                    bytes.copy_from_slice(&boundaries);
                } else {
                    bytes.fill(0);
                }
                Ok(())
            })
            .unwrap();
        assert!(prelude[..a].iter().all(|byte| (0x20..=0x7e).contains(byte)));
        assert!(prelude[a..b].iter().all(|byte| byte & 0x80 == 0));
        assert_eq!(&prelude[b..], &[0xff; 64][b..]);
    }
}

#[test]
fn morph_endpoint_reserves_twelve_bytes_and_datagram_limit() {
    let plain = morph_endpoint_config(false).unwrap();
    let morph = morph_endpoint_config(true).unwrap();
    assert_eq!(
        morph.get_max_udp_payload_size() + 12,
        plain.get_max_udp_payload_size()
    );
    assert_eq!(quic_datagram_payload_limit(100), Some(88));
    assert!(can_fit_morph_datagram(88, 100));
}

#[test]
fn gro_tail_up_to_twelve_bytes_is_trimmed() {
    let key = [9; 32];
    let mut wire = Vec::new();
    for index in 0..2u8 {
        let nonce = [index + 1; 12];
        let plain = [0x40; 60];
        let mut encrypted = [0; 60];
        MorphCipher::Aes
            .apply_datagram(
                MorphGrade::Full,
                false,
                &key,
                &nonce,
                &plain,
                &mut encrypted,
            )
            .unwrap();
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&encrypted);
    }
    for tail_len in 0..=12 {
        let mut merged = wire.clone();
        merged.extend(std::iter::repeat_n(0xaa, tail_len));
        let mut output = vec![0u8; 120];
        let mut slice = IoSliceMut::new(&mut output);
        let len = decode_received(
            DatagramDecoder::new(MorphCipher::Aes, MorphGrade::Full, key, UdpRole::Server),
            &merged,
            RecvMeta {
                addr: "127.0.0.1:1".parse().unwrap(),
                ecn: None,
                dst_ip: None,
                len: merged.len(),
                stride: 72,
            },
            merged.len(),
            &mut slice,
        )
        .unwrap();
        assert_eq!(len, 120);
        assert!(output.iter().all(|byte| *byte == 0x40));
    }
}

#[derive(Debug)]
struct Duplex(DuplexStream);

struct ShortWrite(Duplex);

#[derive(Debug)]
struct IndependentDuplex {
    read: tokio::io::ReadHalf<tokio::io::SimplexStream>,
    write: tokio::io::WriteHalf<tokio::io::SimplexStream>,
}

impl Stream for IndependentDuplex {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (concord_common::BoxRead, concord_common::BoxWrite) {
        (Box::new(self.read), Box::new(self.write))
    }
}

impl AsyncRead for IndependentDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for IndependentDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

fn independent_duplex(capacity: usize) -> (IndependentDuplex, IndependentDuplex) {
    let (client_read, server_write) = tokio::io::simplex(capacity);
    let (server_read, client_write) = tokio::io::simplex(capacity);
    (
        IndependentDuplex {
            read: client_read,
            write: client_write,
        },
        IndependentDuplex {
            read: server_read,
            write: server_write,
        },
    )
}

impl Stream for Duplex {
    concord_common::stream_policy!(default: all);
}
impl AsyncRead for Duplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Duplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl AsyncRead for ShortWrite {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for ShortWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let len = buf.len().min(3);
        Pin::new(&mut self.0).poll_write(cx, buf.get(..len).unwrap())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn morph_tcp_stream_bootstraps_both_directions() {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let keys = MorphKeys::derive(b"0123456789abcdef0123456789abcdef")
        .unwrap()
        .with(MorphCipher::Aes, MorphGrade::Full);
    let nonce = hex("000102030405060708090a0b");
    let mut prelude = [0; 64];
    keys.encode_prelude(
        &mut prelude,
        &nonce,
        AuthenticatedPrelude {
            identity: 7,
            counter: 1,
        },
    )
    .unwrap();
    let mut client =
        MorphTcpStream::connect_with_bootstrap(Duplex(client_io), keys.clone(), prelude, nonce)
            .await
            .unwrap();
    let (mut server, authentication) =
        MorphTcpStream::accept_bootstrap(Duplex(server_io), Some(keys))
            .await
            .unwrap();
    assert!(client.tcp().is_none() && client.direct().is_none());
    assert_eq!(
        authentication,
        Some(AuthenticatedPrelude {
            identity: 7,
            counter: 1
        })
    );
    tokio::io::AsyncWriteExt::write_all(&mut client, b"client to server")
        .await
        .unwrap();
    let mut plaintext = [0; 16];
    tokio::io::AsyncReadExt::read_exact(&mut server, &mut plaintext)
        .await
        .unwrap();
    assert_eq!(&plaintext, b"client to server");
    tokio::io::AsyncWriteExt::write_all(&mut server, b"server to client")
        .await
        .unwrap();
    tokio::io::AsyncReadExt::read_exact(&mut client, &mut plaintext)
        .await
        .unwrap();
    assert_eq!(&plaintext, b"server to client");
}

#[tokio::test]
async fn core_morph_preserves_tls_record_headers_and_partial_writes() {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let keys = MorphKeys::derive(b"0123456789abcdef0123456789abcdef")
        .unwrap()
        .with(MorphCipher::ChaCha, MorphGrade::Core);
    let nonce = hex("000102030405060708090a0b");
    let mut prelude = [0; 64];
    keys.encode_prelude(
        &mut prelude,
        &nonce,
        AuthenticatedPrelude {
            identity: 9,
            counter: 2,
        },
    )
    .unwrap();
    let mut client = MorphTcpStream::connect_with_bootstrap(
        ShortWrite(Duplex(client_io)),
        keys.clone(),
        prelude,
        nonce,
    )
    .await
    .unwrap();
    let (mut server, _) = MorphTcpStream::accept_bootstrap(Duplex(server_io), Some(keys))
        .await
        .unwrap();
    let record = [23, 3, 3, 0, 4, 1, 2, 3, 4, 23, 3, 3, 0, 1, 5];
    tokio::io::AsyncWriteExt::write_all(&mut client, &record)
        .await
        .unwrap();
    let mut plaintext = [0; 15];
    tokio::io::AsyncReadExt::read_exact(&mut server, &mut plaintext)
        .await
        .unwrap();
    assert_eq!(plaintext, record);
    tokio::io::AsyncWriteExt::write_all(&mut server, &record)
        .await
        .unwrap();
    tokio::io::AsyncReadExt::read_exact(&mut client, &mut plaintext)
        .await
        .unwrap();
    assert_eq!(plaintext, record);
}

#[tokio::test]
async fn morph_tcp_owned_split_keeps_core_and_full_full_duplex() {
    for grade in [MorphGrade::Core, MorphGrade::Full] {
        let (client_io, server_io) = independent_duplex(4096);
        let keys = MorphKeys::derive(b"0123456789abcdef0123456789abcdef")
            .unwrap()
            .with(MorphCipher::ChaCha, grade);
        let nonce = hex("000102030405060708090a0b");
        let mut prelude = [0; 64];
        keys.encode_prelude(
            &mut prelude,
            &nonce,
            AuthenticatedPrelude {
                identity: 11,
                counter: 3,
            },
        )
        .unwrap();
        let client =
            MorphTcpStream::connect_with_bootstrap(client_io, keys.clone(), prelude, nonce)
                .await
                .unwrap();
        let (server, _) = MorphTcpStream::accept_bootstrap(server_io, Some(keys))
            .await
            .unwrap();
        let (mut client_read, mut client_write) = Box::new(client).into_split();
        let (mut server_read, mut server_write) = Box::new(server).into_split();
        let upload = vec![0x5a; 32 * 1024];
        let download = vec![0xa5; 32 * 1024];
        let expected_upload = upload.clone();
        let expected_download = download.clone();
        tokio::time::timeout(Duration::from_secs(2), async {
            let send_upload = async {
                let writing = async {
                    client_write.write_all(&upload).await.unwrap();
                    client_write.shutdown().await.unwrap();
                };
                let reading = async {
                    let mut received = Vec::new();
                    server_read.read_to_end(&mut received).await.unwrap();
                    received
                };
                let ((), received) = tokio::join!(writing, reading);
                received
            };
            let send_download = async {
                let writing = async {
                    server_write.write_all(&download).await.unwrap();
                    server_write.shutdown().await.unwrap();
                };
                let reading = async {
                    let mut received = Vec::new();
                    client_read.read_to_end(&mut received).await.unwrap();
                    received
                };
                let ((), received) = tokio::join!(writing, reading);
                received
            };
            let (received_upload, received_download) = tokio::join!(send_upload, send_download);
            assert_eq!(received_upload, expected_upload);
            assert_eq!(received_download, expected_download);
        })
        .await
        .unwrap_or_else(|_| panic!("{grade:?} split deadlocked"));
    }
}

#[tokio::test]
async fn udp_over_stream_packet_header_is_big_endian_and_flushed() {
    let (writer_io, mut reader) = tokio::io::duplex(64);
    let mut writer = writer_io;
    write_udp_packet(&mut writer, b"abc").await.unwrap();
    let mut frame = [0; 5];
    tokio::io::AsyncReadExt::read_exact(&mut reader, &mut frame)
        .await
        .unwrap();
    assert_eq!(&frame, &[0, 3, b'a', b'b', b'c']);
}
