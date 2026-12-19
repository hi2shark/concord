use std::fmt;
use std::io::{self, IoSliceMut};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use concord_common::sync::lock;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use super::{
    CHACHA_STREAM_LIMIT, MORPH_UDP_OVERHEAD, MorphCipher, MorphGrade, MorphKeyBytes, MorphKeys,
    NONCE_LEN, PreludePolicy, UDP_PRELUDE_LEN, random_bytes,
};
#[cfg(feature = "server")]
const QUINN_DEFAULT_MTU_UPPER_BOUND: u16 = 1452;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpRole {
    Client,
    Server,
}

pub fn wrap_morph_udp_socket(
    inner: Arc<dyn AsyncUdpSocket>,
    keys: Option<MorphKeys>,
    role: UdpRole,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let Some(keys) = keys else { return Ok(inner) };
    let (c2s, s2c) = keys.udp_keys();
    let (tx_key, rx_key) = match role {
        UdpRole::Client => (c2s, s2c),
        UdpRole::Server => (s2c, c2s),
    };
    Ok(Arc::new(MorphUdpSocket {
        inner,
        cipher: keys.cipher,
        grade: keys.grade,
        tx_key,
        rx_key,
        role,
        send: Mutex::new(UdpSendState::new(role)?),
        receive: Mutex::new(UdpReceiveState {
            receive: std::array::from_fn(|_| Vec::new()),
        }),
    }))
}

pub fn morph_endpoint_config(enabled: bool) -> io::Result<quinn::EndpointConfig> {
    let mut config = quinn::EndpointConfig::default();
    if enabled {
        let maximum = config
            .get_max_udp_payload_size()
            .checked_sub(MORPH_UDP_OVERHEAD as u64)
            .ok_or_else(|| io::Error::other("Quinn UDP payload limit below Morph overhead"))?;
        let maximum = u16::try_from(maximum).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Morph UDP payload limit exceeds u16",
            )
        })?;
        config
            .max_udp_payload_size(maximum)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    }
    Ok(config)
}

#[cfg(feature = "server")]
pub fn configure_morph_mtu(transport: &mut quinn::TransportConfig, enabled: bool) {
    if enabled {
        let mut discovery = quinn::MtuDiscoveryConfig::default();
        discovery.upper_bound(QUINN_DEFAULT_MTU_UPPER_BOUND - MORPH_UDP_OVERHEAD as u16);
        transport.mtu_discovery_config(Some(discovery));
    }
}

#[cfg(test)]
pub fn quic_datagram_payload_limit(limit: u64) -> Option<u64> {
    limit.checked_sub(MORPH_UDP_OVERHEAD as u64)
}
#[cfg(test)]
pub fn can_fit_morph_datagram(plain_len: usize, max_datagram_size: usize) -> bool {
    plain_len
        .checked_add(MORPH_UDP_OVERHEAD)
        .is_some_and(|wire| wire <= max_datagram_size)
}

struct UdpSendState {
    send: Vec<u8>,
    prelude: Option<[u8; UDP_PRELUDE_LEN]>,
    nonce_generator: UdpNonceGenerator,
}

impl UdpSendState {
    fn new(role: UdpRole) -> io::Result<Self> {
        Ok(Self {
            send: Vec::new(),
            prelude: (role == UdpRole::Client)
                .then(|| PreludePolicy::Fade.generate_udp())
                .transpose()?,
            nonce_generator: UdpNonceGenerator::new()?,
        })
    }
}

struct UdpReceiveState {
    receive: [Vec<u8>; quinn::udp::BATCH_SIZE],
}

pub struct UdpNonceGenerator {
    cipher: ChaCha20,
    generated: u64,
}

impl UdpNonceGenerator {
    pub fn new() -> io::Result<Self> {
        Self::from_seed(random_bytes::<32>()?)
    }

    pub fn from_seed(seed: [u8; 32]) -> io::Result<Self> {
        Ok(Self {
            cipher: ChaCha20::new((&seed).into(), (&[0u8; NONCE_LEN]).into()),
            generated: 0,
        })
    }

    pub fn generate(&mut self, nonce: &mut [u8; NONCE_LEN]) -> io::Result<()> {
        self.generate_with_reseed(nonce, random_bytes)
    }

    pub fn generate_with_reseed(
        &mut self,
        nonce: &mut [u8; NONCE_LEN],
        reseed: impl FnOnce() -> io::Result<[u8; 32]>,
    ) -> io::Result<()> {
        if CHACHA_STREAM_LIMIT.saturating_sub(self.generated) < NONCE_LEN as u64 {
            *self = Self::from_seed(reseed()?)?;
        }
        nonce.fill(0);
        self.cipher
            .try_apply_keystream(nonce)
            .map_err(|_| io::Error::other("Morph UDP nonce generator exhausted"))?;
        self.generated += NONCE_LEN as u64;
        Ok(())
    }
}

struct MorphUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    cipher: MorphCipher,
    grade: MorphGrade,
    tx_key: MorphKeyBytes,
    rx_key: MorphKeyBytes,
    role: UdpRole,
    send: Mutex<UdpSendState>,
    receive: Mutex<UdpReceiveState>,
}

impl fmt::Debug for MorphUdpSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MorphUdpSocket")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for MorphUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let plain_stride = transmit.segment_size.unwrap_or(transmit.contents.len());
        if plain_stride == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty UDP datagram",
            ));
        }
        let segments = transmit.contents.len().div_ceil(plain_stride);
        let wire_len = transmit
            .contents
            .len()
            .checked_add(
                segments
                    .checked_mul(NONCE_LEN)
                    .ok_or_else(|| io::Error::other("Morph UDP datagram length overflow"))?,
            )
            .ok_or_else(|| io::Error::other("Morph UDP datagram length overflow"))?;
        let mut state = lock(&self.send);
        if let Some(prelude) = &state.prelude {
            self.inner.try_send(&Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: prelude,
                segment_size: None,
                src_ip: transmit.src_ip,
            })?;
            state.prelude = None;
        }
        let UdpSendState {
            send,
            nonce_generator,
            ..
        } = &mut *state;
        if send.len() < wire_len {
            send.resize(wire_len, 0);
        }
        let mut wire_offset = 0usize;
        for plain in transmit.contents.chunks(plain_stride) {
            let wire_end = wire_offset + NONCE_LEN + plain.len();
            let (nonce, payload) = send
                .get_mut(wire_offset..wire_end)
                .and_then(|part| part.split_at_mut_checked(NONCE_LEN))
                .ok_or_else(|| io::Error::other("Morph UDP send buffer"))?;
            let nonce: &mut [u8; NONCE_LEN] = nonce
                .try_into()
                .map_err(|_| io::Error::other("Morph UDP nonce"))?;
            nonce_generator.generate(nonce)?;
            self.cipher
                .apply_datagram(self.grade, false, &self.tx_key, nonce, plain, payload)?;
            wire_offset = wire_end;
        }
        let wire_stride = transmit
            .segment_size
            .map(|size| {
                size.checked_add(NONCE_LEN)
                    .ok_or_else(|| io::Error::other("Morph UDP segment length overflow"))
            })
            .transpose()?;
        self.inner.try_send(&Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: send
                .get(..wire_len)
                .ok_or_else(|| io::Error::other("Morph UDP send buffer"))?,
            segment_size: wire_stride,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let receive_count = bufs.len().min(meta.len()).min(quinn::udp::BATCH_SIZE);
            if receive_count == 0 {
                return Poll::Ready(Ok(0));
            }
            let max_segments = self.inner.max_receive_segments().max(1);
            let mut state = lock(&self.receive);
            let Some(nonce_overhead) = NONCE_LEN.checked_mul(max_segments) else {
                return Poll::Ready(Err(io::Error::other(
                    "Morph UDP receive buffer length overflow",
                )));
            };
            let mut wire_lengths = [0usize; quinn::udp::BATCH_SIZE];
            for index in 0..receive_count {
                let Some(wire_len) = bufs
                    .get(index)
                    .and_then(|buf| buf.len().checked_add(nonce_overhead))
                else {
                    return Poll::Ready(Err(io::Error::other(
                        "Morph UDP receive buffer length overflow",
                    )));
                };
                if let Some(length) = wire_lengths.get_mut(index) {
                    *length = wire_len;
                }
                if let Some(storage) = state.receive.get_mut(index)
                    && storage.len() < wire_len
                {
                    storage.resize(wire_len, 0);
                }
            }
            let receive = state.receive.each_mut();
            let mut index = 0usize;
            let mut wire_bufs = receive.map(|value| {
                let wire_len = wire_lengths.get(index).copied().unwrap_or(0);
                index += 1;
                IoSliceMut::new(value.get_mut(..wire_len).unwrap_or_default())
            });
            let received = match self.inner.poll_recv(
                cx,
                wire_bufs.get_mut(..receive_count).unwrap_or_default(),
                meta.get_mut(..receive_count).unwrap_or_default(),
            ) {
                Poll::Ready(Ok(received)) => received.min(receive_count),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            let mut output = 0usize;
            let decoder = DatagramDecoder::new(self.cipher, self.grade, self.rx_key, self.role);
            for index in 0..received {
                let Some(wire_meta) = meta.get(index).copied() else {
                    continue;
                };
                let Some(storage) = state.receive.get(index) else {
                    continue;
                };
                let Some(target) = bufs.get_mut(output) else {
                    continue;
                };
                let Some(len) = decode_received(
                    decoder,
                    storage,
                    wire_meta,
                    wire_lengths.get(index).copied().unwrap_or(0),
                    target,
                ) else {
                    continue;
                };
                if let Some(out_meta) = meta.get_mut(output) {
                    *out_meta = RecvMeta {
                        len,
                        stride: (wire_meta.stride - NONCE_LEN).min(len),
                        ..wire_meta
                    };
                }
                output += 1;
            }
            if output != 0 {
                return Poll::Ready(Ok(output));
            } else {
                continue;
            }
        }
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DatagramDecoder {
    cipher: MorphCipher,
    grade: MorphGrade,
    key: MorphKeyBytes,
    role: UdpRole,
}

impl DatagramDecoder {
    pub(crate) fn new(
        cipher: MorphCipher,
        grade: MorphGrade,
        key: MorphKeyBytes,
        role: UdpRole,
    ) -> Self {
        Self {
            cipher,
            grade,
            key,
            role,
        }
    }
}

pub(crate) fn decode_received(
    decoder: DatagramDecoder,
    storage: &[u8],
    wire_meta: RecvMeta,
    wire_capacity: usize,
    target: &mut IoSliceMut<'_>,
) -> Option<usize> {
    let DatagramDecoder {
        cipher,
        grade,
        key,
        role,
    } = decoder;
    if wire_meta.len == 0
        || wire_meta.len > wire_capacity
        || wire_meta.stride <= NONCE_LEN
        || wire_meta.stride > wire_meta.len
    {
        return None;
    }
    let tail_len = wire_meta.len % wire_meta.stride;
    let wire_len = if tail_len <= NONCE_LEN {
        wire_meta.len - tail_len
    } else {
        wire_meta.len
    };
    let segment_count = wire_len.div_ceil(wire_meta.stride);
    let nonce_bytes = segment_count.checked_mul(NONCE_LEN)?;
    let expected_len = wire_len.checked_sub(nonce_bytes)?;
    if expected_len == 0 || expected_len > target.len() {
        return None;
    }
    let mut decoded_len = 0usize;
    for wire in storage.get(..wire_len)?.chunks(wire_meta.stride) {
        let (nonce, encrypted) = wire.split_at_checked(NONCE_LEN)?;
        let nonce: &[u8; NONCE_LEN] = nonce.try_into().ok()?;
        let end = decoded_len + encrypted.len();
        cipher
            .apply_datagram(
                grade,
                true,
                &key,
                nonce,
                encrypted,
                target.get_mut(decoded_len..end)?,
            )
            .ok()?;
        let plain = target.get(decoded_len..end)?;
        if role == UdpRole::Server && !supported_quic_packet(plain) {
            continue;
        }
        decoded_len = end;
    }
    if decoded_len == 0 {
        None
    } else {
        Some(decoded_len)
    }
}

fn supported_quic_packet(packet: &[u8]) -> bool {
    match packet.first() {
        Some(first) if first & 0x80 == 0 => true,
        Some(_) => packet.get(1..5).is_some_and(|version| {
            let bytes: [u8; 4] = match version.try_into() {
                Ok(bytes) => bytes,
                Err(_) => return false,
            };
            quinn_proto::DEFAULT_SUPPORTED_VERSIONS.contains(&u32::from_be_bytes(bytes))
        }),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use super::*;

    #[derive(Debug)]
    struct ScriptedSocket {
        batches: Mutex<VecDeque<Vec<Vec<u8>>>>,
        calls: AtomicUsize,
    }

    impl ScriptedSocket {
        fn new(batches: Vec<Vec<Vec<u8>>>) -> Arc<Self> {
            Arc::new(Self {
                batches: Mutex::new(batches.into()),
                calls: AtomicUsize::new(0),
            })
        }
    }

    impl AsyncUdpSocket for ScriptedSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(Poller)
        }

        fn try_send(&self, _transmit: &Transmit<'_>) -> io::Result<()> {
            Ok(())
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let Some(batch) = lock(&self.batches).pop_front() else {
                return Poll::Pending;
            };
            let count = batch.len();
            for (index, packet) in batch.into_iter().enumerate() {
                let Some(buf) = bufs.get_mut(index) else {
                    break;
                };
                let len = packet.len().min(buf.len());
                buf.get_mut(..len).unwrap().copy_from_slice(&packet[..len]);
                if let Some(meta) = meta.get_mut(index) {
                    *meta = RecvMeta {
                        addr: "127.0.0.1:1".parse::<SocketAddr>().unwrap(),
                        ecn: None,
                        dst_ip: None,
                        len,
                        stride: len,
                    };
                }
            }
            Poll::Ready(Ok(count.min(bufs.len())))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:1".parse().unwrap())
        }
    }

    #[derive(Debug)]
    struct Poller;

    impl UdpPoller for Poller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Default)]
    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn filtered_batch_repolls_without_waking_itself() {
        let keys = MorphKeys::derive(b"0123456789abcdef0123456789abcdef")
            .unwrap()
            .with(MorphCipher::Aes, MorphGrade::Full);
        let nonce = [7; NONCE_LEN];
        let mut encrypted = [0; 60];
        MorphCipher::Aes
            .apply_datagram(
                MorphGrade::Full,
                false,
                &keys.udp_s2c,
                &nonce,
                &[0x40; 60],
                &mut encrypted,
            )
            .unwrap();
        let mut wire = nonce.to_vec();
        wire.extend_from_slice(&encrypted);
        let inner = ScriptedSocket::new(vec![vec![vec![0; UDP_PRELUDE_LEN]], vec![wire]]);
        let socket = wrap_morph_udp_socket(inner.clone(), Some(keys), UdpRole::Client).unwrap();
        let count = Arc::new(Count::default());
        let waker = std::task::Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let mut output = [0; 128];
        let mut meta = [RecvMeta {
            addr: "127.0.0.1:1".parse().unwrap(),
            ecn: None,
            dst_ip: None,
            len: 0,
            stride: 0,
        }];
        {
            let mut bufs = [IoSliceMut::new(&mut output)];
            assert!(matches!(
                socket.poll_recv(&mut cx, &mut bufs, &mut meta),
                Poll::Ready(Ok(1))
            ));
        }
        assert_eq!(meta[0].len, 60);
        assert_eq!(meta[0].stride, 60);
        assert!(output[..60].iter().all(|byte| *byte == 0x40));
        assert_eq!(inner.calls.load(Ordering::Relaxed), 2);
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
        let mut bufs = [IoSliceMut::new(&mut output)];
        assert!(socket.poll_recv(&mut cx, &mut bufs, &mut meta).is_pending());
    }
}
