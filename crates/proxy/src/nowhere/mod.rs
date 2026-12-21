pub(crate) mod datagram;
pub(crate) mod morph;
pub(crate) mod protocol;
mod quic_conn;
pub(crate) mod reassembly;
pub(crate) mod udp_session;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession, Stream,
};
use concord_config::proxy::{
    NowhereMorphCipher, NowhereMorphGrade, NowhereNet, NowhereOpts, NowhereUdpMode, ProxyDef,
};
use concord_quic::{DEFAULT_CWND, ObfsSpec, Transport};
use concord_tls::{TlsConnector, TlsOptions};
use tokio::io::AsyncWriteExt;

use crate::ctx::{BuildCtx, BuildError};
use crate::node::Egress;
use crate::quic::{LinkTransport, QuicLink, quic_crypto};

use self::datagram::UDP_PACKET_MAX;
use self::protocol::{
    AuthTransport, ConnectionRole, Credentials, FlowRequest, SetupResult, Target,
    encode_flow_request_into, encode_target_into, read_setup_result,
};
use self::quic_conn::Live;
use self::udp_session::QuicUdp;

pub(crate) const QUIC_KEEP_ALIVE: Duration = Duration::from_secs(15);
pub(crate) const QUIC_IDLE: Duration = Duration::from_secs(120);
pub(crate) const STREAM_WINDOW: u64 = 4 * 1024 * 1024;
pub(crate) const INITIAL_CONN_WINDOW: u64 = 64 * 1024;
pub(crate) const CONN_WINDOW: u64 = 32 * 1024 * 1024;
pub(crate) const SEND_WINDOW: u64 = 32 * 1024 * 1024;
pub(crate) const UDP_QUEUE: usize = 64;
pub(crate) const DATAGRAM_FRAME: u64 = 65_527;
pub(crate) const DATAGRAM_BUFFER: usize = 4 * 1024 * 1024;
pub(crate) const FLOW_SETUP_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const DRAIN_HEADROOM: u32 = 1024;
const MTU_UPPER_BOUND: u16 = 1452;
type SocketWrap = Arc<
    dyn Fn(Arc<dyn quinn::AsyncUdpSocket>) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>>
        + Send
        + Sync,
>;

pub(crate) struct Shared {
    pub(crate) opts: NowhereOpts,
    pub(crate) egress: Egress,
    pub(crate) connector: TlsConnector,
    pub(crate) link: QuicLink,
    pub(crate) credentials: Credentials,
    pub(crate) morph: Option<morph::MorphKeys>,
    pub(crate) prelude: Arc<morph::ClientPrelude>,
    pub(crate) timeout: Duration,
}

pub(crate) struct Nowhere {
    info: OutboundInfo,
    shared: Arc<Shared>,
    quic: tokio::sync::Mutex<Option<Arc<Live>>>,
}

impl Nowhere {
    async fn open_tls(&self, cx: &DialCx<'_>, request: FlowRequest<'_>) -> io::Result<TlsFlow> {
        let result =
            tokio::time::timeout_at(flow_deadline(cx), self.open_tls_inner(cx, request)).await;
        result.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    async fn open_tls_inner(
        &self,
        cx: &DialCx<'_>,
        request: FlowRequest<'_>,
    ) -> io::Result<TlsFlow> {
        let server = Address::new(&self.shared.opts.server, self.shared.opts.port);
        let limit = setup_limit(self.shared.timeout, cx);
        let raw = tokio::time::timeout(limit, self.shared.egress.dial(cx, &server))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        let prelude = self.shared.prelude.clone();
        let sni = if self.shared.opts.sni.is_empty() {
            self.shared.opts.server.as_str()
        } else {
            self.shared.opts.sni.as_str()
        };
        let connector = &self.shared.connector;
        let (stream, exporter) = tokio::time::timeout(limit, async {
            let raw =
                morph::MorphTcpStream::connect(raw, self.shared.morph.clone(), &prelude).await?;
            connector.connect_with_exporter(Box::new(raw), sni).await
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        let auth = self.shared.credentials.auth_frame(
            ConnectionRole::Vector,
            AuthTransport::TlsTcp,
            &exporter,
        )?;
        let mut start = Vec::with_capacity(protocol::TARGET_MAX_ENCODED_LEN + 17);
        start.extend_from_slice(&auth);
        let offset = start.len();
        start.resize(offset + protocol::TARGET_MAX_ENCODED_LEN + 1, 0);
        let used = encode_flow_request_into(request, start.get_mut(offset..).unwrap_or_default())
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        start.truncate(offset + used);
        let (mut read, mut write) = Box::new(stream).into_split();
        write.write_all(&start).await?;
        write.flush().await?;
        check_ready(&mut read).await?;
        Ok(TlsFlow { read, write })
    }

    async fn open_quic(
        &self,
        cx: &DialCx<'_>,
        request: FlowRequest<'_>,
    ) -> io::Result<quic_conn::QuicFlow> {
        let result =
            tokio::time::timeout_at(flow_deadline(cx), self.open_quic_inner(cx, request)).await;
        result.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }
}

impl Nowhere {
    async fn open_quic_inner(
        &self,
        cx: &DialCx<'_>,
        request: FlowRequest<'_>,
    ) -> io::Result<quic_conn::QuicFlow> {
        for retried in [false, true] {
            let mut current = self.quic.lock().await;
            let Some(live) = current.as_ref().filter(|live| live.available()).cloned() else {
                drop(current.take());
                let live = match Live::establish(self.shared.as_ref(), cx).await {
                    Ok(live) => live,
                    Err(error) => return Err(error),
                };
                let flow =
                    quic_conn::open_flow(live.clone(), self.shared.as_ref(), cx, request, true)
                        .await?;
                *current = Some(live);
                return Ok(flow);
            };
            drop(current);
            match quic_conn::open_flow(live.clone(), self.shared.as_ref(), cx, request, false).await
            {
                Ok(flow) => return Ok(flow),
                Err(quic_conn::FlowOpenError::OpenBi(_)) if !retried && !live.alive() => {
                    let mut current = self.quic.lock().await;
                    if current
                        .as_ref()
                        .is_some_and(|installed| Arc::ptr_eq(installed, &live))
                    {
                        *current = None;
                    }
                    drop(current);
                    live.close();
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(io::Error::from(io::ErrorKind::NotConnected))
    }
}

pub(crate) struct TlsFlow {
    read: concord_common::BoxRead,
    write: concord_common::BoxWrite,
}

async fn check_ready(reader: &mut concord_common::BoxRead) -> io::Result<()> {
    match read_setup_result(reader).await? {
        SetupResult::Ready => Ok(()),
        SetupResult::InvalidRequest => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "nowhere portal rejected the request",
        )),
        SetupResult::FlowLimit => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "nowhere portal flow limit reached",
        )),
        SetupResult::DialFailed => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "nowhere portal could not dial the target",
        )),
        SetupResult::InternalError => Err(io::Error::other("nowhere portal internal error")),
    }
}

fn flow_deadline(cx: &DialCx<'_>) -> tokio::time::Instant {
    let deadline = tokio::time::Instant::now() + FLOW_SETUP_TIMEOUT;
    cx.deadline.map_or(deadline, |limit| deadline.min(limit))
}

pub(crate) fn setup_limit(timeout: Duration, cx: &DialCx<'_>) -> Duration {
    cx.remaining().map_or(timeout, |left| left.min(timeout))
}

fn target_of(address: &Address) -> io::Result<Target> {
    match address {
        Address::Socket(address) => {
            Target::ip(*address).map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
        }
        Address::Domain(host, port) => Target::domain(host.clone(), *port)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err)),
    }
}

fn address_of(target: &Target) -> Address {
    match target {
        Target::Ip(address) => Address::Socket(*address),
        Target::Domain { host, port } => Address::Domain(host.clone().into(), *port),
    }
}

fn append_target(out: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    let offset = out.len();
    out.resize(offset + protocol::TARGET_MAX_ENCODED_LEN, 0);
    let used = encode_target_into(target, out.get_mut(offset..).unwrap_or_default())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    out.truncate(offset + used);
    Ok(())
}

fn append_socket_packet(out: &mut Vec<u8>, target: &Target, payload: &[u8]) -> io::Result<()> {
    if payload.len() > UDP_PACKET_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "datagram too large",
        ));
    }
    append_target(out, target)?;
    if out.len().saturating_add(payload.len()) > UDP_PACKET_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "datagram too large",
        ));
    }
    out.extend_from_slice(payload);
    Ok(())
}

#[async_trait]
impl Outbound for Nowhere {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.shared.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let target = target_of(dst)?;
        match self.shared.opts.net {
            NowhereNet::Tcp => {
                let flow = self.open_tls(cx, FlowRequest::Tcp(&target)).await?;
                Ok(Box::new(TlsTcpStream {
                    read: flow.read,
                    write: flow.write,
                }))
            }
            NowhereNet::Udp => {
                let flow = self.open_quic(cx, FlowRequest::Tcp(&target)).await?;
                Ok(Box::new(quic_conn::QuicTcpStream::new(
                    flow.send, flow.recv, flow.live,
                )))
            }
        }
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if self.shared.opts.net == NowhereNet::Tcp {
            let request = match self.shared.opts.udp_mode {
                NowhereUdpMode::Socket => FlowRequest::UdpSocket,
                NowhereUdpMode::Target => FlowRequest::UdpTarget(&target_of(hint)?),
            };
            let flow = self.open_tls(cx, request).await?;
            return udp_session::tls(
                flow,
                self.shared.opts.udp_mode,
                hint,
                &self.shared.link.tasks,
            );
        }
        let request = match self.shared.opts.udp_mode {
            NowhereUdpMode::Socket => FlowRequest::UdpSocket,
            NowhereUdpMode::Target => FlowRequest::UdpTarget(&target_of(hint)?),
        };
        let flow = self.open_quic(cx, request).await?;
        let udp = flow
            .udp
            .ok_or_else(|| io::Error::other("nowhere UDP route missing"))?;
        Ok(Arc::new(QuicUdp::new(
            flow.live,
            udp,
            flow.incoming,
            flow.send,
            flow.recv,
            self.shared.opts.udp_mode,
            hint,
        )?))
    }

    fn multi_destination_udp(&self) -> bool {
        self.shared.opts.udp_mode == NowhereUdpMode::Socket
    }

    fn reset_sessions(&self) {
        if let Some(live) = self.quic.try_lock().ok().and_then(|mut q| q.take()) {
            live.close();
        }
    }
}

pub(crate) struct TlsTcpStream {
    read: concord_common::BoxRead,
    write: concord_common::BoxWrite,
}

impl tokio::io::AsyncRead for TlsTcpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for TlsTcpStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

impl concord_common::Stream for TlsTcpStream {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (concord_common::BoxRead, concord_common::BoxWrite) {
        (self.read, self.write)
    }
}

fn tls_options(opts: &NowhereOpts, ctx: &BuildCtx) -> TlsOptions {
    let pinned = !opts.pin.is_empty();
    TlsOptions {
        server_name: Some(if opts.sni.is_empty() {
            opts.server.clone()
        } else {
            opts.sni.clone()
        }),
        alpn: vec!["nw3".to_string()],
        tasks: Some(ctx.tasks.clone()),
        skip_cert_verify: opts.skip_cert_verify,
        fingerprint: pinned.then(|| opts.pin.clone()),
        leaf_pin_only: pinned,
        ..TlsOptions::default()
    }
}

fn transport(
    opts: &NowhereOpts,
    limit: Option<concord_common::QuicWindowLimit>,
) -> Arc<quinn::TransportConfig> {
    let mut value = Transport {
        stream_window: STREAM_WINDOW,
        conn_window: INITIAL_CONN_WINDOW,
        send_window: Some(SEND_WINDOW),
        peer_bounded_send: false,
        idle: QUIC_IDLE,
        keep_alive: Some(QUIC_KEEP_ALIVE),
        datagram_frame: DATAGRAM_FRAME,
        streams: Some(1),
        mtu_discovery: true,
        initial_mtu: None,
        mtu_discovery_upper_bound: None,
        congestion: crate::tuic::controller(
            &opts.congestion_controller,
            "",
            if opts.cwnd == 0 {
                DEFAULT_CWND as u32
            } else {
                opts.cwnd
            },
        ),
        limit,
    };
    if opts.morph {
        value.mtu_discovery_upper_bound = Some(MTU_UPPER_BOUND - 12);
    }
    let mut built = value.build();
    if let Some(config) = Arc::get_mut(&mut built) {
        config
            .datagram_receive_buffer_size(Some(DATAGRAM_BUFFER))
            .datagram_send_buffer_size(DATAGRAM_BUFFER)
            .max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    }
    built
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &NowhereOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let shared = Arc::new(build_shared(def, opts, ctx)?);
    let info = shared
        .egress
        .info(OutboundKind::Nowhere, &opts.server, opts.port, true);
    Ok(Arc::new(Nowhere {
        info,
        shared,
        quic: tokio::sync::Mutex::new(None),
    }))
}

fn build_shared(def: &ProxyDef, opts: &NowhereOpts, ctx: &BuildCtx) -> Result<Shared, BuildError> {
    let options = tls_options(opts, ctx);
    let credentials = Credentials::from_shared_key(opts.password.as_bytes())
        .map_err(|err| BuildError::invalid(err.to_string()))?;
    let morph = if opts.morph {
        Some(
            morph::MorphKeys::derive(opts.password.as_bytes())
                .map_err(|err| BuildError::invalid(err.to_string()))?
                .with(morph_cipher(opts), morph_grade(opts)),
        )
    } else {
        None
    };
    let connector = TlsConnector::tls13_only(options, ctx.trust.clone())?;
    let crypto = quic_crypto(&tls_options(opts, ctx), ctx.trust.clone(), &["nw3"])?;
    let socket_wrap: Option<SocketWrap> = morph.clone().map(|keys| {
        let wrap: SocketWrap = Arc::new(move |socket| {
            morph::wrap_morph_udp_socket(socket, Some(keys.clone()), morph::UdpRole::Client)
        });
        wrap
    });
    let link = QuicLink {
        egress: Egress::new(&def.name, &def.common),
        server: Address::new(&opts.server, opts.port),
        server_name: Some(if opts.sni.is_empty() {
            opts.server.clone()
        } else {
            opts.sni.clone()
        }),
        crypto,
        transport: LinkTransport::Fixed(transport(opts, ctx.quic_windows)),
        obfs: ObfsSpec::None,
        hop: None,
        socket_wrap,
        tasks: ctx.tasks.clone(),
    };
    let timeout = protocol::derive_handshake_timeout(opts.password.as_bytes())
        .map_err(|err| BuildError::invalid(err.to_string()))?;
    Ok(Shared {
        opts: opts.clone(),
        egress: Egress::new(&def.name, &def.common),
        connector,
        link,
        credentials,
        morph,
        prelude: Arc::new(morph::ClientPrelude::default()),
        timeout,
    })
}

fn morph_cipher(opts: &NowhereOpts) -> morph::MorphCipher {
    match opts.cipher {
        NowhereMorphCipher::Aes => morph::MorphCipher::Aes,
        NowhereMorphCipher::Chacha => morph::MorphCipher::ChaCha,
    }
}

fn morph_grade(opts: &NowhereOpts) -> morph::MorphGrade {
    match opts.grade {
        NowhereMorphGrade::Core => morph::MorphGrade::Core,
        NowhereMorphGrade::Full => morph::MorphGrade::Full,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "the tests talk to a loopback endpoint directly"
)]
mod quic_tests {
    use std::time::Duration;

    use concord_common::Initiator;
    use concord_config::proxy::ProxyKind;

    use super::protocol::{FlowKind, read_target};
    use super::*;
    use crate::testing::{Tracked, quic_server, settled};

    fn nowhere_at(port: u16, tracked: &Tracked) -> Nowhere {
        let opts = NowhereOpts {
            server: "127.0.0.1".to_string(),
            port,
            password: "0123456789abcdef0123456789abcdef".to_string(),
            morph: false,
            skip_cert_verify: true,
            ..NowhereOpts::default()
        };
        let def = ProxyDef {
            name: "nowhere".to_string(),
            common: Default::default(),
            kind: ProxyKind::Nowhere(Box::new(opts.clone())),
            smux: None,
            ignored: Vec::new(),
        };
        let mut shared = build_shared(&def, &opts, &tracked.ctx()).unwrap();
        shared.timeout = Duration::from_millis(250);
        let shared = Arc::new(shared);
        Nowhere {
            info: shared
                .egress
                .info(OutboundKind::Nowhere, &opts.server, port, true),
            shared,
            quic: tokio::sync::Mutex::new(None),
        }
    }

    #[tokio::test]
    async fn a_blocked_reused_flow_setup_does_not_hold_the_cached_connection_lock() {
        let (server, port) = quic_server(b"nw3", |socket| socket);
        let (entered, release) = (
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
        );
        let peer_entered = entered.clone();
        let peer_release = release.clone();
        let peer = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut held = None;
            for index in 0..3 {
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                if index == 0 {
                    let mut auth = [0; protocol::AUTH_FRAME_LEN];
                    recv.read_exact(&mut auth).await.unwrap();
                    assert!(auth.iter().any(|byte| *byte != 0));
                }
                let mut kind = [0];
                recv.read_exact(&mut kind).await.unwrap();
                assert_eq!(kind[0], FlowKind::Tcp as u8);
                let target = read_target(&mut recv).await.unwrap();
                assert_eq!(target, Target::domain("example.com", 443).unwrap());
                if index == 1 {
                    peer_entered.notify_one();
                    let peer_release = peer_release.clone();
                    held = Some(tokio::spawn(async move {
                        peer_release.notified().await;
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        send.write_all(&[SetupResult::Ready as u8]).await.unwrap();
                        send.finish().unwrap();
                    }));
                    continue;
                }
                send.write_all(&[SetupResult::Ready as u8]).await.unwrap();
                send.finish().unwrap();
            }
            if let Some(held) = held {
                held.await.unwrap();
            }
        });

        let tracked = Tracked::new();
        let nowhere = nowhere_at(port, &tracked);
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let target = target_of(&Address::new("example.com", 443)).unwrap();

        let prime = nowhere
            .open_quic(&cx, FlowRequest::Tcp(&target))
            .await
            .unwrap();
        let (blocked, concurrent) = {
            let blocked_setup = nowhere.open_quic(&cx, FlowRequest::Tcp(&target));
            tokio::pin!(blocked_setup);
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::select! {
                    _ = &mut blocked_setup => {
                        panic!("the blocked flow completed before its setup was released")
                    }
                    _ = entered.notified() => {}
                }
            })
            .await
            .unwrap();
            let concurrent = tokio::time::timeout(
                Duration::from_secs(2),
                nowhere.open_quic(&cx, FlowRequest::Tcp(&target)),
            )
            .await
            .expect("the concurrent flow waited for the cached connection mutex");
            release.notify_one();
            let blocked = blocked_setup.as_mut().await;
            (blocked, concurrent)
        };
        let concurrent = concurrent.unwrap();
        let blocked = blocked.unwrap();
        assert!(Arc::ptr_eq(&prime.live, &blocked.live));
        assert!(Arc::ptr_eq(&prime.live, &concurrent.live));
        drop(prime);
        drop(blocked);
        drop(concurrent);
        settled(peer).await;
        drop(nowhere);
        tracked.stop();
        assert!(tracked.ended_within(Duration::from_secs(5)).await);
    }

    #[tokio::test]
    async fn a_setup_failure_after_the_request_does_not_retry() {
        let (server, port) = quic_server(b"nw3", |socket| socket);
        let peer = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            for first in [true, false] {
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                if first {
                    let mut auth = [0; protocol::AUTH_FRAME_LEN];
                    recv.read_exact(&mut auth).await.unwrap();
                }
                let mut kind = [0];
                recv.read_exact(&mut kind).await.unwrap();
                assert_eq!(kind[0], FlowKind::Tcp as u8);
                assert_eq!(
                    read_target(&mut recv).await.unwrap(),
                    Target::domain("example.com", 443).unwrap()
                );
                if first {
                    send.write_all(&[SetupResult::Ready as u8]).await.unwrap();
                    send.finish().unwrap();
                }
            }
            conn.close(0u32.into(), b"stale");
            tokio::time::timeout(Duration::from_millis(500), server.accept())
                .await
                .expect_err("the client retried after sending the flow request");
        });

        let tracked = Tracked::new();
        let nowhere = nowhere_at(port, &tracked);
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let target = target_of(&Address::new("example.com", 443)).unwrap();
        let prime = nowhere
            .open_quic(&cx, FlowRequest::Tcp(&target))
            .await
            .unwrap();
        let error = match nowhere.open_quic(&cx, FlowRequest::Tcp(&target)).await {
            Ok(_) => panic!("the flow unexpectedly succeeded after the peer closed setup"),
            Err(error) => error,
        };
        assert_ne!(error.kind(), io::ErrorKind::TimedOut);
        drop(prime);
        settled(peer).await;
        drop(nowhere);
        tracked.stop();
        assert!(tracked.ended_within(Duration::from_secs(5)).await);
    }
}
