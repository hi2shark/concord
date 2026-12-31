pub(crate) mod datagram;
pub(crate) mod ember;
pub(crate) mod morph;
pub(crate) mod protocol;
mod quic_conn;
pub(crate) mod reassembly;
pub(crate) mod udp_session;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "quic_tests.rs"]
mod quic_tests;

#[cfg(test)]
#[path = "tls_tests.rs"]
mod tls_tests;

use std::io;
use std::sync::{Arc, Weak};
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
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::ctx::{BuildCtx, BuildError};
use crate::node::Egress;
use crate::quic::{LinkTransport, QuicLink, quic_crypto};

use self::protocol::{
    AuthTransport, ConnectionRole, Credentials, FlowRequest, ProtocolError, SetupResult, Target,
    TargetRef, encode_flow_request_into, read_setup_result,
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
#[cfg(feature = "server")]
pub(crate) const INVALID_REQUEST_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const MTU_UPPER_BOUND: u16 = 1452;
type SocketWrap = Arc<
    dyn Fn(Arc<dyn quinn::AsyncUdpSocket>) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>>
        + Send
        + Sync,
>;

#[derive(Debug, Error)]
enum TlsSetupError {
    #[error(transparent)]
    Transport(#[from] io::Error),
    #[error("invalid nowhere flow request")]
    Setup(SetupResult),
    #[error(transparent)]
    InvalidResult(io::Error),
    #[error(transparent)]
    Encode(io::Error),
}

impl From<TlsSetupError> for io::Error {
    fn from(error: TlsSetupError) -> Self {
        match error {
            TlsSetupError::Transport(error)
            | TlsSetupError::InvalidResult(error)
            | TlsSetupError::Encode(error) => error,
            TlsSetupError::Setup(result) => match result {
                SetupResult::Ready => Self::other("nowhere portal returned an unexpected result"),
                SetupResult::InvalidRequest => Self::new(
                    io::ErrorKind::InvalidInput,
                    "nowhere portal rejected the request",
                ),
                SetupResult::FlowLimit => Self::new(
                    io::ErrorKind::ConnectionRefused,
                    "nowhere portal flow limit reached",
                ),
                SetupResult::DialFailed => Self::new(
                    io::ErrorKind::ConnectionRefused,
                    "nowhere portal could not dial the target",
                ),
                SetupResult::InternalError => Self::other("nowhere portal internal error"),
            },
        }
    }
}

pub(crate) struct Shared {
    pub(crate) opts: NowhereOpts,
    pub(crate) egress: Egress,
    pub(crate) connector: TlsConnector,
    pub(crate) link: QuicLink,
    pub(crate) credentials: Credentials,
    pub(crate) morph: Option<morph::MorphKeys>,
    pub(crate) prelude: Arc<morph::ClientPrelude>,
    pub(crate) timeout: Duration,
    pub(crate) tasks: concord_common::Tasks,
}

pub(crate) struct Nowhere {
    info: OutboundInfo,
    shared: Arc<Shared>,
    quic: tokio::sync::Mutex<Weak<Live>>,
    ember: Option<ember::Ember<ember::TlsFlow>>,
    stop: CancellationToken,
}

impl Drop for Nowhere {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(ember) = &self.ember {
            ember.clear();
        }
        if let Ok(mut cached) = self.quic.try_lock()
            && let Some(live) = cached.upgrade()
        {
            *cached = Weak::new();
            live.close();
        }
    }
}

impl Nowhere {
    async fn open_tls(
        &self,
        cx: &DialCx<'_>,
        request: FlowRequest<'_>,
    ) -> io::Result<ember::TlsFlow> {
        let deadline = flow_deadline(cx);
        let mut claimed = None;
        let result =
            tokio::time::timeout_at(deadline, self.open_tls_inner(cx, request, &mut claimed))
                .await
                .unwrap_or_else(|_| {
                    Err(TlsSetupError::Transport(io::Error::from(
                        io::ErrorKind::TimedOut,
                    )))
                });
        if let Some((ember, publication)) = claimed
            && matches!(result, Err(TlsSetupError::Transport(_)))
        {
            ember.invalidate(publication);
        }
        result.map_err(Into::into)
    }

    async fn open_tls_inner<'a>(
        &'a self,
        cx: &DialCx<'_>,
        request: FlowRequest<'_>,
        claimed: &mut Option<(&'a ember::Ember<ember::TlsFlow>, u64)>,
    ) -> Result<ember::TlsFlow, TlsSetupError> {
        let Some(ember) = &self.ember else {
            return Err(TlsSetupError::Transport(io::Error::other(
                "nowhere TLS Ember is disabled",
            )));
        };
        let mut demand = Some(ember);
        let setup = async {
            if let Some((flow, publication)) = ember.claim().await {
                *claimed = Some((ember, publication));
                match self.start_tls_flow(cx, flow, request, demand.take()).await {
                    Err(TlsSetupError::Setup(SetupResult::InvalidRequest)) => {
                        *claimed = None;
                    }
                    result => return result,
                }
            }
            let flow = self
                .prepare_tls(cx, flow_deadline(cx))
                .await
                .map_err(TlsSetupError::Transport)?;
            self.start_tls_flow(cx, flow, request, demand).await
        };
        setup.await
    }

    async fn prepare_tls(&self, cx: &DialCx<'_>, deadline: Instant) -> io::Result<ember::TlsFlow> {
        prepare_tls_with(&self.shared, cx, deadline).await
    }

    async fn start_tls_flow(
        &self,
        cx: &DialCx<'_>,
        mut flow: ember::TlsFlow,
        request: FlowRequest<'_>,
        mut demand: Option<&ember::Ember<ember::TlsFlow>>,
    ) -> Result<ember::TlsFlow, TlsSetupError> {
        let mut start = vec![0; protocol::TARGET_MAX_ENCODED_LEN + 1];
        let used = encode_flow_request_into(
            request,
            start
                .get_mut(..)
                .ok_or_else(|| io::Error::other("nowhere request buffer missing"))?,
        )
        .map_err(|err| TlsSetupError::Encode(io::Error::new(io::ErrorKind::InvalidInput, err)))?;
        start.truncate(used);
        flow.write
            .write_all(&start)
            .await
            .map_err(TlsSetupError::Transport)?;
        flow.write.flush().await.map_err(TlsSetupError::Transport)?;
        if let Some(ember) = demand.take() {
            let shared = self.shared.clone();
            let env = cx.env.clone();
            ember.refill(move |deadline| {
                let shared = shared.clone();
                let env = env.clone();
                async move { shared.prepare_ember_tls(env, deadline).await }
            });
        }
        check_ready(&mut flow.read).await?;
        Ok(flow)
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

impl Shared {
    async fn prepare_ember_tls(
        &self,
        env: concord_common::DialEnv,
        deadline: Instant,
    ) -> io::Result<ember::TlsFlow> {
        let cx = DialCx::new(&env, concord_common::Initiator::Proxy, Some(deadline));
        prepare_tls_with(self, &cx, deadline).await
    }
}

async fn prepare_tls_with(
    shared: &Shared,
    cx: &DialCx<'_>,
    deadline: Instant,
) -> io::Result<ember::TlsFlow> {
    tokio::time::timeout_at(deadline, prepare_tls_inner(shared, cx))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

async fn prepare_tls_inner(shared: &Shared, cx: &DialCx<'_>) -> io::Result<ember::TlsFlow> {
    let server = Address::new(&shared.opts.server, shared.opts.port);
    let limit = setup_limit(shared.timeout, cx);
    let raw = tokio::time::timeout(limit, shared.egress.dial(cx, &server))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let sni = if shared.opts.sni.is_empty() {
        shared.opts.server.as_str()
    } else {
        shared.opts.sni.as_str()
    };
    let (stream, exporter) = tokio::time::timeout(limit, async {
        let raw =
            morph::MorphTcpStream::connect(raw, shared.morph.clone(), &shared.prelude).await?;
        shared
            .connector
            .connect_with_exporter(Box::new(raw), sni)
            .await
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let auth =
        shared
            .credentials
            .auth_frame(ConnectionRole::Vector, AuthTransport::TlsTcp, &exporter)?;
    let (read, mut write) = Box::new(stream).into_split();
    write.write_all(&auth).await?;
    write.flush().await?;
    Ok(ember::TlsFlow { read, write })
}

impl Nowhere {
    async fn open_quic_inner(
        &self,
        cx: &DialCx<'_>,
        request: FlowRequest<'_>,
    ) -> io::Result<quic_conn::QuicFlow> {
        for retried in [false, true] {
            let mut current = self.quic.lock().await;
            let Some(live) = current.upgrade().filter(|live| live.available()) else {
                *current = Weak::new();
                let live = match Live::establish(self.shared.as_ref(), cx).await {
                    Ok(live) => live,
                    Err(error) => return Err(error),
                };
                let flow = quic_conn::open_flow(
                    live.clone(),
                    self.shared.as_ref(),
                    cx,
                    request,
                    true,
                    |live| {
                        *current = Arc::downgrade(&live);
                        drop(current);
                    },
                )
                .await?;
                return Ok(flow);
            };
            drop(current);
            match quic_conn::open_flow(
                live.clone(),
                self.shared.as_ref(),
                cx,
                request,
                false,
                |_| {},
            )
            .await
            {
                Ok(flow) => return Ok(flow),
                Err(quic_conn::FlowOpenError::OpenBi(_)) if !retried && !live.alive() => {
                    let mut current = self.quic.lock().await;
                    if current
                        .upgrade()
                        .is_some_and(|installed| Arc::ptr_eq(&installed, &live))
                    {
                        *current = Weak::new();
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

async fn check_ready(reader: &mut concord_common::BoxRead) -> Result<(), TlsSetupError> {
    match read_setup_result(reader).await {
        Ok(SetupResult::Ready) => Ok(()),
        Ok(result) => Err(TlsSetupError::Setup(result)),
        Err(error)
            if error
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<ProtocolError>())
                .is_some_and(|error| *error == ProtocolError::InvalidResult) =>
        {
            Err(TlsSetupError::InvalidResult(error))
        }
        Err(error) => Err(TlsSetupError::Transport(error)),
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
    TargetRef::try_from(address)
        .map(TargetRef::to_owned)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))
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
        if let Ok(mut cached) = self.quic.try_lock()
            && let Some(live) = cached.upgrade()
        {
            *cached = Weak::new();
            live.close();
        }
        if let Some(ember) = &self.ember {
            ember.clear();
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
    let stop = CancellationToken::new();
    let mut child = ctx.clone();
    child.tasks = ctx.tasks.child_scope(stop.clone()).0;
    let shared = Arc::new(build_shared(def, opts, &child)?);
    let info = shared
        .egress
        .info(OutboundKind::Nowhere, &opts.server, opts.port, true);
    let ember = (opts.net == NowhereNet::Tcp).then(|| {
        ember::Ember::new(
            stop.clone(),
            FLOW_SETUP_TIMEOUT,
            shared.timeout,
            shared.tasks.clone(),
        )
    });
    Ok(Arc::new(Nowhere {
        info,
        shared,
        quic: tokio::sync::Mutex::new(Weak::new()),
        ember,
        stop,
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
        tasks: ctx.tasks.clone(),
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
