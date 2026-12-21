use super::ForwardCtx;
use super::io::Io;
use super::quic_hub::QuicHub;
use super::{DRAIN_TIMEOUT, RECONNECT_DELAY, TLS_PENDING_MAX, TLS_STANDBY_TTL};
use crate::nowhere::morph::{
    MorphKeys, MorphTcpStream, UdpRole, configure_morph_mtu, morph_endpoint_config,
    wrap_morph_udp_socket,
};
use crate::nowhere::protocol::{
    AuthTransport, ConnectionRole, Credentials, DecodedFlowRequest, FlowKind, read_flow_start,
    read_target,
};
use crate::nowhere::{
    CONN_WINDOW, INITIAL_CONN_WINDOW, QUIC_IDLE, QUIC_KEEP_ALIVE, SEND_WINDOW, STREAM_WINDOW,
};
use crate::server::{ServerEnv, ServerError};
use concord_common::serve::{
    BackgroundService, InboundCx, ReloadOutcome, StartedBackgroundService, UdpServe,
};
use concord_common::{
    HostResolver, InboundInfo, Initiator, IpVersion, SockOpts, SocketFactory, Stream,
};
use concord_config::listener::{
    NowhereEgressServer, NowhereMorphCipher, NowhereMorphGrade, NowhereNet, NowhereUdpMode,
};
use concord_quic::{BbrProfile, Transport, bbr_factory, bbr_window, cubic, new_reno};
use concord_tls::{TlsConnector, TlsOptions, TrustStore};
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use quinn::Runtime as QuinnRuntime;
use quinn::crypto::rustls::QuicClientConfig;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
pub(super) struct Egress {
    config: NowhereEgressServer,
    credentials: Credentials,
    ctx: Arc<ForwardCtx>,
    connector: Arc<TlsConnector>,
    quic_crypto: Arc<QuicClientConfig>,
    resolver: Option<Arc<dyn HostResolver>>,
    morph: Option<MorphKeys>,
    prelude: Arc<crate::nowhere::morph::ClientPrelude>,
    routing_mark: u32,
    key: u64,
}
impl Egress {
    pub(super) fn new(
        config: &NowhereEgressServer,
        env: &ServerEnv<'_>,
        routing_mark: u32,
    ) -> Result<Self, ServerError> {
        let mut config = config.clone();
        if config.sni.is_empty() {
            config.sni = config.server.clone();
        }
        let credentials = Credentials::from_shared_key(config.password.as_bytes())
            .map_err(|err| ServerError::Invalid(err.to_string()))?;
        let morph = if config.morph {
            Some(
                MorphKeys::derive(config.password.as_bytes())
                    .map_err(|err| ServerError::Invalid(err.to_string()))?
                    .with(
                        match config.cipher {
                            NowhereMorphCipher::Aes => crate::nowhere::morph::MorphCipher::Aes,
                            NowhereMorphCipher::Chacha => {
                                crate::nowhere::morph::MorphCipher::ChaCha
                            }
                        },
                        match config.grade {
                            NowhereMorphGrade::Core => crate::nowhere::morph::MorphGrade::Core,
                            NowhereMorphGrade::Full => crate::nowhere::morph::MorphGrade::Full,
                        },
                    ),
            )
        } else {
            None
        };
        let options = TlsOptions {
            server_name: Some(config.sni.clone()),
            alpn: vec!["nw3".into()],
            skip_cert_verify: config.skip_cert_verify,
            fingerprint: Some(config.pin.clone()).filter(|pin| !pin.is_empty()),
            leaf_pin_only: true,
            ..Default::default()
        };
        let trust = env
            .trust
            .cloned()
            .unwrap_or_else(|| TrustStore::new(&[], Vec::new()));
        let connector = Arc::new(
            TlsConnector::tls13_only(options.clone(), trust.clone())
                .map_err(|err| ServerError::Invalid(err.to_string()))?,
        );
        let quic_crypto = Arc::new(
            QuicClientConfig::try_from(
                concord_tls::quic_client_config(&options, trust.clone(), &["nw3"])
                    .map_err(|err| ServerError::Invalid(err.to_string()))?,
            )
            .map_err(|err| ServerError::Invalid(err.to_string()))?,
        );
        let timeout =
            crate::nowhere::protocol::derive_handshake_timeout(config.password.as_bytes())
                .map_err(|err| ServerError::Invalid(err.to_string()))?;
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        use std::hash::{Hash, Hasher};
        config.server.hash(&mut hash);
        config.port.hash(&mut hash);
        config.password.hash(&mut hash);
        std::mem::discriminant(&config.net).hash(&mut hash);
        config.sni.hash(&mut hash);
        config.pin.hash(&mut hash);
        config.skip_cert_verify.hash(&mut hash);
        config.morph.hash(&mut hash);
        std::mem::discriminant(&config.cipher).hash(&mut hash);
        std::mem::discriminant(&config.grade).hash(&mut hash);
        std::mem::discriminant(&config.udp_mode).hash(&mut hash);
        config.congestion_controller.hash(&mut hash);
        config.cwnd.hash(&mut hash);
        routing_mark.hash(&mut hash);
        Ok(Self {
            config: config.clone(),
            credentials,
            ctx: Arc::new(ForwardCtx::new(
                None,
                config.udp_mode == NowhereUdpMode::Target,
                config.morph,
                timeout,
            )),
            connector,
            quic_crypto,
            resolver: env.resolver.cloned(),
            morph,
            prelude: Arc::new(crate::nowhere::morph::ClientPrelude::default()),
            routing_mark,
            key: hash.finish(),
        })
    }
    fn transport(&self) -> Arc<quinn::TransportConfig> {
        let congestion: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> =
            match self.config.congestion_controller.as_str() {
                "cubic" => Arc::new(cubic()),
                "reno" => Arc::new(new_reno()),
                _ => bbr_factory(BbrProfile::Standard, bbr_window(self.config.cwnd)),
            };
        let mut transport = Transport {
            stream_window: STREAM_WINDOW,
            conn_window: INITIAL_CONN_WINDOW,
            send_window: Some(SEND_WINDOW),
            peer_bounded_send: false,
            idle: QUIC_IDLE,
            keep_alive: Some(QUIC_KEEP_ALIVE),
            datagram_frame: 0,
            streams: Some(1),
            mtu_discovery: true,
            initial_mtu: None,
            mtu_discovery_upper_bound: None,
            congestion: Some(congestion),
            limit: None,
        }
        .build();
        if let Some(transport) = Arc::get_mut(&mut transport) {
            transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1));
            transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
            transport.datagram_receive_buffer_size(Some(super::UDP_BUDGET));
            transport.datagram_send_buffer_size(super::UDP_BUDGET);
            if self.morph.is_some() {
                configure_morph_mtu(transport, true);
            }
        }
        transport
    }
    fn udp_opts(&self) -> SockOpts {
        SockOpts {
            routing_mark: (self.routing_mark != 0).then_some(self.routing_mark),
            tunnel_udp_buffers: true,
            ..Default::default()
        }
    }
    fn tcp_opts(&self) -> SockOpts {
        SockOpts {
            routing_mark: (self.routing_mark != 0).then_some(self.routing_mark),
            keep_alive_idle_secs: QUIC_KEEP_ALIVE.as_secs() as u32,
            keep_alive_interval_secs: QUIC_KEEP_ALIVE.as_secs() as u32,
            ..Default::default()
        }
    }
    fn inbound(&self, cx: &InboundCx) -> InboundInfo {
        InboundInfo {
            kind: concord_common::InboundKind::Nowhere,
            name: cx.name.clone(),
            addr: None,
            user: None,
            host: false,
            user_agent: None,
            special: cx.special.clone(),
            tcp_carried: false,
        }
    }
    async fn resolve(&self) -> std::io::Result<Vec<std::net::SocketAddr>> {
        if let Ok(ip) = self.config.server.parse::<std::net::IpAddr>() {
            return Ok(vec![std::net::SocketAddr::new(ip, self.config.port)]);
        }
        let resolver = self.resolver.as_ref().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Unsupported, "resolver unavailable")
        })?;
        let ips = resolver
            .lookup(&self.config.server, IpVersion::Dual, Initiator::Proxy)
            .await?;
        let mut addresses = Vec::new();
        addresses.extend(
            ips.v4
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, self.config.port)),
        );
        addresses.extend(
            ips.v6
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, self.config.port)),
        );
        Ok(addresses)
    }
    async fn run_quic(self: Arc<Self>, runtime: Arc<Runtime>) {
        loop {
            if runtime.stop.is_cancelled() {
                return;
            }
            if let Err(error) = self.clone().quic_connection(runtime.clone()).await
                && !runtime.stop.is_cancelled()
            {
                tracing::warn!("Nowhere Egress QUIC: {error}");
            }
            tokio::select! {
                _ = runtime.stop.cancelled() => return,
                _ = tokio::time::sleep(RECONNECT_DELAY) => {}
            }
        }
    }
    async fn quic_connection(self: Arc<Self>, runtime: Arc<Runtime>) -> std::io::Result<()> {
        let deadline = tokio::time::Instant::now() + self.ctx.timeout;
        let mut last =
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "no Portal address");
        let addresses = tokio::time::timeout_at(deadline, self.resolve())
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        for address in addresses {
            let result = self
                .clone()
                .quic_at(runtime.clone(), address, deadline)
                .await;
            match result {
                Ok(()) => return Ok(()),
                Err(error) => last = error,
            }
        }
        Err(last)
    }
    async fn quic_at(
        self: Arc<Self>,
        runtime: Arc<Runtime>,
        address: std::net::SocketAddr,
        deadline: tokio::time::Instant,
    ) -> std::io::Result<()> {
        if tokio::time::Instant::now() >= deadline {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        let socket = runtime.sockets.bind_udp(address.ip(), &self.udp_opts())?;
        let local = socket.local_addr().unwrap_or(address);
        let runtime_quic = QuinnRuntime::wrap_udp_socket(&quinn::TokioRuntime, socket.into_std()?)?;
        let socket = if let Some(keys) = &self.morph {
            wrap_morph_udp_socket(runtime_quic, Some(keys.clone()), UdpRole::Client)?
        } else {
            runtime_quic
        };
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            morph_endpoint_config(self.morph.is_some())?,
            None,
            socket,
            Arc::new(concord_quic::TrackedRuntime(runtime.tasks.clone())),
        )?;
        let mut client = quinn::ClientConfig::new(self.quic_crypto.clone());
        client.transport_config(self.transport());
        endpoint.set_default_client_config(client);
        let connecting = endpoint
            .connect(address, &self.config.sni)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let connection = tokio::time::timeout_at(deadline, connecting)
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))
            .and_then(|result| result.map_err(std::io::Error::other))?;
        let mut exporter = [0u8; 32];
        connection
            .export_keying_material(
                &mut exporter,
                crate::nowhere::protocol::AUTH_EXPORTER_LABEL,
                b"",
            )
            .map_err(|_| std::io::Error::other("exporter unavailable"))?;
        let auth = self
            .credentials
            .auth_frame(ConnectionRole::Egress, AuthTransport::Quic, &exporter)
            .map_err(|_| std::io::Error::other("authentication unavailable"))?;
        let (mut send, mut recv) = tokio::time::timeout_at(deadline, connection.open_bi())
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))
            .and_then(|result| result.map_err(std::io::Error::other))?;
        tokio::time::timeout_at(deadline, async {
            send.write_all(&auth).await?;
            send.finish()?;
            Ok::<_, std::io::Error>(())
        })
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        let mut accepted = [0u8; 1];
        tokio::time::timeout_at(deadline, recv.read_exact(&mut accepted))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))
            .and_then(|result| result.map_err(std::io::Error::other))?;
        if accepted.first() != Some(&0) {
            return Err(std::io::Error::other("Portal refused Egress registration"));
        }
        tokio::time::timeout_at(deadline, recv.read_to_end(0))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))
            .and_then(|result| result.map_err(std::io::Error::other))?;
        connection.set_receive_window(quinn::VarInt::from_u32(CONN_WINDOW as u32));
        connection.set_max_concurrent_bi_streams(quinn::VarInt::from_u32(super::FLOW_LIMIT as u32));
        let hub = QuicHub::new(connection.clone(), true, &runtime.tasks);
        let mut flows = futures_util::stream::FuturesUnordered::new();
        loop {
            tokio::select! {
                _ = runtime.stop.cancelled() => break,
                _ = hub.draining.cancelled() => break,
                incoming = connection.accept_bi() => {
                    let Ok((send, recv)) = incoming else { break };
                    if u64::from(recv.id()) & 1 == 0 { break; }
                    let Some(flow_permit) = hub.track_flow() else { break };
                    let Ok(flow_id) = hub.flow_id(u64::from(recv.id())) else { break };
                    let ctx = self.ctx.clone();
                    let hub = hub.clone();
                    let peer = concord_common::serve::Peer { src: address, local };
                    let inbound = self.inbound(&runtime.cx());
                    let cx = runtime.cx();
                    flows.push(runtime.tasks.spawn(async move {
                        let _flow_permit = flow_permit;
                        super::request::quic(ctx, hub, flow_id, send, recv, inbound, peer, cx).await;
                    }));
                }
                _ = connection.closed() => break,
                _ = flows.next(), if !flows.is_empty() => {},
            }
        }
        if connection.close_reason().is_none() {
            let _ = tokio::time::timeout(DRAIN_TIMEOUT, async {
                while flows.next().await.is_some() {}
            })
            .await;
        }
        hub.close();
        let _ = tokio::time::timeout(DRAIN_TIMEOUT, endpoint.wait_idle()).await;
        Ok(())
    }
    async fn run_tls(self: Arc<Self>, runtime: Arc<Runtime>) {
        let mut pending: FuturesUnordered<_> = FuturesUnordered::new();
        let mut flows: FuturesUnordered<tokio::task::JoinHandle<()>> = FuturesUnordered::new();
        let mut seed_at = tokio::time::Instant::now();
        loop {
            tokio::select! {
                biased;
                _ = runtime.stop.cancelled() => break,
                _ = tokio::time::sleep_until(seed_at), if pending.is_empty() => {
                    pending.push(self.clone().tls_pending(runtime.clone()));
                }
                result = pending.next(), if !pending.is_empty() => {
                    match result {
                        Some(Ok(PendingResult::Started(io, kind, peer))) => {
                            let count = 2.min(TLS_PENDING_MAX.saturating_sub(pending.len()));
                            for _ in 0..count { pending.push(self.clone().tls_pending(runtime.clone())); }
                            let ctx = self.ctx.clone();
                            let cx = runtime.cx();
                            let inbound = self.inbound(&cx);
                            let mut io = io;
                            flows.push(runtime.tasks.spawn(async move {
                                let request = match kind {
                                    FlowKind::Tcp => read_target(&mut io.reader).await.ok().map(DecodedFlowRequest::Tcp),
                                    FlowKind::Udp if ctx.udp_target => read_target(&mut io.reader).await.ok().map(DecodedFlowRequest::UdpTarget),
                                    FlowKind::Udp => Some(DecodedFlowRequest::UdpSocket),
                                };
                                let Some(request) = request else { return };
                                match request {
                                    DecodedFlowRequest::Tcp(target) => super::request::tcp(ctx, io, target, inbound, peer, cx, None).await,
                                    request => super::udp::serve_udp(ctx, io, request, inbound, peer, cx, None).await,
                                }
                            }));
                        }
                        Some(Ok(PendingResult::Expired)) if pending.is_empty() => seed_at = tokio::time::Instant::now(),
                        Some(Err(error)) => {
                            if !runtime.stop.is_cancelled() { tracing::warn!("Nowhere Egress TLS: {error}"); }
                            if pending.is_empty() { seed_at = tokio::time::Instant::now() + RECONNECT_DELAY; }
                        }
                        _ => if pending.is_empty() { seed_at = tokio::time::Instant::now() + RECONNECT_DELAY; }
                    }
                }
                _ = flows.next(), if !flows.is_empty() => {},
            }
        }
        self.ctx.cancel.cancel();
        let _ = tokio::time::timeout(DRAIN_TIMEOUT, async {
            while flows.next().await.is_some() {}
        })
        .await;
    }
    async fn tls_pending(self: Arc<Self>, runtime: Arc<Runtime>) -> std::io::Result<PendingResult> {
        let deadline = tokio::time::Instant::now() + self.ctx.timeout;
        let mut last =
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "no Portal address");
        let addresses = tokio::time::timeout_at(deadline, self.resolve())
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        for address in addresses {
            match self
                .clone()
                .tls_at(runtime.clone(), address, deadline)
                .await
            {
                Ok(result) => return Ok(result),
                Err(error) => last = error,
            }
        }
        Err(last)
    }
    async fn tls_at(
        self: Arc<Self>,
        runtime: Arc<Runtime>,
        address: std::net::SocketAddr,
        deadline: tokio::time::Instant,
    ) -> std::io::Result<PendingResult> {
        if tokio::time::Instant::now() >= deadline {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        let raw = tokio::time::timeout_at(
            deadline,
            runtime.sockets.connect_tcp(address, &self.tcp_opts()),
        )
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        let local = raw.local_addr().unwrap_or(address);
        let peer = concord_common::serve::Peer {
            src: address,
            local,
        };
        let prelude = self.prelude.clone();
        let raw = tokio::time::timeout_at(
            deadline,
            MorphTcpStream::connect(raw, self.morph.clone(), &prelude),
        )
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        let (stream, exporter) = tokio::time::timeout_at(
            deadline,
            self.connector
                .connect_with_exporter(Box::new(raw), &self.config.sni),
        )
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        let auth = self
            .credentials
            .auth_frame(ConnectionRole::Egress, AuthTransport::TlsTcp, &exporter)
            .map_err(|_| std::io::Error::other("authentication unavailable"))?;
        let mut stream = stream;
        tokio::time::timeout_at(deadline, async {
            stream.write_all(&auth).await?;
            stream.flush().await?;
            Ok::<_, std::io::Error>(())
        })
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        let mut reply = [0u8; 1];
        tokio::time::timeout_at(deadline, stream.read_exact(&mut reply))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        if reply.first() != Some(&0) {
            return Err(std::io::Error::other("Portal TLS Egress pool is busy"));
        }
        let expires_at = tokio::time::Instant::now() + TLS_STANDBY_TTL;
        let kind = tokio::select! {
            _ = runtime.stop.cancelled() => return Ok(PendingResult::Expired),
            kind = read_flow_start(&mut stream) => match kind? { Some(kind) => kind, None => return Err(std::io::ErrorKind::UnexpectedEof.into()) },
            _ = tokio::time::sleep_until(expires_at) => return Ok(PendingResult::Expired),
        };
        let (reader, writer) = Box::new(stream).into_split();
        Ok(PendingResult::Started(Io::new(reader, writer), kind, peer))
    }
}
enum PendingResult {
    Started(Io, FlowKind, concord_common::serve::Peer),
    Expired,
}
struct Runtime {
    sockets: Arc<dyn SocketFactory>,
    tasks: concord_common::Tasks,
    stop: CancellationToken,
    cx: std::sync::Mutex<Arc<InboundCx>>,
}
impl Runtime {
    fn cx(&self) -> Arc<InboundCx> {
        concord_common::sync::lock(&self.cx).clone()
    }
}
impl BackgroundService for Egress {
    fn start(
        self: Arc<Self>,
        cx: Arc<InboundCx>,
        sockets: Option<&Arc<dyn SocketFactory>>,
    ) -> std::io::Result<StartedBackgroundService<Self>> {
        let sockets = sockets.cloned().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Nowhere Egress requires Sockets",
            )
        })?;
        let stop = cx.tasks.child_token();
        let (tasks, scope) = cx.tasks.child_scope(stop.clone());
        let runtime = Arc::new(Runtime {
            sockets,
            tasks: tasks.clone(),
            stop: stop.clone(),
            cx: std::sync::Mutex::new(cx),
        });
        let key = self.key;
        if self.config.net == NowhereNet::Udp {
            let (service, runtime) = (self.clone(), runtime.clone());
            tasks.spawn(async move {
                service.run_quic(runtime).await;
            });
        } else {
            let (service, runtime) = (self.clone(), runtime.clone());
            tasks.spawn(async move {
                service.run_tls(runtime).await;
            });
        }
        scope.close();
        let serve_runtime = runtime.clone();
        let serve = UdpServe::in_task(Box::pin(async move {
            let _guard = serve_runtime.stop.clone().drop_guard();
            serve_runtime.stop.cancelled().await;
            scope.wait().await;
        }));
        let reload = Box::new(move |next: &Arc<Self>, cx| {
            if next.key != key {
                return ReloadOutcome::Rebind;
            }
            *concord_common::sync::lock(&runtime.cx) = cx;
            ReloadOutcome::Applied
        });
        Ok(StartedBackgroundService { reload, serve })
    }
}

#[cfg(test)]
mod tests;
