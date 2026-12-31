use std::sync::Arc;

use concord_common::serve::{InboundCx, Peer, StreamService};
use concord_common::{BoxStream, InboundKind};
use concord_config::listener::{
    NowhereMorphCipher, NowhereMorphGrade, NowhereServer, NowhereUdpMode, ServerTls,
};
use concord_tls::server::TlsServer;
use quinn::crypto::rustls::QuicServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use super::egress_stream::serve_egress;
use super::io::Io;
use super::quic_hub::QuicHub;
use super::registry::EgressRegistry;
use super::udp::serve_udp;
use super::{DRAIN_TIMEOUT, ForwardCtx};
use crate::nowhere::morph::{MorphKeys, MorphTcpStream, configure_morph_mtu};
use crate::nowhere::protocol::{
    AuthTransport, ConnectionRole, Credentials, DecodedFlowRequest, FlowKind, read_flow_start,
    read_target,
};
use crate::nowhere::{
    CONN_WINDOW, INITIAL_CONN_WINDOW, INVALID_REQUEST_WRITE_TIMEOUT, QUIC_IDLE, QUIC_KEEP_ALIVE,
    SEND_WINDOW, STREAM_WINDOW,
};
use crate::server::quic::{BoundSocket, QuicServer};
use crate::server::{ServerEnv, ServerError, TlsSetup};
use concord_quic::{BbrProfile, ObfsSpec, Transport, bbr_factory, bbr_window, cubic, new_reno};
use futures_util::StreamExt;
use quinn::{AsyncUdpSocket, Incoming, ServerConfig, VarInt};

pub(super) struct Portal {
    pub(super) credentials: Credentials,
    pub(super) morph: Option<MorphKeys>,
    pub(super) ctx: Arc<ForwardCtx>,
    pub(super) tls: Arc<TlsServer>,
    pub(super) crypto: Arc<QuicServerConfig>,
    timeout: std::time::Duration,
    pub(super) key: u64,
    congestion: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync>,
    _watches: crate::server::certs::CertificateWatches,
}

pub(super) fn configure_streams(conn: &quinn::Connection, role: ConnectionRole) {
    if matches!(role, ConnectionRole::Vector) {
        conn.set_max_concurrent_bi_streams(VarInt::from_u32(super::FLOW_LIMIT as u32));
    }
}

impl Portal {
    pub(super) fn new(
        server: &NowhereServer,
        env: &mut ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let credentials = Credentials::from_shared_key(server.password.as_bytes())
            .map_err(|err| ServerError::Invalid(err.to_string()))?;
        let morph = if server.morph {
            Some(
                MorphKeys::derive(server.password.as_bytes())
                    .map_err(|err| ServerError::Invalid(err.to_string()))?
                    .with(
                        match server.cipher {
                            NowhereMorphCipher::Aes => crate::nowhere::morph::MorphCipher::Aes,
                            NowhereMorphCipher::Chacha => {
                                crate::nowhere::morph::MorphCipher::ChaCha
                            }
                        },
                        match server.grade {
                            NowhereMorphGrade::Core => crate::nowhere::morph::MorphGrade::Core,
                            NowhereMorphGrade::Full => crate::nowhere::morph::MorphGrade::Full,
                        },
                    ),
            )
        } else {
            None
        };
        let tls_def = ServerTls {
            certificate: server.certificate.clone(),
            private_key: server.private_key.clone(),
            client_auth: Default::default(),
            client_auth_cert: String::new(),
        };
        let setup = TlsSetup::new(&tls_def, &env.kept().self_signed, env)?;
        let tls = Arc::new(TlsServer::tls13_only(
            &setup.options(vec![b"nw3".to_vec()]),
        )?);
        let quic_tls = TlsServer::quic_tls13_only(&setup.options(vec![b"nw3".to_vec()]))?;
        let crypto = Arc::new(
            QuicServerConfig::try_from(Arc::new(quic_tls))
                .map_err(|err| ServerError::Invalid(format!("QUIC TLS: {err}")))?,
        );
        let congestion: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync> =
            match server.congestion_controller.as_str() {
                "cubic" => Arc::new(cubic()),
                "reno" => Arc::new(new_reno()),
                _ => bbr_factory(BbrProfile::Standard, bbr_window(server.cwnd)),
            };
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        use std::hash::{Hash, Hasher};
        server.password.hash(&mut hash);
        server.certificate.hash(&mut hash);
        server.private_key.hash(&mut hash);
        server.morph.hash(&mut hash);
        std::mem::discriminant(&server.net).hash(&mut hash);
        server.egress.hash(&mut hash);
        std::mem::discriminant(&server.cipher).hash(&mut hash);
        std::mem::discriminant(&server.grade).hash(&mut hash);
        std::mem::discriminant(&server.udp_mode).hash(&mut hash);
        server.congestion_controller.hash(&mut hash);
        server.cwnd.hash(&mut hash);
        let timeout =
            crate::nowhere::protocol::derive_handshake_timeout(server.password.as_bytes())
                .map_err(|err| ServerError::Invalid(err.to_string()))?;
        Ok(Self {
            credentials,
            morph,
            ctx: Arc::new(ForwardCtx::new(
                server.egress.then(EgressRegistry::new),
                server.udp_mode == NowhereUdpMode::Target,
                server.morph,
                timeout,
            )),
            tls,
            crypto,
            timeout,
            key: hash.finish(),
            congestion,
            _watches: setup.watches,
        })
    }

    fn config(&self) -> ServerConfig {
        let mut config = ServerConfig::with_crypto(self.crypto.clone());
        let mut transport = Transport {
            stream_window: STREAM_WINDOW,
            conn_window: INITIAL_CONN_WINDOW,
            send_window: Some(SEND_WINDOW),
            peer_bounded_send: false,
            idle: QUIC_IDLE,
            keep_alive: Some(QUIC_KEEP_ALIVE),
            datagram_frame: 0,
            streams: Some(super::FLOW_LIMIT as u64),
            mtu_discovery: true,
            initial_mtu: None,
            mtu_discovery_upper_bound: None,
            congestion: Some(self.congestion.clone()),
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
        config.transport_config(transport);
        config
    }

    fn inbound(&self, cx: &InboundCx, peer: Peer) -> concord_common::InboundInfo {
        cx.inbound(InboundKind::Nowhere, peer.local, None)
    }

    pub(super) async fn tls_flow(self: Arc<Self>, mut io: Io, peer: Peer, cx: Arc<InboundCx>) {
        let request = tokio::time::timeout(self.timeout, async {
            let Some(kind) = read_flow_start(&mut io.reader).await? else {
                return Ok::<Option<DecodedFlowRequest>, std::io::Error>(None);
            };
            Ok(Some(match kind {
                FlowKind::Tcp => DecodedFlowRequest::Tcp(read_target(&mut io.reader).await?),
                FlowKind::Udp if self.ctx.udp_target => {
                    DecodedFlowRequest::UdpTarget(read_target(&mut io.reader).await?)
                }
                FlowKind::Udp => DecodedFlowRequest::UdpSocket,
            }))
        })
        .await;
        let request = match request {
            Ok(Ok(Some(request))) => request,
            Ok(Ok(None)) => return,
            _ => {
                reject_flow_request(io).await;
                return;
            }
        };
        match request {
            DecodedFlowRequest::Tcp(target) => {
                crate::server::nowhere::request::tcp(
                    self.ctx.clone(),
                    io,
                    target,
                    self.inbound(&cx, peer),
                    peer,
                    cx.clone(),
                    None,
                )
                .await;
            }
            request => {
                serve_udp(
                    self.ctx.clone(),
                    io,
                    request,
                    self.inbound(&cx, peer),
                    peer,
                    cx,
                    None,
                )
                .await;
            }
        }
    }
}

pub(super) async fn reject_flow_request(mut io: Io) {
    let _ = tokio::time::timeout(INVALID_REQUEST_WRITE_TIMEOUT, async {
        io.writer
            .write_all(&[crate::nowhere::protocol::SetupResult::InvalidRequest as u8])
            .await?;
        io.writer.flush().await?;
        io.writer.shutdown().await
    })
    .await;
}

impl StreamService for Portal {
    fn serve(
        self: Arc<Self>,
        stream: tokio::net::TcpStream,
        peer: Peer,
        cx: Arc<InboundCx>,
    ) -> concord_common::serve::ServeFuture {
        Box::pin(async move {
            let accepted = tokio::time::timeout(self.timeout, async {
                let stream: BoxStream = match &self.morph {
                    Some(keys) => {
                        match MorphTcpStream::accept_bootstrap(stream, Some(keys.clone())).await {
                            Ok((stream, _)) => Box::new(stream),
                            Err(_) => return None,
                        }
                    }
                    None => Box::new(stream),
                };
                let (mut conn, exporter) = self.tls.accept_with_exporter(stream).await.ok()?;
                let mut frame = [0u8; 16];
                conn.read_exact(&mut frame).await.ok()?;
                let role = crate::nowhere::protocol::validate_auth_frame(
                    &frame,
                    &self.credentials,
                    AuthTransport::TlsTcp,
                    &exporter,
                )
                .ok()?;
                Some((conn, role))
            })
            .await
            .ok()
            .flatten();
            let Some((conn, role)) = accepted else { return };
            let Some((reader, writer)) = conn.into_halves().ok() else {
                return;
            };
            let io = Io::new(reader, writer);
            match role {
                ConnectionRole::Vector => self.tls_flow(io, peer, cx).await,
                ConnectionRole::Egress if self.ctx.registry.is_some() => {
                    serve_egress(self, io, cx).await
                }
                _ => {}
            }
        })
    }
}

impl QuicServer for Portal {
    type SocketState = ();

    fn obfs(&self) -> &ObfsSpec {
        &ObfsSpec::None
    }
    fn same_socket(&self, next: &Self) -> bool {
        self.key == next.key
    }

    fn bind_socket(
        &self,
        raw: Arc<dyn AsyncUdpSocket>,
        _cx: &Arc<InboundCx>,
        _stop: CancellationToken,
    ) -> BoundSocket<()> {
        let fallback = raw.clone();
        let socket = match crate::nowhere::morph::wrap_morph_udp_socket(
            raw,
            self.morph.clone(),
            crate::nowhere::morph::UdpRole::Server,
        ) {
            Ok(socket) => socket,
            Err(error) => {
                tracing::error!("Nowhere Morph socket: {error}");
                fallback
            }
        };
        BoundSocket {
            socket,
            endpoint_config: crate::nowhere::morph::morph_endpoint_config(self.morph.is_some())
                .unwrap_or_default(),
            state: (),
        }
    }

    fn server_config(&self, _state: &()) -> ServerConfig {
        self.config()
    }

    fn connection(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
        _state: (),
    ) -> concord_common::serve::ServeFuture {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + self.timeout;
            let Ok(Ok(conn)) = tokio::time::timeout_at(deadline, incoming).await else {
                return;
            };
            let Some(alpn) = conn
                .handshake_data()
                .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .and_then(|data| data.protocol)
            else {
                return;
            };
            if alpn != b"nw3" {
                return;
            }
            let Ok(Ok((send, mut recv))) =
                tokio::time::timeout_at(deadline, conn.accept_bi()).await
            else {
                return;
            };
            if u64::from(recv.id()) != 0 {
                return;
            }
            let mut exporter = [0u8; 32];
            if conn
                .export_keying_material(
                    &mut exporter,
                    crate::nowhere::protocol::AUTH_EXPORTER_LABEL,
                    b"",
                )
                .is_err()
            {
                return;
            }
            let mut frame = [0u8; 16];
            if tokio::time::timeout_at(deadline, recv.read_exact(&mut frame))
                .await
                .is_err()
            {
                return;
            }
            let Ok(role) = crate::nowhere::protocol::validate_auth_frame(
                &frame,
                &self.credentials,
                AuthTransport::Quic,
                &exporter,
            ) else {
                return;
            };
            let hub = QuicHub::new(
                conn.clone(),
                matches!(role, ConnectionRole::Egress),
                &cx.tasks,
            );
            conn.set_receive_window(VarInt::from_u32(CONN_WINDOW as u32));
            configure_streams(&conn, role);
            match role {
                ConnectionRole::Vector => {
                    self.quic_vector(conn, hub.clone(), send, recv, peer, cx)
                        .await
                }
                ConnectionRole::Egress if self.ctx.registry.is_some() => {
                    self.quic_egress(conn, hub.clone(), send, recv, deadline)
                        .await;
                }
                _ => {}
            }
            hub.close();
        })
    }
}

impl Portal {
    async fn quic_vector(
        &self,
        conn: quinn::Connection,
        hub: Arc<QuicHub>,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        peer: Peer,
        cx: Arc<InboundCx>,
    ) {
        let mut flows = futures_util::stream::FuturesUnordered::new();
        let Some(flow_permit) = hub.track_flow() else {
            return;
        };
        let Ok(control_flow_id) = hub.flow_id(0) else {
            return;
        };
        let inbound = self.inbound(&cx, peer);
        let ctx = self.ctx.clone();
        let request_hub = hub.clone();
        let request_cx = cx.clone();
        let tasks = cx.tasks.clone();
        flows.push(tasks.spawn(async move {
            let _flow_permit = flow_permit;
            super::request::quic(
                ctx,
                request_hub,
                control_flow_id,
                send,
                recv,
                inbound,
                peer,
                request_cx,
            )
            .await;
        }));
        while !self.ctx.cancel.is_cancelled() && !hub.closed() {
            tokio::select! {
                _ = self.ctx.cancel.cancelled() => break,
                _ = hub.draining.cancelled() => break,
                incoming = conn.accept_bi() => {
                    let Ok((send, recv)) = incoming else { break };
                    let hub2 = hub.clone();
                    let Some(flow_permit) = hub2.track_flow() else { break };
                    let Ok(flow_id) = hub2.flow_id(u64::from(recv.id())) else { break };
                    let inbound = self.inbound(&cx, peer);
                    let ctx = self.ctx.clone();
                    let request_cx = cx.clone();
                    let tasks = cx.tasks.clone();
                    flows.push(tasks.spawn(async move {
                        let _flow_permit = flow_permit;
                        super::request::quic(ctx, hub2, flow_id, send, recv, inbound, peer, request_cx).await;
                    }));
                }
                _ = conn.closed() => break,
                _ = flows.next(), if !flows.is_empty() => {},
            }
        }
        if conn.close_reason().is_none() {
            let _ = tokio::time::timeout(super::DRAIN_TIMEOUT, async {
                while flows.next().await.is_some() {}
            })
            .await;
        }
    }

    pub(super) async fn quic_egress(
        &self,
        conn: quinn::Connection,
        hub: Arc<QuicHub>,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        deadline: tokio::time::Instant,
    ) {
        if tokio::time::timeout_at(deadline, recv.read_to_end(0))
            .await
            .is_err()
        {
            return;
        }
        if tokio::time::timeout_at(deadline, async {
            send.write_all(&[0]).await?;
            send.finish()?;
            Ok::<_, std::io::Error>(())
        })
        .await
        .is_err()
        {
            return;
        }
        let mut registration = self
            .ctx
            .registry
            .as_ref()
            .map(|registry| registry.register_quic(hub.clone()));
        let mut draining = false;
        while !self.ctx.cancel.is_cancelled() && !hub.closed() {
            tokio::select! {
                _ = hub.draining.cancelled(), if !draining => {
                    registration.take();
                    draining = true;
                    break;
                }
                _ = conn.closed() => break,
                incoming = conn.accept_bi(), if !draining => {
                    if incoming.is_ok() {
                        conn.close(1u32.into(), b"role direction violation");
                    } else {
                        break;
                    }
                }
                _ = self.ctx.cancel.cancelled() => break,
            }
        }
        let _drained = if draining && conn.close_reason().is_none() {
            tokio::time::timeout(DRAIN_TIMEOUT, async {
                tokio::select! {
                    _ = hub.wait_drained() => {}
                    _ = self.ctx.cancel.cancelled() => {}
                    _ = conn.closed() => {}
                }
            })
            .await
            .ok()
        } else {
            None
        };
    }
}

pub(super) struct SharedPortal(pub(super) Arc<Portal>);

impl StreamService for SharedPortal {
    fn serve(
        self: Arc<Self>,
        stream: tokio::net::TcpStream,
        peer: Peer,
        cx: Arc<InboundCx>,
    ) -> concord_common::serve::ServeFuture {
        Portal::serve(self.0.clone(), stream, peer, cx)
    }
}

impl QuicServer for SharedPortal {
    type SocketState = ();

    fn obfs(&self) -> &ObfsSpec {
        Portal::obfs(&self.0)
    }
    fn same_socket(&self, next: &Self) -> bool {
        Portal::same_socket(&self.0, &next.0)
    }
    fn bind_socket(
        &self,
        raw: Arc<dyn AsyncUdpSocket>,
        cx: &Arc<InboundCx>,
        stop: CancellationToken,
    ) -> BoundSocket<()> {
        Portal::bind_socket(&self.0, raw, cx, stop)
    }
    fn server_config(&self, state: &()) -> ServerConfig {
        Portal::server_config(&self.0, state)
    }
    fn connection(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
        state: (),
    ) -> concord_common::serve::ServeFuture {
        Portal::connection(self.0.clone(), incoming, peer, cx, state)
    }
}

impl Drop for Portal {
    fn drop(&mut self) {
        self.ctx.cancel.cancel();
    }
}
