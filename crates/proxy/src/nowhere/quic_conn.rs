use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use std::time::Instant;

use bytes::Bytes;
use concord_common::sync::lock;
use concord_quic::{DatagramHub, QuicStream, SharedConn};
use quinn::SendStream;
use quinn::crypto::rustls::HandshakeData;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

use super::datagram::{OwnedUdpFrame, decode_udp_frame_owned};
use super::morph;
use super::protocol::{
    self, AuthTransport, ConnectionRole, FlowRequest, SetupResult, TARGET_MAX_ENCODED_LEN,
    encode_flow_request_into, read_setup_result, udp_flow_id,
};
use super::reassembly::{DatagramReassembler, ReassemblyConfig, ReassemblyOutcome};
use super::{CONN_WINDOW, DATAGRAM_BUFFER, DRAIN_HEADROOM, Shared, UDP_QUEUE};

const REAPER_INTERVAL: Duration = Duration::from_secs(1);
const ROLE_VIOLATION: u32 = 1;

struct Route {
    sender: mpsc::Sender<BudgetedDatagram>,
    ready: AtomicBool,
}

pub(crate) struct BudgetedDatagram {
    pub(crate) payload: Bytes,
    _permit: OwnedSemaphorePermit,
}

struct HubState {
    routes: HashMap<u32, Route>,
    reassembly: DatagramReassembler<OwnedSemaphorePermit>,
    closed: bool,
}

impl Default for HubState {
    fn default() -> Self {
        HubState {
            routes: HashMap::new(),
            reassembly: DatagramReassembler::new(ReassemblyConfig::default()),
            closed: false,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Hub {
    state: Arc<Mutex<HubState>>,
    budget: Arc<Semaphore>,
}

impl Default for Hub {
    fn default() -> Self {
        Hub {
            state: Arc::new(Mutex::new(HubState::default())),
            budget: Arc::new(Semaphore::new(DATAGRAM_BUFFER)),
        }
    }
}

impl Hub {
    fn register(
        self: &Arc<Self>,
        id: u32,
    ) -> io::Result<(UdpRoute, mpsc::Receiver<BudgetedDatagram>)> {
        let (sender, receiver) = mpsc::channel(UDP_QUEUE);
        let mut state = lock(&self.state);
        if state.closed || state.routes.contains_key(&id) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "nowhere UDP route already closed",
            ));
        }
        state.routes.insert(
            id,
            Route {
                sender,
                ready: AtomicBool::new(false),
            },
        );
        Ok((
            UdpRoute {
                hub: self.clone(),
                id,
            },
            receiver,
        ))
    }

    fn remove(&self, id: u32) {
        let mut state = lock(&self.state);
        state.routes.remove(&id);
        state.reassembly.remove_flow(id);
    }

    pub(crate) fn close_route(&self, id: u32) {
        self.remove(id);
    }

    pub(crate) fn close_all(&self) {
        let mut state = lock(&self.state);
        state.closed = true;
        state.routes.clear();
        state.reassembly.clear();
    }
}

impl DatagramHub for Hub {
    fn close_all(&self) {
        Hub::close_all(self);
    }

    fn dispatch(&self, datagram: &Bytes) {
        let Ok(frame) = decode_udp_frame_owned(datagram.clone()) else {
            return;
        };
        let (id, payload, close) = match frame {
            OwnedUdpFrame::Data { flow_id, payload } => (flow_id, Some(payload), false),
            OwnedUdpFrame::Fragment { flow_id, fragment } => {
                let mut state = lock(&self.state);
                let Some(route) = state.routes.get(&flow_id) else {
                    return;
                };
                if !route.ready.load(Ordering::Acquire) {
                    return;
                }
                let HubState {
                    routes, reassembly, ..
                } = &mut *state;
                let budget = self.budget.clone();
                let outcome = reassembly.push_with(flow_id, fragment, Instant::now(), |len| {
                    budget.try_acquire_many_owned(u32::from(len).max(1)).ok()
                });
                let Some(route) = routes.get(&flow_id) else {
                    return;
                };
                let packet = match outcome {
                    ReassemblyOutcome::Complete {
                        payload,
                        reservation,
                        ..
                    } => BudgetedDatagram {
                        payload,
                        _permit: reservation,
                    },
                    _ => return,
                };
                let sender = route.sender.clone();
                drop(state);
                let _ = sender.try_send(packet);
                return;
            }
            OwnedUdpFrame::Close { flow_id } => (flow_id, None, true),
        };
        let mut state = lock(&self.state);
        if close {
            state.routes.remove(&id);
            state.reassembly.remove_flow(id);
            return;
        }
        let Some(route) = state.routes.get(&id) else {
            return;
        };
        if !route.ready.load(Ordering::Acquire) {
            return;
        }
        if let Some(payload) = payload {
            let Ok(permit) = self
                .budget
                .clone()
                .try_acquire_many_owned(u32::try_from(payload.len()).unwrap_or(u32::MAX).max(1))
            else {
                return;
            };
            let _ = route.sender.try_send(BudgetedDatagram {
                payload,
                _permit: permit,
            });
        }
    }
}

pub(crate) struct Live {
    pub(crate) shared: SharedConn<Hub>,
    pub(crate) hub: Arc<Hub>,
    pub(crate) draining: CancellationToken,
}

impl Live {
    pub(crate) async fn establish(
        shared: &Shared,
        cx: &concord_common::DialCx<'_>,
    ) -> io::Result<Arc<Self>> {
        let endpoint = morph::morph_endpoint_config(shared.morph.is_some())?;
        let limit = super::setup_limit(shared.timeout, cx);
        let quic = tokio::time::timeout(limit, shared.link.connect_any_endpoint(cx, endpoint))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        verify_nw3(&quic.conn)?;
        let hub = Arc::new(Hub::default());
        let shared = SharedConn::new(quic, Hub::clone(&hub));
        let reaper_hub = hub.clone();
        let reaper_conn = shared.quic.conn.clone();
        shared.quic.tasks.spawn(async move {
            let mut ticker = tokio::time::interval(REAPER_INTERVAL);
            loop {
                tokio::select! {
                    _ = reaper_conn.closed() => break,
                    _ = ticker.tick() => {
                        lock(&reaper_hub.state).reassembly.expire(Instant::now());
                    }
                }
            }
        });
        Ok(Arc::new(Live {
            shared,
            hub,
            draining: CancellationToken::new(),
        }))
    }

    pub(crate) fn alive(&self) -> bool {
        self.shared.alive()
    }

    pub(crate) fn available(&self) -> bool {
        self.alive() && !self.draining.is_cancelled()
    }

    pub(crate) fn reserve_flow_id(&self, raw: u64) -> Result<u32, protocol::ProtocolError> {
        let id = protocol::udp_flow_id(raw, false)?;
        if self.draining.is_cancelled() {
            return Err(protocol::ProtocolError::InvalidFlow);
        }
        if raw >> 2 >= u64::from(protocol::MAX_FLOW_ID) - u64::from(DRAIN_HEADROOM) {
            self.draining.cancel();
        }
        Ok(id)
    }

    pub(crate) fn close(&self) {
        self.shared.close();
        self.hub.close_all();
    }
}

fn verify_nw3(conn: &quinn::Connection) -> io::Result<()> {
    let handshake = conn
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .ok_or_else(|| io::Error::other("nowhere QUIC handshake data unavailable"))?;
    if handshake.protocol.as_deref() == Some(b"nw3".as_slice()) {
        Ok(())
    } else {
        Err(io::Error::other("nowhere peer did not negotiate nw3"))
    }
}

pub(crate) struct UdpRoute {
    hub: Arc<Hub>,
    id: u32,
}

impl UdpRoute {
    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    pub(crate) fn activate(&self) {
        if let Some(route) = lock(&self.hub.state).routes.get(&self.id) {
            route.ready.store(true, Ordering::Release);
        }
    }

    pub(crate) fn close(&self) {
        self.hub.close_route(self.id);
    }
}

impl Drop for UdpRoute {
    fn drop(&mut self) {
        self.hub.remove(self.id);
    }
}

pub(crate) struct QuicFlow {
    pub(crate) send: SendStream,
    pub(crate) recv: quinn::RecvStream,
    pub(crate) live: Arc<Live>,
    pub(crate) udp: Option<UdpRoute>,
    pub(crate) incoming: mpsc::Receiver<BudgetedDatagram>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum FlowOpenError {
    #[error(transparent)]
    OpenBi(io::Error),
    #[error(transparent)]
    Setup(io::Error),
}

impl From<FlowOpenError> for io::Error {
    fn from(error: FlowOpenError) -> Self {
        match error {
            FlowOpenError::OpenBi(error) | FlowOpenError::Setup(error) => error,
        }
    }
}

pub(crate) async fn open_flow(
    live: Arc<Live>,
    shared: &Shared,
    cx: &concord_common::DialCx<'_>,
    request: FlowRequest<'_>,
    first: bool,
) -> Result<QuicFlow, FlowOpenError> {
    let conn = live.shared.quic.conn.clone();
    let limit = super::setup_limit(shared.timeout, cx);
    let (mut send, mut recv) = tokio::time::timeout(limit, conn.open_bi())
        .await
        .map_err(|_| FlowOpenError::OpenBi(io::Error::from(io::ErrorKind::TimedOut)))?
        .map_err(|error| FlowOpenError::OpenBi(protocol_io(error)))?;
    let result = async {
        live.reserve_flow_id(send.id().into())
            .map_err(protocol_io)?;
        let (udp, incoming) = match request {
            FlowRequest::UdpSocket | FlowRequest::UdpTarget(_) => {
                let id = udp_flow_id(send.id().into(), false).map_err(protocol_io)?;
                let (route, incoming) = live.hub.register(id)?;
                (Some(route), Some(incoming))
            }
            FlowRequest::Tcp(_) => (None, None),
        };
        let mut start = Vec::with_capacity(TARGET_MAX_ENCODED_LEN + 17);
        if first {
            let mut exporter = [0u8; 32];
            conn.export_keying_material(&mut exporter, protocol::AUTH_EXPORTER_LABEL, b"")
                .map_err(|err| io::Error::other(format!("nowhere exporter failed: {err:?}")))?;
            start.extend_from_slice(
                &shared
                    .credentials
                    .auth_frame(ConnectionRole::Vector, AuthTransport::Quic, &exporter)
                    .map_err(protocol_io)?,
            );
        }
        let offset = start.len();
        start.resize(offset + TARGET_MAX_ENCODED_LEN + 1, 0);
        let used = encode_flow_request_into(request, start.get_mut(offset..).unwrap_or_default())
            .map_err(protocol_io)?;
        start.truncate(offset + used);
        send.write_all(&start).await.map_err(protocol_io)?;
        let result = read_setup_result(&mut recv).await.map_err(protocol_io)?;
        if result != SetupResult::Ready {
            return Err(setup_error(result));
        }
        if first {
            conn.set_receive_window(CONN_WINDOW.try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "nowhere receive window too large",
                )
            })?);
            shared
                .link
                .tasks
                .spawn(monitor_role_direction(conn.clone()));
        }
        let udp = udp.inspect(|route| {
            route.activate();
        });
        Ok(QuicFlow {
            send,
            recv,
            live,
            udp,
            incoming: incoming.unwrap_or_else(|| mpsc::channel(1).1),
        })
    }
    .await;
    result.map_err(FlowOpenError::Setup)
}

async fn monitor_role_direction(monitor: quinn::Connection) {
    // A zero local uni-stream limit resolves `accept_uni` without closing the connection.
    let violation = tokio::select! {
        result = monitor.accept_bi() => result.is_ok(),
        result = monitor.accept_uni() => match result {
            Ok(_) => true,
            Err(_) => monitor.accept_bi().await.is_ok(),
        },
    };
    if violation {
        monitor.close(
            quinn::VarInt::from_u32(ROLE_VIOLATION),
            b"role direction violation",
        );
    }
}

fn setup_error(result: SetupResult) -> io::Error {
    match result {
        SetupResult::Ready => io::Error::other("nowhere setup unexpectedly ready"),
        SetupResult::InvalidRequest => {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid nowhere request")
        }
        SetupResult::FlowLimit => {
            io::Error::new(io::ErrorKind::ConnectionRefused, "nowhere flow limit")
        }
        SetupResult::DialFailed => io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "nowhere target dial failed",
        ),
        SetupResult::InternalError => io::Error::other("nowhere portal internal error"),
    }
}

fn protocol_io(err: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("nowhere protocol: {err}"))
}

pub(crate) struct QuicTcpStream {
    inner: QuicStream,
    conn: quinn::Connection,
}

impl QuicTcpStream {
    pub(crate) fn new(send: SendStream, recv: quinn::RecvStream, live: Arc<Live>) -> Self {
        let hold: Box<dyn Send + Sync> = Box::new(live.clone());
        QuicTcpStream {
            inner: QuicStream::new(send, recv, hold),
            conn: live.shared.quic.conn.clone(),
        }
    }
}

impl AsyncRead for QuicTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if poll_closed(&self.conn, cx) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if poll_closed(&self.conn, cx) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if poll_closed(&self.conn, cx) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if poll_closed(&self.conn, cx) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl concord_common::Stream for QuicTcpStream {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (concord_common::BoxRead, concord_common::BoxWrite) {
        let QuicTcpStream { inner, conn } = *self;
        let (read, write) = Box::new(inner).into_split();
        (
            Box::new(QuicRead {
                inner: read,
                conn: conn.clone(),
            }),
            Box::new(QuicWrite { inner: write, conn }),
        )
    }
}

struct QuicRead {
    inner: concord_common::BoxRead,
    conn: quinn::Connection,
}

impl AsyncRead for QuicRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if poll_closed(&self.conn, cx) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

struct QuicWrite {
    inner: concord_common::BoxWrite,
    conn: quinn::Connection,
}

impl AsyncWrite for QuicWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if poll_closed(&self.conn, cx) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if poll_closed(&self.conn, cx) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if poll_closed(&self.conn, cx) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn poll_closed(conn: &quinn::Connection, _cx: &mut Context<'_>) -> bool {
    conn.close_reason().is_some()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "the tests talk to a loopback endpoint directly"
)]
mod tests {
    use concord_quic::QuicConn;
    use concord_tls::{TlsOptions, TrustStore};
    use quinn::crypto::rustls::QuicClientConfig;

    use super::*;
    use crate::testing::{Tracked, quic_server, settled};

    async fn pair() -> (QuicConn, quinn::Connection, Tracked) {
        let (server, port) = quic_server(b"nw3", |socket| socket);
        let options = TlsOptions {
            server_name: Some("localhost".to_string()),
            skip_cert_verify: true,
            ..TlsOptions::default()
        };
        let tls =
            concord_tls::quic_client_config(&options, TrustStore::new(b"", Vec::new()), &["nw3"])
                .unwrap();
        let tracked = Tracked::new();
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(0u32.into());
        let mut config =
            quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        config.transport_config(Arc::new(transport));
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(config);
        let remote = format!("127.0.0.1:{port}").parse().unwrap();
        let (conn, server) = tokio::join!(endpoint.connect(remote, "localhost").unwrap(), async {
            server.accept().await.unwrap().await
        });
        let conn = conn.unwrap();
        let server = server.unwrap();
        (
            QuicConn::new(conn, endpoint, tracked.tasks.clone()),
            server,
            tracked,
        )
    }

    #[test]
    fn stream_id_headroom_starts_draining_without_closing_the_connection() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (quic, _server, _tracked) = pair().await;
            let shared = SharedConn::new(quic, Hub::default());
            let live = Live {
                hub: shared.hub.clone(),
                shared,
                draining: CancellationToken::new(),
            };
            assert!(live.available());
            let raw = u64::from(protocol::MAX_FLOW_ID - DRAIN_HEADROOM) << 2;
            assert_eq!(
                live.reserve_flow_id(raw).unwrap(),
                protocol::MAX_FLOW_ID - DRAIN_HEADROOM + 1
            );
            assert!(live.alive());
            assert!(!live.available());
            assert!(live.reserve_flow_id(raw + 4).is_err());
        });
    }

    #[tokio::test]
    async fn normal_connection_close_preserves_its_close_reason() {
        let (quic, server, _tracked) = pair().await;
        let monitor = tokio::spawn(monitor_role_direction(quic.conn.clone()));
        server.close(0u32.into(), b"finished");
        let reason = quic.conn.closed().await;
        settled(monitor).await;
        assert!(matches!(
            reason,
            quinn::ConnectionError::ApplicationClosed(reason)
                if reason.error_code.into_inner() == 0 && reason.reason.as_ref() == b"finished"
        ));
    }

    #[tokio::test]
    async fn a_peer_opened_stream_still_closes_with_role_violation() {
        let (quic, server, _tracked) = pair().await;
        let monitor = tokio::spawn(monitor_role_direction(quic.conn.clone()));
        let (mut send, _recv) = server.open_bi().await.unwrap();
        send.write_all(b"x").await.unwrap();
        send.finish().unwrap();
        let reason = server.closed().await;
        settled(monitor).await;
        assert!(matches!(
            reason,
            quinn::ConnectionError::ApplicationClosed(reason)
                if reason.error_code.into_inner() == u64::from(ROLE_VIOLATION)
                    && reason.reason.as_ref() == b"role direction violation"
        ));
    }
}
