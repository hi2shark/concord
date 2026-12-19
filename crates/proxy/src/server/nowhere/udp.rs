use std::sync::Arc;

use concord_common::serve::{InboundCx, Peer};
use concord_common::{Address, InboundInfo, UdpFlow, UdpPayload, UdpReply};
use tokio::io::AsyncWriteExt;

use super::ForwardCtx;
use super::datagram_io::{QuicOutput, TlsInput, TlsOutput, recv_quic, send_tls};
use super::egress_stream::{EgressStream, UdpRouteGuard, open};
use super::io::Io;
use super::quic_hub::{BudgetedDatagram, UdpRoute};
use crate::nowhere::protocol::{
    DecodedFlowRequest, FlowRequest, SetupResult, Target, decode_target, encode_target_into,
};
use crate::nowhere::udp_session::{QuicUdpControl, monitor_quic_udp};

fn address(target: &Target) -> Address {
    match target {
        Target::Ip(address) => Address::Socket(*address),
        Target::Domain { host, port } => Address::new(host.as_str(), *port),
    }
}

impl DecodedFlowRequest {
    fn request(&self) -> FlowRequest<'_> {
        match self {
            Self::Tcp(target) => FlowRequest::Tcp(target),
            Self::UdpSocket => FlowRequest::UdpSocket,
            Self::UdpTarget(target) => FlowRequest::UdpTarget(target),
        }
    }
}

enum Input {
    Tls(TlsInput),
    Quic {
        _route: UdpRouteGuard,
        datagrams: tokio::sync::mpsc::Receiver<BudgetedDatagram>,
    },
}

impl Input {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Tls(input) => input.recv().await.ok().flatten(),
            Self::Quic { datagrams, .. } => recv_quic(datagrams).await,
        }
    }
}

enum Output {
    Tls(Arc<TlsOutput>),
    Quic(Arc<QuicOutput>),
}

enum FlowIo {
    Tls(Io),
    Quic {
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
}

impl FlowIo {
    async fn result(&mut self, result: SetupResult) -> std::io::Result<()> {
        match self {
            Self::Tls(io) => {
                io.writer.write_all(&[result as u8]).await?;
                io.writer.flush().await
            }
            Self::Quic { send, .. } => {
                send.write_all(&[result as u8]).await?;
                send.flush().await
            }
        }
    }

    async fn abort(&mut self) {
        match self {
            Self::Tls(io) => {
                let _ = io.writer.shutdown().await;
            }
            Self::Quic { send, recv } => {
                let _ = send.finish();
                let _ = recv.stop(0u32.into());
            }
        }
    }

    #[allow(
        clippy::expect_used,
        reason = "QUIC UDP setup registers its datagram route before Ready"
    )]
    fn start(
        self,
        route: Option<(UdpRouteGuard, tokio::sync::mpsc::Receiver<BudgetedDatagram>)>,
        morph: bool,
        tasks: &concord_common::Tasks,
    ) -> (Input, Output, Option<QuicUdpControl>) {
        match self {
            Self::Tls(io) => {
                let output = Arc::new(TlsOutput::new(io.writer, tasks));
                (
                    Input::Tls(TlsInput::new(io.reader)),
                    Output::Tls(output),
                    None,
                )
            }
            Self::Quic { send, recv } => {
                let (route, datagrams) = route.expect("QUIC UDP route");
                let output = Arc::new(QuicOutput::new(route.hub(), route.id, morph));
                let control = monitor_quic_udp(tasks, send, recv);
                (
                    Input::Quic {
                        _route: route,
                        datagrams,
                    },
                    Output::Quic(output),
                    Some(control),
                )
            }
        }
    }
}

pub(super) struct DirectReply {
    pub(super) inner: Arc<dyn UdpReply>,
    pub(super) socket: bool,
    pub(super) deadline: Deadline,
}

#[derive(Clone)]
pub(super) struct Deadline(Arc<std::sync::Mutex<tokio::time::Instant>>);

impl Deadline {
    pub(super) fn new() -> Self {
        Self(Arc::new(std::sync::Mutex::new(
            tokio::time::Instant::now() + super::UDP_IDLE,
        )))
    }
    fn touch(&self) {
        *concord_common::sync::lock(&self.0) = tokio::time::Instant::now() + super::UDP_IDLE;
    }
    pub(super) fn get(&self) -> tokio::time::Instant {
        *concord_common::sync::lock(&self.0)
    }
}

impl UdpReply for DirectReply {
    fn poll_write_back(
        &self,
        cx: &mut std::task::Context<'_>,
        payload: &[u8],
        from: &Address,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.socket {
            let result = self.inner.poll_write_back(cx, payload, from);
            if matches!(result, std::task::Poll::Ready(Ok(()))) {
                self.deadline.touch();
            }
            return result;
        }
        let target = match from {
            Address::Socket(address) => match Target::ip(*address) {
                Ok(target) => target,
                Err(error) => return std::task::Poll::Ready(Err(error.into())),
            },
            Address::Domain(host, port) => match Target::domain(host.as_str(), *port) {
                Ok(target) => target,
                Err(error) => return std::task::Poll::Ready(Err(error.into())),
            },
        };
        let mut frame = vec![0u8; crate::nowhere::protocol::TARGET_MAX_ENCODED_LEN + payload.len()];
        let Ok(size) = encode_target_into(&target, &mut frame) else {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "target too long",
            )));
        };
        frame.truncate(size);
        frame.extend_from_slice(payload);
        let result = self.inner.poll_write_back(cx, &frame, from);
        if matches!(result, std::task::Poll::Ready(Ok(()))) {
            self.deadline.touch();
        }
        result
    }
}

impl Output {
    async fn send(&self, payload: &[u8]) -> std::io::Result<()> {
        let output: &dyn UdpReply = match self {
            Self::Quic(output) => output.as_ref(),
            Self::Tls(output) => output.as_ref(),
        };
        std::future::poll_fn(|cx| output.poll_write_back(cx, payload, &Address::new("unused", 0)))
            .await
    }

    fn reply(&self) -> Arc<dyn UdpReply> {
        match self {
            Self::Tls(output) => output.clone(),
            Self::Quic(output) => output.clone(),
        }
    }
}

fn target<'a>(packet: &'a [u8], request: &DecodedFlowRequest) -> Option<(Address, &'a [u8])> {
    match request {
        DecodedFlowRequest::UdpSocket => {
            let (target, used) = decode_target(packet).ok()?;
            Some((address(&target), packet.get(used..)?))
        }
        DecodedFlowRequest::UdpTarget(target) => Some((address(target), packet)),
        DecodedFlowRequest::Tcp(_) => None,
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "the relay keeps both transport halves, flow metadata, and its control monitor"
)]
async fn direct(
    ctx: Arc<ForwardCtx>,
    mut input: Input,
    output: Output,
    control: Option<QuicUdpControl>,
    request: DecodedFlowRequest,
    inbound: InboundInfo,
    peer: Peer,
    cx: Arc<InboundCx>,
) {
    let deadline = Deadline::new();
    let reply: Arc<dyn UdpReply> = Arc::new(DirectReply {
        inner: output.reply(),
        socket: matches!(request, DecodedFlowRequest::UdpSocket),
        deadline: deadline.clone(),
    });
    let conn = concord_common::next_conn();
    let mut idle = Box::pin(tokio::time::sleep_until(deadline.get()));
    let closed = async {
        match &control {
            Some(control) => control.cancellation().cancelled().await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(closed);
    while !ctx.cancel.is_cancelled() {
        let packet = tokio::select! {
            _ = ctx.cancel.cancelled() => break,
            _ = &mut closed => break,
            _ = &mut idle => {
                let next = deadline.get();
                if next > tokio::time::Instant::now() { idle.as_mut().reset(next); continue; }
                break;
            }
            packet = input.recv() => packet,
        };
        let Some(packet) = packet else { break };
        let Some((dst, payload)) = target(&packet, &request) else {
            continue;
        };
        cx.handler.handle_udp(
            UdpFlow {
                inbound: &inbound,
                src: peer.src,
                conn,
                dst,
                dscp: 0,
            },
            UdpPayload::Owned(concord_common::PacketBuf::from_slice(payload)),
            &reply,
        );
        deadline.touch();
        idle.as_mut().reset(deadline.get());
    }
}

async fn bridge(
    ctx: Arc<ForwardCtx>,
    mut input: Input,
    output: Output,
    control: Option<QuicUdpControl>,
    request: DecodedFlowRequest,
    mut stream: EgressStream,
) {
    let out = stream
        .route
        .as_ref()
        .map(|route| Arc::new(QuicOutput::new(route.hub(), route.id, ctx.morph)));
    let mut target_write = None;
    let mut incoming = match (
        stream.route.take(),
        stream.datagrams.take(),
        stream.io.take(),
    ) {
        (Some(route), Some(datagrams), None) => Input::Quic {
            _route: route,
            datagrams,
        },
        (None, None, Some(io)) => {
            target_write = Some(io.writer);
            Input::Tls(TlsInput::new(io.reader))
        }
        _ => return,
    };
    let target_control = stream.control.take();
    let input_closed = async {
        match &control {
            Some(control) => control.cancellation().cancelled().await,
            None => std::future::pending().await,
        }
    };
    let target_closed = async {
        match &target_control {
            Some(control) => control.cancellation().cancelled().await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(input_closed, target_closed);
    let mut idle = Box::pin(tokio::time::sleep(super::UDP_IDLE));
    loop {
        tokio::select! {
            _ = ctx.cancel.cancelled() => break,
            _ = &mut input_closed => break,
            _ = &mut target_closed => break,
            packet = input.recv() => {
                let Some(packet) = packet else { break };
                if target(&packet, &request).is_none() { continue }
                let sent = match (&mut target_write, &out) {
                    (Some(writer), None) => send_tls(writer, &packet).await,
                    (None, Some(output)) => output.send(&packet),
                    _ => break,
                };
                if sent.is_err() { break; }
                idle.as_mut().reset(tokio::time::Instant::now() + super::UDP_IDLE);
            }
            packet = incoming.recv() => {
                let Some(packet) = packet else { break };
                if output.send(&packet).await.is_err() {
                    break;
                }
                idle.as_mut().reset(tokio::time::Instant::now() + super::UDP_IDLE);
            }
            _ = &mut idle => break,
        }
    }
    if let Some(writer) = &mut target_write {
        let _ = writer.shutdown().await;
    }
}

pub(super) async fn serve_udp(
    ctx: Arc<ForwardCtx>,
    io: Io,
    request: DecodedFlowRequest,
    inbound: InboundInfo,
    peer: Peer,
    cx: Arc<InboundCx>,
    route: Option<(UdpRoute, tokio::sync::mpsc::Receiver<BudgetedDatagram>)>,
) {
    serve_udp_inner(ctx, FlowIo::Tls(io), request, inbound, peer, cx, route).await;
}

#[allow(
    clippy::too_many_arguments,
    reason = "QUIC UDP keeps concrete streams alongside the shared inbound flow context"
)]
pub(super) async fn serve_quic_udp(
    ctx: Arc<ForwardCtx>,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    request: DecodedFlowRequest,
    inbound: InboundInfo,
    peer: Peer,
    cx: Arc<InboundCx>,
    route: Option<(UdpRoute, tokio::sync::mpsc::Receiver<BudgetedDatagram>)>,
) {
    serve_udp_inner(
        ctx,
        FlowIo::Quic { send, recv },
        request,
        inbound,
        peer,
        cx,
        route,
    )
    .await;
}

async fn serve_udp_inner(
    ctx: Arc<ForwardCtx>,
    mut transport: FlowIo,
    request: DecodedFlowRequest,
    mut inbound: InboundInfo,
    peer: Peer,
    cx: Arc<InboundCx>,
    route: Option<(UdpRoute, tokio::sync::mpsc::Receiver<BudgetedDatagram>)>,
) {
    let route = route.map(|(route, datagrams)| (UdpRouteGuard::new(route), datagrams));
    if let Some((route, _)) = &route {
        route.activate();
    }
    inbound.tcp_carried = route.is_none();
    let _permit = match ctx.flows.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            let _ = transport.result(SetupResult::FlowLimit).await;
            transport.abort().await;
            return;
        }
    };
    if ctx.registry.is_none() {
        if transport.result(SetupResult::Ready).await.is_ok() {
            let (input, output, control) = transport.start(route, ctx.morph, &cx.tasks);
            direct(ctx, input, output, control, request, inbound, peer, cx).await;
        } else {
            transport.abort().await;
        }
        return;
    }
    let stream = match open(&ctx, request.request(), &cx.tasks).await {
        Ok(stream) => stream,
        Err(error) => {
            let _ = transport.result(error).await;
            transport.abort().await;
            return;
        }
    };
    if let Some(route) = &stream.route {
        route.activate();
    }
    if transport.result(SetupResult::Ready).await.is_ok() {
        let (input, output, control) = transport.start(route, ctx.morph, &cx.tasks);
        bridge(ctx, input, output, control, request, stream).await;
    } else {
        transport.abort().await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        clippy::expect_used,
        clippy::unwrap_used,
        reason = "the regression test runs a loopback QUIC endpoint"
    )]

    use std::sync::Arc;
    use std::time::Duration;

    use concord_common::Tasks;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::super::quic_hub::QuicHub;
    use super::{Input, UdpRouteGuard};

    #[tokio::test]
    async fn quic_close_datagram_ends_input_while_control_stream_stays_open() {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.cert.der().clone()],
                certificate.signing_key.into(),
            )
            .unwrap();
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(crypto)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.cert.der().clone()).unwrap();
        let client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let remote = server.local_addr().unwrap();
        let connecting = client
            .connect_with(client_config, remote, "localhost")
            .unwrap();
        let accepted = server.accept();
        let (peer, accepted) =
            tokio::join!(connecting, async { accepted.await.unwrap().await.unwrap() });
        let peer = peer.unwrap();

        let tracker = TaskTracker::new();
        let stop = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let hub = QuicHub::new(accepted, false, &tasks);
        let (route, datagrams) = hub.register(1).unwrap();
        route.activate();
        let mut input = Input::Quic {
            _route: UdpRouteGuard::new(route),
            datagrams,
        };
        let (_control_send, _control_recv) = peer.open_bi().await.unwrap();
        let close = crate::nowhere::datagram::encode_udp_close(1).unwrap();
        peer.send_datagram(close.to_vec().into()).unwrap();

        assert!(
            tokio::time::timeout(Duration::from_secs(2), input.recv())
                .await
                .expect("UDP_FRAME_CLOSE did not end the Portal input")
                .is_none()
        );

        drop(input);
        hub.close();
        peer.close(0u32.into(), b"test complete");
        stop.cancel();
        tracker.close();
        tokio::time::timeout(Duration::from_secs(2), tracker.wait())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), client.wait_idle())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), server.wait_idle())
            .await
            .unwrap();
    }
}
