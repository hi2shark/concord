use std::sync::Arc;

use bytes::Bytes;
use concord_common::Tasks;
use concord_common::serve::InboundCx;
use tokio::io::AsyncReadExt;
use tokio::time::Instant;

use super::ForwardCtx;
use super::io::Io;
use super::portal::Portal;
use super::quic_hub::{FlowPermit, QuicHub, UdpRoute};
use super::registry::Selected;
use crate::nowhere::protocol::{
    FlowRequest, SetupResult, TARGET_MAX_ENCODED_LEN, encode_flow_request_into, read_setup_result,
};
use crate::nowhere::udp_session::{QuicUdpControl, monitor_quic_udp};
use tokio::io::AsyncWriteExt;

pub(super) struct UdpRouteGuard(Option<UdpRoute>);

impl UdpRouteGuard {
    pub(super) fn new(route: UdpRoute) -> Self {
        Self(Some(route))
    }
}

impl std::ops::Deref for UdpRouteGuard {
    type Target = UdpRoute;

    #[allow(
        clippy::expect_used,
        reason = "the route is absent only while Drop is removing it"
    )]
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("active UDP route")
    }
}

impl Drop for UdpRouteGuard {
    fn drop(&mut self) {
        if let Some(route) = self.0.take() {
            let hub = route.hub();
            let id = route.id;
            drop(route);
            if let Ok(frame) = crate::nowhere::datagram::encode_udp_close(id) {
                let _ = hub.connection.send_datagram(Bytes::copy_from_slice(&frame));
            }
        }
    }
}

pub(super) struct EgressStream {
    pub(super) io: Option<Io>,
    pub(super) route: Option<UdpRouteGuard>,
    pub(super) datagrams: Option<tokio::sync::mpsc::Receiver<super::quic_hub::BudgetedDatagram>>,
    pub(super) connection: Option<quinn::Connection>,
    pub(super) control: Option<QuicUdpControl>,
    pub(super) flow_permit: Option<FlowPermit>,
}

impl EgressStream {
    #[allow(
        clippy::expect_used,
        reason = "TCP flows carry Io; QUIC UDP flows use the datagram transport"
    )]
    pub(super) fn into_io(self) -> Io {
        self.io.expect("QUIC UDP uses datagram transport")
    }
}

pub(super) async fn open(
    ctx: &ForwardCtx,
    request: FlowRequest<'_>,
    tasks: &Tasks,
) -> Result<EgressStream, SetupResult> {
    tokio::time::timeout(
        crate::nowhere::FLOW_SETUP_TIMEOUT,
        open_inner(ctx, request, tasks),
    )
    .await
    .map_err(|_| SetupResult::DialFailed)?
}

async fn open_inner(
    ctx: &ForwardCtx,
    request: FlowRequest<'_>,
    tasks: &Tasks,
) -> Result<EgressStream, SetupResult> {
    let registry = ctx.registry.as_ref().ok_or(SetupResult::InternalError)?;
    let selected = tokio::select! {
        _ = ctx.cancel.cancelled() => return Err(SetupResult::DialFailed),
        selected = registry.claim() => selected.ok_or(SetupResult::DialFailed)?,
    };
    match selected {
        Selected::Quic(hub) => open_quic(&hub, request, tasks).await,
        Selected::Tls(receiver) => {
            let io = receiver.await.map_err(|_| SetupResult::DialFailed)?;
            open_tls(io, request).await
        }
    }
}

async fn open_quic(
    hub: &Arc<QuicHub>,
    request: FlowRequest<'_>,
    tasks: &Tasks,
) -> Result<EgressStream, SetupResult> {
    let (mut send, mut recv) = hub
        .connection
        .open_bi()
        .await
        .map_err(|_| SetupResult::DialFailed)?;
    let flow_permit = hub.track_flow().ok_or(SetupResult::FlowLimit)?;
    let id = hub
        .flow_id(u64::from(send.id()))
        .map_err(|_| SetupResult::FlowLimit)?;
    let udp = matches!(request, FlowRequest::UdpSocket | FlowRequest::UdpTarget(_));
    let (route, datagrams) = if udp {
        match hub.register(id) {
            Some((route, datagrams)) => (Some(UdpRouteGuard::new(route)), Some(datagrams)),
            None => return Err(SetupResult::InternalError),
        }
    } else {
        (None, None)
    };
    let mut bytes = [0u8; TARGET_MAX_ENCODED_LEN + 1];
    let size =
        encode_flow_request_into(request, &mut bytes).map_err(|_| SetupResult::InvalidRequest)?;
    send.write_all(bytes.get(..size).unwrap_or(&[]))
        .await
        .map_err(|_| SetupResult::DialFailed)?;
    let result = read_setup_result(&mut recv)
        .await
        .map_err(|_| SetupResult::DialFailed)?;
    if result != SetupResult::Ready {
        return Err(result);
    }
    if udp {
        let control = monitor_quic_udp(tasks, send, recv);
        Ok(EgressStream {
            io: None,
            route,
            datagrams,
            connection: Some(hub.connection.clone()),
            control: Some(control),
            flow_permit: Some(flow_permit),
        })
    } else {
        Ok(EgressStream {
            io: Some(Io::new(recv, send)),
            route,
            datagrams,
            connection: Some(hub.connection.clone()),
            control: None,
            flow_permit: Some(flow_permit),
        })
    }
}

async fn open_tls(mut io: Io, request: FlowRequest<'_>) -> Result<EgressStream, SetupResult> {
    let mut bytes = [0u8; TARGET_MAX_ENCODED_LEN + 1];
    let size =
        encode_flow_request_into(request, &mut bytes).map_err(|_| SetupResult::InvalidRequest)?;
    io.writer
        .write_all(bytes.get(..size).unwrap_or(&[]))
        .await
        .map_err(|_| SetupResult::DialFailed)?;
    io.writer
        .flush()
        .await
        .map_err(|_| SetupResult::DialFailed)?;
    let result = read_setup_result(&mut io.reader)
        .await
        .map_err(|_| SetupResult::DialFailed)?;
    if result != SetupResult::Ready {
        return Err(result);
    }
    Ok(EgressStream {
        io: Some(io),
        route: None,
        datagrams: None,
        connection: None,
        control: None,
        flow_permit: None,
    })
}

pub(super) async fn serve_egress(portal: Arc<Portal>, mut io: Io, _cx: Arc<InboundCx>) {
    let Some(registry) = &portal.ctx.registry else {
        return;
    };
    let Some(permit) = registry.reserve_tls() else {
        let _ = io.writer.write_all(&[1]).await;
        let _ = io.writer.flush().await;
        return;
    };
    if tokio::time::timeout(portal.ctx.timeout, async {
        io.writer.write_all(&[0]).await?;
        io.writer.flush().await?;
        Ok::<_, std::io::Error>(())
    })
    .await
    .is_err()
    {
        return;
    }
    let expires_at = Instant::now() + super::TLS_STANDBY_TTL;
    let (claim, claimed) = tokio::sync::oneshot::channel();
    let _registration = registry.register_tls(claim, expires_at);
    let mut byte = [0u8; 1];
    let transfer = tokio::select! {
        biased;
        _ = portal.ctx.cancel.cancelled() => None,
        count = io.reader.read(&mut byte) => { let _ = count; None }
        transfer = claimed => transfer.ok(),
        _ = tokio::time::sleep_until(expires_at) => None,
    };
    let Some(transfer) = transfer else { return };
    io = io.with_permit(permit);
    if transfer.send(io).is_err() {
        return;
    }
    drop(_registration);
}
