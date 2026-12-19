use std::sync::Arc;

use concord_common::serve::{InboundCx, Peer};
use concord_common::{Address, InboundInfo};
use tokio::io::AsyncWriteExt;

use super::ForwardCtx;
use super::egress_stream::open;
use super::io::{Io, direct_tcp, relay};
use super::quic_hub::QuicHub;
use crate::nowhere::protocol::{
    DecodedFlowRequest, FlowRequest, SetupResult, Target, write_setup_result,
};

fn address(target: &Target) -> Address {
    match target {
        Target::Ip(address) => Address::Socket(*address),
        Target::Domain { host, port } => Address::new(host.as_str(), *port),
    }
}

pub(super) async fn tcp(
    ctx: Arc<ForwardCtx>,
    mut io: Io,
    target: crate::nowhere::protocol::Target,
    inbound: InboundInfo,
    peer: Peer,
    cx: Arc<InboundCx>,
    connection: Option<quinn::Connection>,
) {
    let target_address = address(&target);
    let permit = match ctx.flows.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            let _ = write_setup_result(&mut io.writer, SetupResult::FlowLimit).await;
            let _ = io.writer.flush().await;
            return;
        }
    };
    let mut io = io.with_permit(permit);
    if ctx.registry.is_none() {
        let _ = write_setup_result(&mut io.writer, SetupResult::Ready).await;
        let _ = io.writer.flush().await;
        let _ = direct_tcp(inbound, peer.src, target_address, io, connection, cx).await;
        return;
    }
    let mut stream = match open(&ctx, FlowRequest::Tcp(&target), &cx.tasks).await {
        Ok(stream) => stream,
        Err(result) => {
            let _ = write_setup_result(&mut io.writer, result).await;
            let _ = io.writer.flush().await;
            return;
        }
    };
    let _ = write_setup_result(&mut io.writer, SetupResult::Ready).await;
    let _ = io.writer.flush().await;
    let connection = stream.connection.clone();
    let _flow_permit = stream.flow_permit.take();
    let target = stream.into_io();
    let target_read = target.reader;
    let target_write = target.writer;
    let cancel = ctx.cancel.clone();
    let moving = relay(io.reader, io.writer, target_read, target_write, cancel);
    tokio::pin!(moving);
    tokio::select! {
        _ = moving => {}
        closed = async move { match connection { Some(conn) => conn.closed().await, None => std::future::pending().await } } => { let _ = closed; }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "QUIC flow identity, peer metadata, and inbound context are all required"
)]
pub(super) async fn quic(
    ctx: Arc<ForwardCtx>,
    hub: Arc<QuicHub>,
    flow_id: u32,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    inbound: InboundInfo,
    peer: Peer,
    cx: Arc<InboundCx>,
) {
    let request = tokio::time::timeout(
        ctx.timeout,
        crate::nowhere::protocol::read_flow_request(&mut recv, ctx.udp_target),
    )
    .await
    .ok()
    .and_then(|result| result.ok());
    let Some(request) = request else {
        let _ = send.write_all(&[SetupResult::InvalidRequest as u8]).await;
        let _ = send.finish();
        return;
    };
    let route = if matches!(
        request,
        DecodedFlowRequest::UdpSocket | DecodedFlowRequest::UdpTarget(_)
    ) {
        match hub.register(flow_id) {
            Some((route, datagrams)) => Some((route, datagrams)),
            None => {
                let _ = send.write_all(&[SetupResult::InternalError as u8]).await;
                let _ = send.finish();
                return;
            }
        }
    } else {
        None
    };
    match request {
        DecodedFlowRequest::Tcp(target) => {
            let io = Io::new(recv, send);
            tcp(
                ctx.clone(),
                io,
                target,
                inbound,
                peer,
                cx,
                Some(hub.connection.clone()),
            )
            .await
        }
        request => {
            super::udp::serve_quic_udp(ctx, send, recv, request, inbound, peer, cx, route).await
        }
    }
}
