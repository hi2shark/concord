mod datagram_io;
mod egress;
mod egress_stream;
mod io;
mod portal;
mod quic_hub;
mod registry;
mod request;
mod udp;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use tokio_util::sync::CancellationToken;

use super::{ServerEnv, ServerError};
use concord_config::listener::ListenerKind;

pub(super) const TLS_STANDBY_TTL: std::time::Duration = std::time::Duration::from_secs(120);
pub(super) const TLS_PENDING_MAX: usize = 128;
pub(super) const FLOW_LIMIT: usize = 1024;
pub(super) const UDP_BUDGET: usize = 4 * 1024 * 1024;
pub(super) const REAPER_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
pub(super) const RECONNECT_DELAY: std::time::Duration = std::time::Duration::from_secs(3);
pub(super) const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
pub(super) const UDP_IDLE: std::time::Duration = std::time::Duration::from_secs(120);

pub(super) struct ForwardCtx {
    pub(super) registry: Option<Arc<registry::EgressRegistry>>,
    pub(super) cancel: CancellationToken,
    pub(super) flows: Arc<tokio::sync::Semaphore>,
    pub(super) udp_target: bool,
    pub(super) morph: bool,
    pub(super) timeout: std::time::Duration,
}

impl ForwardCtx {
    fn new(
        registry: Option<Arc<registry::EgressRegistry>>,
        udp_target: bool,
        morph: bool,
        timeout: std::time::Duration,
    ) -> Self {
        Self {
            registry,
            cancel: CancellationToken::new(),
            flows: Arc::new(tokio::sync::Semaphore::new(FLOW_LIMIT)),
            udp_target,
            morph,
            timeout,
        }
    }
}

pub(super) fn build(
    kind: &ListenerKind,
    env: &mut ServerEnv<'_>,
) -> Result<Option<concord_common::serve::Protocol>, ServerError> {
    match kind {
        ListenerKind::Nowhere(server) => {
            let portal = Arc::new(portal::Portal::new(server, env)?);
            use concord_config::listener::NowherePortalNet;
            let stream: Option<Arc<dyn concord_common::serve::StreamService>> = match server.net {
                NowherePortalNet::Tcp | NowherePortalNet::Both => {
                    Some(Arc::new(portal::SharedPortal(portal.clone())))
                }
                NowherePortalNet::Udp => None,
            };
            let udp = match server.net {
                NowherePortalNet::Udp | NowherePortalNet::Both => {
                    Some(concord_common::serve::OnUdp::Endpoint(
                        super::quic::endpoint(portal::SharedPortal(portal)),
                    ))
                }
                NowherePortalNet::Tcp => None,
            };
            Ok(Some(concord_common::serve::Protocol {
                kind: concord_common::InboundKind::Nowhere,
                stream,
                udp,
            }))
        }
        _ => Ok(None),
    }
}

pub(super) fn build_background(
    kind: &ListenerKind,
    env: &ServerEnv<'_>,
    routing_mark: u32,
) -> Result<Option<concord_common::serve::BackgroundServiceHandle>, ServerError> {
    match kind {
        ListenerKind::NowhereEgress(server) => {
            Ok(Some(concord_common::serve::BackgroundServiceHandle::new(
                egress::Egress::new(server, env, routing_mark)?,
                env.sockets.cloned(),
            )))
        }
        _ => Ok(None),
    }
}
