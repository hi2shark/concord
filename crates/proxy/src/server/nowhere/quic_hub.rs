use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use concord_common::Tasks;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use crate::nowhere::DRAIN_HEADROOM;
use crate::nowhere::datagram::decode_udp_frame_owned;
use crate::nowhere::protocol::{MAX_FLOW_ID, udp_flow_id};
use crate::nowhere::reassembly::{DatagramReassembler, ReassemblyConfig, ReassemblyOutcome};

pub(super) struct BudgetedDatagram {
    pub(super) payload: Bytes,
    _permit: OwnedSemaphorePermit,
}

struct Route {
    sender: mpsc::Sender<BudgetedDatagram>,
    ready: Arc<AtomicBool>,
    cancel: CancellationToken,
}

struct State {
    routes: HashMap<u32, Route>,
    reassembly: DatagramReassembler<OwnedSemaphorePermit>,
}

pub(super) struct QuicHub {
    pub(super) connection: quinn::Connection,
    pub(super) server_initiated: bool,
    pub(super) cancel: CancellationToken,
    pub(super) draining: CancellationToken,
    state: std::sync::Mutex<State>,
    budget: Arc<Semaphore>,
    flow_permits: Arc<Semaphore>,
    drained: Notify,
}

pub(super) struct FlowPermit {
    permit: Option<OwnedSemaphorePermit>,
    hub: Arc<QuicHub>,
}

pub(super) struct UdpRoute {
    hub: Arc<QuicHub>,
    pub(super) id: u32,
    ready: Arc<AtomicBool>,
}

impl QuicHub {
    pub(super) fn new(
        connection: quinn::Connection,
        server_initiated: bool,
        tasks: &Tasks,
    ) -> Arc<Self> {
        let hub = Arc::new(Self {
            connection,
            server_initiated,
            cancel: CancellationToken::new(),
            draining: CancellationToken::new(),
            state: std::sync::Mutex::new(State {
                routes: HashMap::new(),
                reassembly: DatagramReassembler::new(ReassemblyConfig::default()),
            }),
            budget: Arc::new(Semaphore::new(super::UDP_BUDGET)),
            flow_permits: Arc::new(Semaphore::new(super::FLOW_LIMIT)),
            drained: Notify::new(),
        });
        let task = hub.clone();
        tasks.spawn(async move {
            task.dispatch().await;
            task.cancel.cancel();
            let mut state = concord_common::sync::lock(&task.state);
            for route in state.routes.values() {
                route.cancel.cancel();
            }
            state.routes.clear();
            state.reassembly.clear();
        });
        hub
    }

    async fn dispatch(&self) {
        let mut expiry = tokio::time::interval(super::REAPER_INTERVAL);
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => break,
                _ = expiry.tick() => {
                    concord_common::sync::lock(&self.state).reassembly.expire(std::time::Instant::now());
                }
                bytes = self.connection.read_datagram() => {
                    let Ok(bytes) = bytes else { break };
                    let Ok(frame) = decode_udp_frame_owned(bytes) else { continue };
                    let id = match &frame {
                        crate::nowhere::datagram::OwnedUdpFrame::Data { flow_id, .. }
                        | crate::nowhere::datagram::OwnedUdpFrame::Fragment { flow_id, .. }
                        | crate::nowhere::datagram::OwnedUdpFrame::Close { flow_id } => *flow_id,
                    };
                    let mut state = concord_common::sync::lock(&self.state);
                    if matches!(&frame, crate::nowhere::datagram::OwnedUdpFrame::Close { .. }) {
                        if let Some(route) = state.routes.remove(&id) {
                            route.cancel.cancel();
                        }
                        state.reassembly.remove_flow(id);
                        continue;
                    }
                    let Some(route) = state.routes.get(&id) else { continue };
                    if !route.ready.load(Ordering::Acquire) || route.cancel.is_cancelled() {
                        continue;
                    }
                    let sender = route.sender.clone();
                    let packet = match frame {
                        crate::nowhere::datagram::OwnedUdpFrame::Data { payload, .. } => {
                            Self::reserve(&self.budget, payload.len()).map(|permit| BudgetedDatagram { payload, _permit: permit })
                        }
                        crate::nowhere::datagram::OwnedUdpFrame::Fragment { fragment, .. } => {
                            match state.reassembly.push_with(id, fragment, std::time::Instant::now(), |size| Self::reserve(&self.budget, usize::from(size))) {
                                ReassemblyOutcome::Complete { payload, reservation, .. } => Some(BudgetedDatagram { payload, _permit: reservation }),
                                _ => None,
                            }
                        }
                        crate::nowhere::datagram::OwnedUdpFrame::Close { .. } => unreachable!(),
                    };
                    if let Some(packet) = packet {
                        let _ = sender.try_send(packet);
                    }
                }
            }
        }
    }

    pub(super) fn reserve(budget: &Arc<Semaphore>, size: usize) -> Option<OwnedSemaphorePermit> {
        let permit = budget
            .clone()
            .try_acquire_many_owned(u32::try_from(size.max(1)).ok()?)
            .ok()?;
        Some(permit)
    }

    pub(super) fn track_flow(self: &Arc<Self>) -> Option<FlowPermit> {
        let permit = self.flow_permits.clone().try_acquire_owned().ok()?;
        Some(FlowPermit {
            permit: Some(permit),
            hub: self.clone(),
        })
    }

    pub(super) async fn wait_drained(&self) {
        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.flow_permits.available_permits() == super::FLOW_LIMIT {
                return;
            }
            notified.await;
        }
    }

    pub(super) fn closed(&self) -> bool {
        self.connection.close_reason().is_some() || self.cancel.is_cancelled()
    }

    pub(super) fn flow_id(
        self: &Arc<Self>,
        raw: u64,
    ) -> Result<u32, crate::nowhere::protocol::ProtocolError> {
        let id = udp_flow_id(raw, self.server_initiated)?;
        if id > MAX_FLOW_ID {
            return Err(crate::nowhere::protocol::ProtocolError::InvalidFlow);
        }
        if self.draining.is_cancelled() {
            return Err(crate::nowhere::protocol::ProtocolError::InvalidFlow);
        }
        if raw >> 2 >= u64::from(MAX_FLOW_ID) - u64::from(DRAIN_HEADROOM) {
            self.draining.cancel();
            // The registration owner drops its FIFO entry immediately on draining.
        }
        Ok(id)
    }

    pub(super) fn register(
        self: &Arc<Self>,
        id: u32,
    ) -> Option<(UdpRoute, mpsc::Receiver<BudgetedDatagram>)> {
        self.connection.max_datagram_size()?;
        let (sender, receiver) = mpsc::channel(crate::nowhere::UDP_QUEUE);
        let ready = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel.child_token();
        let mut state = concord_common::sync::lock(&self.state);
        if state.routes.contains_key(&id) {
            return None;
        }
        state.routes.insert(
            id,
            Route {
                sender,
                ready: ready.clone(),
                cancel: cancel.clone(),
            },
        );
        Some((
            UdpRoute {
                hub: self.clone(),
                id,
                ready,
            },
            receiver,
        ))
    }

    pub(super) fn remove(&self, id: u32) {
        let mut state = concord_common::sync::lock(&self.state);
        if let Some(route) = state.routes.remove(&id) {
            route.cancel.cancel();
        }
        state.reassembly.remove_flow(id);
    }

    pub(super) fn close(&self) {
        self.cancel.cancel();
        self.connection.close(0u32.into(), b"shutdown");
    }
}

impl UdpRoute {
    pub(super) fn hub(&self) -> Arc<QuicHub> {
        self.hub.clone()
    }

    pub(super) fn activate(&self) {
        self.ready.store(true, Ordering::Release);
    }
}

impl Drop for UdpRoute {
    fn drop(&mut self) {
        self.hub.remove(self.id);
    }
}

impl BudgetedDatagram {
    pub(super) fn payload(&self) -> &[u8] {
        &self.payload
    }
}

impl Drop for FlowPermit {
    fn drop(&mut self) {
        drop(self.permit.take());
        self.hub.drained.notify_waiters();
    }
}
