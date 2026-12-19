use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::time::Instant;

use super::io::Io;
use super::quic_hub::QuicHub;

enum EntryKind {
    Quic(Arc<QuicHub>),
    Tls {
        claim: oneshot::Sender<oneshot::Sender<Io>>,
        expires_at: Instant,
    },
}

struct Entry {
    identity: Arc<()>,
    kind: EntryKind,
}

pub(in crate::server) struct EgressRegistry {
    queue: std::sync::Mutex<VecDeque<Entry>>,
    available: tokio::sync::Notify,
    pending: Arc<Semaphore>,
}

pub(super) struct Registration {
    registry: Arc<EgressRegistry>,
    identity: Arc<()>,
}

pub(super) enum Selected {
    Quic(Arc<QuicHub>),
    Tls(oneshot::Receiver<Io>),
}

impl EgressRegistry {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            queue: std::sync::Mutex::new(VecDeque::new()),
            available: tokio::sync::Notify::new(),
            pending: Arc::new(Semaphore::new(super::TLS_PENDING_MAX)),
        })
    }

    pub(super) fn reserve_tls(&self) -> Option<OwnedSemaphorePermit> {
        self.pending.clone().try_acquire_owned().ok()
    }

    pub(super) fn register_quic(self: &Arc<Self>, hub: Arc<QuicHub>) -> Registration {
        self.register(EntryKind::Quic(hub))
    }

    pub(super) fn register_tls(
        self: &Arc<Self>,
        claim: oneshot::Sender<oneshot::Sender<Io>>,
        expires_at: Instant,
    ) -> Registration {
        self.register(EntryKind::Tls { claim, expires_at })
    }

    fn register(self: &Arc<Self>, kind: EntryKind) -> Registration {
        let identity = Arc::new(());
        concord_common::sync::lock(&self.queue).push_back(Entry {
            identity: identity.clone(),
            kind,
        });
        self.available.notify_waiters();
        Registration {
            registry: self.clone(),
            identity,
        }
    }

    pub(super) async fn claim(&self) -> Option<Selected> {
        loop {
            let notified = self.available.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let selected = {
                let mut queue = concord_common::sync::lock(&self.queue);
                let mut selected = None;
                loop {
                    let Some(entry) = queue.pop_front() else {
                        break;
                    };
                    match entry.kind {
                        EntryKind::Quic(hub) => {
                            if hub.closed() || hub.draining.is_cancelled() {
                                continue;
                            }
                            queue.push_back(Entry {
                                identity: entry.identity,
                                kind: EntryKind::Quic(hub.clone()),
                            });
                            selected = Some(Selected::Quic(hub));
                            break;
                        }
                        EntryKind::Tls { claim, expires_at } if Instant::now() < expires_at => {
                            let (transfer, receiver) = oneshot::channel();
                            if claim.send(transfer).is_err() {
                                continue;
                            }
                            selected = Some(Selected::Tls(receiver));
                            break;
                        }
                        EntryKind::Tls { .. } => {}
                    }
                }
                selected
            };
            if let Some(selected) = selected {
                return Some(selected);
            }
            notified.await;
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        concord_common::sync::lock(&self.registry.queue)
            .retain(|entry| !Arc::ptr_eq(&entry.identity, &self.identity));
    }
}
