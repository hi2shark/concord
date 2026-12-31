use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::task::Tasks;
use futures_util::future::BoxFuture;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

const TARGET: usize = 8;
const CREDIT_TAU: Duration = Duration::from_secs(1);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const BACKOFF_MIN: Duration = Duration::from_secs(3);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
const MAX_TTL: Duration = Duration::from_secs(27);
const TTL_MARGIN_FLOOR: Duration = Duration::from_millis(500);

type Transfer<P> = oneshot::Sender<P>;

struct State<P> {
    credit: f64,
    last_demand: Option<Instant>,
    cooldown_until: Option<Instant>,
    backoff: Duration,
    generation: u64,
    connecting: usize,
    last_publication: u64,
    ready: VecDeque<Ready<P>>,
}

impl<P> Default for State<P> {
    fn default() -> Self {
        Self {
            credit: 0.0,
            last_demand: None,
            cooldown_until: None,
            backoff: Duration::ZERO,
            generation: 0,
            connecting: 0,
            last_publication: 0,
            ready: VecDeque::new(),
        }
    }
}

struct Ready<P> {
    publication: u64,
    expires_at: Instant,
    claim: oneshot::Sender<Transfer<P>>,
}

impl<P> State<P> {
    fn demand(&mut self, now: Instant) -> usize {
        if let Some(last) = self.last_demand {
            self.credit *=
                (-now.duration_since(last).as_secs_f64() / CREDIT_TAU.as_secs_f64()).exp();
        }
        self.last_demand = Some(now);
        self.credit = (self.credit + 1.0).min(TARGET as f64);
        self.credit.floor() as usize
    }

    fn failed(&mut self, generation: u64, now: Instant) {
        if generation != self.generation || self.cooldown_until.is_some_and(|until| now < until) {
            return;
        }
        self.backoff = (self.backoff * 2).clamp(BACKOFF_MIN, BACKOFF_MAX);
        self.cooldown_until = Some(now + self.backoff);
        self.generation = self.generation.wrapping_add(1);
    }

    fn succeeded(&mut self) {
        if self.cooldown_until.take().is_some() {
            self.generation = self.generation.wrapping_add(1);
        }
        self.backoff = Duration::ZERO;
    }
}

struct Reservation<P> {
    state: Arc<Mutex<State<P>>>,
    published: bool,
}

impl<P> Reservation<P> {
    fn publish(
        &mut self,
        expires_at: Instant,
        shutdown: &CancellationToken,
    ) -> Option<oneshot::Receiver<Transfer<P>>> {
        let mut state = lock(&self.state);
        if shutdown.is_cancelled() || Instant::now() >= expires_at {
            return None;
        }
        let (claim, claimed) = oneshot::channel();
        state.connecting -= 1;
        self.published = true;
        state.succeeded();
        state.last_publication = state.last_publication.wrapping_add(1);
        let publication = state.last_publication;
        state.ready.push_back(Ready {
            publication,
            expires_at,
            claim,
        });
        Some(claimed)
    }
}

impl<P> Drop for Reservation<P> {
    fn drop(&mut self) {
        let mut state = lock(&self.state);
        if self.published {
            state.ready.retain(|entry| !entry.claim.is_closed());
        } else {
            state.connecting -= 1;
        }
    }
}

/// A connected, authenticated Vector carrier waiting for its first flow request.
pub(crate) trait PreparedFlow: Send + 'static {
    fn watch_byte<'a>(&'a mut self, byte: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>>;
    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>>;
}

/// The split TLS halves handed from a preparation task to a TCP or UDP flow.
pub(crate) struct TlsFlow {
    pub(crate) read: concord_common::BoxRead,
    pub(crate) write: concord_common::BoxWrite,
}

impl PreparedFlow for TlsFlow {
    fn watch_byte<'a>(&'a mut self, byte: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(self.read.read(byte))
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(self.write.shutdown())
    }
}

/// Demand-driven, FIFO standby inventory shared by all flows of one outbound.
pub(crate) struct Ember<P: PreparedFlow> {
    shutdown: CancellationToken,
    setup_timeout: Duration,
    ttl: Duration,
    tasks: Tasks,
    handles: Mutex<Vec<JoinHandle<()>>>,
    state: Arc<Mutex<State<P>>>,
}

impl<P: PreparedFlow> Ember<P> {
    pub(crate) fn new(
        shutdown: CancellationToken,
        setup_timeout: Duration,
        handshake_timeout: Duration,
        tasks: Tasks,
    ) -> Self {
        Self {
            shutdown,
            setup_timeout,
            ttl: standby_ttl(handshake_timeout),
            tasks,
            handles: Mutex::new(Vec::new()),
            state: Arc::new(Mutex::new(State::default())),
        }
    }

    /// Adds one demand credit and starts the missing preparations.
    ///
    /// The closure receives the reservation's setup deadline and is evaluated once per preparation,
    /// inside its task. It must clone all dialing context it needs.
    pub(crate) fn refill<F, Prep>(&self, prepare: Prep)
    where
        F: Future<Output = io::Result<P>> + Send + 'static,
        Prep: Fn(Instant) -> F + Send + Sync + 'static,
    {
        let deadline = Instant::now() + self.setup_timeout;
        let prepare = Arc::new(prepare);
        let ttl = self.ttl;
        let mut handles = lock(&self.handles);
        if self.shutdown.is_cancelled() {
            return;
        }
        handles.retain(|handle| !handle.is_finished());
        let (count, generation, deadline) = {
            let mut state = lock(&self.state);
            let now = Instant::now();
            let target = state.demand(now);
            if self.ttl.is_zero() || state.cooldown_until.is_some_and(|until| now < until) {
                return;
            }
            state
                .ready
                .retain(|entry| now < entry.expires_at && !entry.claim.is_closed());
            let count = target
                .saturating_sub(state.connecting + state.ready.len())
                .min(TARGET.saturating_sub(handles.len()));
            state.connecting += count;
            (count, state.generation, deadline)
        };
        for _ in 0..count {
            let reservation = Reservation {
                state: self.state.clone(),
                published: false,
            };
            let shutdown = self.shutdown.clone();
            let prepare = prepare.clone();
            let handle = self.tasks.spawn_to_end_join(async move {
                let prepared = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return,
                    result = prepare_before(deadline, |deadline| prepare(deadline)) => result,
                };
                let Some(Ok(flow)) = prepared else {
                    if !shutdown.is_cancelled() {
                        lock(&reservation.state).failed(generation, Instant::now());
                    }
                    return;
                };
                standby(flow, reservation, Instant::now() + ttl, &shutdown).await;
            });
            handles.push(handle);
        }
    }

    pub(crate) async fn claim(&self) -> Option<(P, u64)> {
        loop {
            let (claimed, publication) = {
                let mut state = lock(&self.state);
                let entry = state.ready.pop_front()?;
                if Instant::now() >= entry.expires_at {
                    continue;
                }
                let (transfer, claimed) = oneshot::channel();
                if entry.claim.send(transfer).is_err() {
                    continue;
                }
                (claimed, state.last_publication)
            };
            if let Ok(flow) = claimed.await {
                return Some((flow, publication));
            }
        }
    }

    pub(crate) fn invalidate(&self, publication: u64) {
        lock(&self.state)
            .ready
            .retain(|entry| entry.publication > publication);
    }

    pub(crate) fn clear(&self) {
        lock(&self.state).ready.clear();
    }
}

async fn prepare_before<F: Future, Prep: FnOnce(Instant) -> F>(
    deadline: Instant,
    prepare: Prep,
) -> Option<F::Output> {
    if Instant::now() >= deadline {
        return None;
    }
    let prepare = prepare(deadline);
    tokio::pin!(prepare);
    timeout_at(
        deadline,
        poll_fn(|cx| {
            if Instant::now() >= deadline {
                Poll::Pending
            } else {
                prepare.as_mut().poll(cx)
            }
        }),
    )
    .await
    .ok()
}

async fn standby<P: PreparedFlow>(
    mut flow: P,
    mut reservation: Reservation<P>,
    expires_at: Instant,
    shutdown: &CancellationToken,
) {
    if let Some(claimed) = reservation.publish(expires_at, shutdown) {
        let mut byte = [0];
        let transfer = tokio::select! {
            biased;
            _ = shutdown.cancelled() => None,
            _ = flow.watch_byte(&mut byte) => None,
            _ = sleep_until(expires_at) => None,
            result = claimed => result.ok(),
        };
        if let Some(transfer) = transfer
            && Instant::now() < expires_at
            && !shutdown.is_cancelled()
        {
            match transfer.send(flow) {
                Ok(()) => return,
                Err(returned) => flow = returned,
            }
        }
    }
    drop(reservation);
    let _ = timeout(CLOSE_TIMEOUT, flow.shutdown()).await;
}

fn standby_ttl(handshake_timeout: Duration) -> Duration {
    let margin = TTL_MARGIN_FLOOR.max(handshake_timeout / 10);
    if handshake_timeout > margin {
        (handshake_timeout - margin).min(MAX_TTL)
    } else {
        handshake_timeout / 2
    }
}

#[cfg(test)]
#[path = "ember_tests.rs"]
mod tests;
