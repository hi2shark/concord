#![allow(clippy::expect_used, reason = "test assertions and fixture setup")]

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use concord_common::task::Tasks;
use futures_util::future::BoxFuture;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::*;

const LIMIT: Duration = Duration::from_secs(3);

fn fixture(
    setup: Duration,
    handshake: Duration,
) -> (Ember<TlsFlow>, CancellationToken, TaskTracker) {
    let tracker = TaskTracker::new();
    let shutdown = CancellationToken::new();
    let tasks = Tasks::current(tracker.clone(), shutdown.clone());
    (
        Ember::new(shutdown.clone(), setup, handshake, tasks),
        shutdown,
        tracker,
    )
}

fn stream() -> (TlsFlow, DuplexStream) {
    let (stream, peer) = tokio::io::duplex(64);
    let (read, write) = tokio::io::split(stream);
    (
        TlsFlow {
            read: Box::new(read),
            write: Box::new(write),
        },
        peer,
    )
}

fn pending<T: 'static>() -> BoxFuture<'static, T> {
    Box::pin(std::future::pending())
}

async fn ready_count<P: PreparedFlow>(ember: &Ember<P>) -> usize {
    lock(&ember.state).ready.len()
}

async fn wait_ready<P: PreparedFlow>(ember: &Ember<P>, count: usize) {
    timeout(LIMIT, async {
        while ready_count(ember).await != count {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("standbys did not reach the expected count");
}

async fn finish<P: PreparedFlow>(ember: &Ember<P>, tracker: &TaskTracker) {
    close(ember, Instant::now() + LIMIT).await;
    tracker.close();
    tracker.wait().await;
}

#[allow(
    clippy::await_holding_lock,
    reason = "the test polls its owned join handles while excluding concurrent refill"
)]
async fn close<P: PreparedFlow>(ember: &Ember<P>, deadline: Instant) {
    ember.shutdown.cancel();
    ember.clear();
    let mut handles = lock(&ember.handles);
    if timeout_at(deadline, drain(&mut handles)).await.is_err() {
        for handle in handles.iter_mut() {
            handle.abort();
        }
        drain(&mut handles).await;
    }
}

async fn drain(handles: &mut Vec<tokio::task::JoinHandle<()>>) {
    poll_fn(|cx| {
        let mut pending = false;
        handles.retain_mut(|handle| {
            let done = Pin::new(handle).poll(cx).is_ready();
            pending |= !done;
            !done
        });
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
}

async fn inject(ember: &Ember<TlsFlow>) -> DuplexStream {
    let (peer_tx, mut peer_rx) = tokio::sync::mpsc::unbounded_channel();
    let expected = ready_count(ember).await + 1;
    {
        let mut state = lock(&ember.state);
        state.credit = expected.saturating_sub(1) as f64;
        state.last_demand = None;
    }
    ember.refill(move |_| {
        let (flow, peer) = stream();
        let _ = peer_tx.send(peer);
        async move { Ok(flow) }
    });
    wait_ready(ember, expected).await;
    timeout(LIMIT, peer_rx.recv())
        .await
        .expect("prepared peer")
        .expect("prepared peer")
}

#[test]
fn credit_decays_saturates_and_floors() {
    let mut state = State::<TlsFlow>::default();
    let now = Instant::now();
    assert_eq!(state.demand(now), 1);
    assert_eq!(state.demand(now), 2);
    assert_eq!(state.demand(now + CREDIT_TAU), 1);
    assert!((state.credit - (1.0 + 2.0 / std::f64::consts::E)).abs() < 1e-12);
    for _ in 0..20 {
        state.demand(now + CREDIT_TAU);
    }
    assert_eq!(state.credit, TARGET as f64);
    assert_eq!(state.demand(now + Duration::from_secs(100)), 1);
}

#[test]
fn ttl_uses_margin_floor_half_timeout_and_cap() {
    for (handshake, expected) in [
        (Duration::from_nanos(1), Duration::ZERO),
        (Duration::from_millis(1), Duration::from_micros(500)),
        (Duration::from_millis(500), Duration::from_millis(250)),
        (Duration::from_millis(501), Duration::from_millis(1)),
        (Duration::from_millis(1000), Duration::from_millis(500)),
        (Duration::from_secs(3), Duration::from_millis(2500)),
        (Duration::from_secs(9), Duration::from_millis(8100)),
        (Duration::from_secs(30), MAX_TTL),
        (Duration::from_secs(120), MAX_TTL),
    ] {
        assert_eq!(standby_ttl(handshake), expected);
    }
}

#[test]
fn backoff_coalesces_and_generation_guards_stale_results() {
    let mut state = State::<TlsFlow>::default();
    let mut now = Instant::now();
    for seconds in [3, 6, 12, 24, 30, 30] {
        let generation = state.generation;
        state.failed(generation, now);
        let until = now + Duration::from_secs(seconds);
        assert_eq!(state.cooldown_until, Some(until));
        state.failed(generation, now + Duration::from_millis(1));
        state.failed(generation, until);
        assert_eq!(state.cooldown_until, Some(until));
        now = until;
    }
    let stale = state.generation;
    state.succeeded();
    assert_eq!(state.backoff, Duration::ZERO);
    state.failed(stale, now);
    assert!(state.cooldown_until.is_none());
    state.failed(state.generation, now);
    assert_eq!(state.cooldown_until, Some(now + BACKOFF_MIN));
}

#[test]
fn same_batch_completion_order_controls_backoff_reset() {
    let now = Instant::now();
    let mut state = State::<TlsFlow>::default();
    let generation = state.generation;
    state.succeeded();
    assert_eq!(state.generation, generation);
    state.failed(generation, now);
    state.succeeded();
    state.failed(generation, now);
    assert_eq!(state.backoff, Duration::ZERO);
    assert!(state.cooldown_until.is_none());

    let mut state = State::<TlsFlow>::default();
    let generation = state.generation;
    state.failed(generation, now);
    state.succeeded();
    state.failed(generation, now);
    assert!(state.cooldown_until.is_none());
    assert_eq!(state.backoff, Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn concurrent_refills_reserve_at_most_target() {
    let (ember, _shutdown, tracker) = fixture(LIMIT, LIMIT);
    let calls = Arc::new(AtomicUsize::new(0));
    for _ in 0..32 {
        let calls = calls.clone();
        ember.refill(move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            async { std::future::pending::<io::Result<TlsFlow>>().await }
        });
    }
    timeout(LIMIT, async {
        while calls.load(Ordering::SeqCst) != TARGET {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("preparations started");
    assert_eq!(calls.load(Ordering::SeqCst), TARGET);
    assert_eq!(lock(&ember.state).connecting, TARGET);
    assert_eq!(lock(&ember.handles).len(), TARGET);
    finish(&ember, &tracker).await;
    assert_eq!(lock(&ember.state).connecting, 0);
}

#[tokio::test(start_paused = true)]
async fn preparation_receives_the_reservation_deadline() {
    let (ember, _shutdown, tracker) = fixture(Duration::from_secs(7), LIMIT);
    let observed = Arc::new(Mutex::new(None));
    let before = Instant::now();
    ember.refill({
        let observed = observed.clone();
        move |deadline| {
            *lock(&observed) = Some(deadline);
            async { std::future::pending::<io::Result<TlsFlow>>().await }
        }
    });
    let after = Instant::now();
    tokio::task::yield_now().await;
    let deadline = lock(&observed).expect("reservation deadline");
    assert!(deadline >= before + Duration::from_secs(7));
    assert!(deadline <= after + Duration::from_secs(7));
    finish(&ember, &tracker).await;
}

#[tokio::test]
async fn preparation_that_starts_after_budget_never_runs() {
    let (ember, _shutdown, tracker) = fixture(Duration::from_millis(10), LIMIT);
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    ember.refill(move |_| {
        observed.fetch_add(1, Ordering::SeqCst);
        async { std::future::pending::<io::Result<TlsFlow>>().await }
    });
    std::thread::sleep(Duration::from_millis(20));
    timeout(LIMIT, async {
        while lock(&ember.state).connecting != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reservation release");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(lock(&ember.state).backoff, BACKOFF_MIN);
    finish(&ember, &tracker).await;
}

#[tokio::test(start_paused = true)]
async fn failure_backoff_suppresses_refill_and_success_recovers() {
    let (ember, _shutdown, tracker) = fixture(LIMIT, LIMIT);
    let fail = Arc::new(AtomicUsize::new(1));
    let calls = Arc::new(AtomicUsize::new(0));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let prepare = {
        let fail = fail.clone();
        let calls = calls.clone();
        let peers = peers.clone();
        move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            let fail = fail.load(Ordering::SeqCst) != 0;
            let peers = peers.clone();
            async move {
                if fail {
                    Err(io::Error::other("dial failed"))
                } else {
                    let (flow, peer) = stream();
                    lock(&peers).push(peer);
                    Ok(flow)
                }
            }
        }
    };
    let prepare = Arc::new(prepare);
    ember.refill({
        let prepare = prepare.clone();
        move |deadline| prepare(deadline)
    });
    timeout(LIMIT, async {
        while lock(&ember.state).cooldown_until.is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("failure recorded");
    assert_eq!(lock(&ember.state).backoff, BACKOFF_MIN);
    ember.refill({
        let prepare = prepare.clone();
        move |deadline| prepare(deadline)
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    lock(&ember.state).cooldown_until = Some(Instant::now());
    fail.store(0, Ordering::SeqCst);
    ember.refill({
        let prepare = prepare.clone();
        move |deadline| prepare(deadline)
    });
    wait_ready(&ember, 3).await;
    assert_eq!(lock(&ember.state).backoff, Duration::ZERO);
    assert!(lock(&ember.state).cooldown_until.is_none());
    finish(&ember, &tracker).await;
}

#[tokio::test]
async fn fifo_claims_transfer_each_flow_once_with_its_publication() {
    let (ember, _shutdown, tracker) = fixture(LIMIT, LIMIT);
    let mut peers = Vec::new();
    for _ in 0..3 {
        peers.push(inject(&ember).await);
    }
    let mut publications = Vec::new();
    for (index, mut peer) in peers.into_iter().enumerate() {
        let (mut flow, publication) = ember.claim().await.expect("ready flow");
        publications.push(publication);
        flow.write.write_u8(index as u8).await.expect("write");
        flow.write.flush().await.expect("flush");
        assert_eq!(peer.read_u8().await.expect("read"), index as u8);
        drop(flow);
        assert_eq!(peer.read(&mut [0]).await.expect("eof"), 0);
    }
    assert_eq!(publications, vec![3, 3, 3]);
    assert!(ember.claim().await.is_none());
    finish(&ember, &tracker).await;
}

#[tokio::test]
async fn concurrent_claims_never_deliver_the_same_standby_twice() {
    let (ember, _shutdown, tracker) = fixture(LIMIT, LIMIT);
    let ember = Arc::new(ember);
    let mut peers = Vec::new();
    for _ in 0..TARGET {
        peers.push(inject(&ember).await);
    }
    let mut claims = tokio::task::JoinSet::new();
    for id in 0..TARGET * 4 {
        let claim_ember = ember.clone();
        claims.spawn(async move { claim_ember.claim().await.map(|(flow, _)| (flow, id)) });
    }
    let mut hits = 0;
    while let Some(result) = claims.join_next().await {
        if let Some((mut flow, id)) = result.expect("claim task") {
            hits += 1;
            flow.write.write_u8(id as u8).await.expect("write");
            flow.write.flush().await.expect("flush");
        }
    }
    assert_eq!(hits, TARGET);
    let mut seen = [false; TARGET * 4];
    for mut peer in peers {
        let id = peer.read_u8().await.expect("claim byte") as usize;
        assert!(!seen[id]);
        seen[id] = true;
        assert_eq!(peer.read(&mut [0]).await.expect("eof"), 0);
    }
    finish(&ember, &tracker).await;
}

#[tokio::test]
async fn unexpected_byte_and_eof_retire_standbys() {
    for bytes in [vec![1], Vec::new()] {
        let (ember, _shutdown, tracker) = fixture(LIMIT, LIMIT);
        let mut peer = inject(&ember).await;
        peer.write_all(&bytes).await.expect("peer write");
        if bytes.is_empty() {
            peer.shutdown().await.expect("peer shutdown");
        }
        wait_ready(&ember, 0).await;
        assert_eq!(peer.read(&mut [0]).await.expect("close"), 0);
        assert!(ember.claim().await.is_none());
        finish(&ember, &tracker).await;
    }
}

#[tokio::test(start_paused = true)]
async fn expiry_retires_without_claiming() {
    let (ember, _shutdown, tracker) = fixture(LIMIT, Duration::from_millis(20));
    let mut peer = inject(&ember).await;
    sleep(Duration::from_millis(10)).await;
    assert_eq!(peer.read(&mut [0]).await.expect("close"), 0);
    wait_ready(&ember, 0).await;
    assert!(ember.claim().await.is_none());
    finish(&ember, &tracker).await;
}

#[tokio::test]
async fn invalidate_uses_claim_time_watermark_and_preserves_later_and_inflight() {
    let (ember, _shutdown, tracker) = fixture(LIMIT, LIMIT);
    let mut first = inject(&ember).await;
    let mut second = inject(&ember).await;
    let (release_tx, release_rx) = oneshot::channel();
    let release_rx = Arc::new(Mutex::new(Some(release_rx)));
    let (later_tx, mut later_rx) = tokio::sync::mpsc::unbounded_channel();
    {
        let mut state = lock(&ember.state);
        state.credit = 2.0;
        state.last_demand = None;
    }
    ember.refill({
        let release_rx = release_rx.clone();
        move |_| {
            let release_rx = release_rx.clone();
            let later_tx = later_tx.clone();
            async move {
                let release_rx = lock(&release_rx).take().expect("release receiver");
                release_rx.await.expect("release");
                let (flow, peer) = stream();
                let _ = later_tx.send(peer);
                Ok(flow)
            }
        }
    });
    let (_, publication) = ember.claim().await.expect("first");
    assert_eq!(publication, 2);
    ember.invalidate(publication);
    assert_eq!(ready_count(&ember).await, 0);
    release_tx.send(()).expect("release delayed preparation");
    wait_ready(&ember, 1).await;
    let _later_peer = later_rx.recv().await.expect("later peer");
    let (mut flow, later) = ember.claim().await.expect("later publication");
    assert!(later > publication);
    flow.write.write_u8(b'x').await.expect("write");
    assert_eq!(first.read(&mut [0]).await.expect("first closed"), 0);
    assert_eq!(second.read(&mut [0]).await.expect("second closed"), 0);
    finish(&ember, &tracker).await;
}

#[tokio::test]
async fn cancellation_of_a_claim_releases_the_standby() {
    let (ember, _shutdown, tracker) = fixture(LIMIT, LIMIT);
    let mut peer = inject(&ember).await;
    {
        let claim = ember.claim();
        tokio::pin!(claim);
        assert!(poll_fn(|cx| Poll::Ready(claim.as_mut().poll(cx).is_pending())).await);
    }
    assert_eq!(peer.read(&mut [0]).await.expect("closed"), 0);
    assert!(ember.claim().await.is_none());
    finish(&ember, &tracker).await;
}

#[tokio::test]
async fn clear_drops_standbys_synchronously() {
    let (ember, _shutdown, tracker) = fixture(LIMIT, LIMIT);
    let mut peer = inject(&ember).await;
    ember.clear();
    assert_eq!(ready_count(&ember).await, 0);
    assert_eq!(peer.read(&mut [0]).await.expect("closed"), 0);
    finish(&ember, &tracker).await;
}

struct Stalled {
    shutdowns: Arc<AtomicUsize>,
}

impl PreparedFlow for Stalled {
    fn watch_byte<'a>(&'a mut self, _byte: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        pending()
    }

    fn shutdown(&mut self) -> BoxFuture<'_, io::Result<()>> {
        self.shutdowns.fetch_add(1, Ordering::SeqCst);
        pending()
    }
}

#[tokio::test(start_paused = true)]
async fn retirement_bounds_tls_shutdown_and_releases_reservation() {
    let tracker = TaskTracker::new();
    let shutdown = CancellationToken::new();
    let tasks = Tasks::current(tracker.clone(), shutdown.clone());
    let ember = Ember::<Stalled>::new(shutdown, LIMIT, LIMIT, tasks);
    let shutdowns = Arc::new(AtomicUsize::new(0));
    let observed = shutdowns.clone();
    ember.refill(move |_| {
        let observed = observed.clone();
        async move {
            Ok(Stalled {
                shutdowns: observed,
            })
        }
    });
    wait_ready(&ember, 1).await;
    ember.clear();
    sleep(CLOSE_TIMEOUT + Duration::from_millis(1)).await;
    assert_eq!(shutdowns.load(Ordering::SeqCst), 1);
    assert_eq!(ready_count(&ember).await, 0);
    assert_eq!(lock(&ember.state).connecting, 0);
    finish(&ember, &tracker).await;
}

#[tokio::test(start_paused = true)]
async fn forced_close_aborts_stalled_shutdown_and_drains_tasks() {
    let tracker = TaskTracker::new();
    let shutdown = CancellationToken::new();
    let tasks = Tasks::current(tracker.clone(), shutdown.clone());
    let ember = Ember::<Stalled>::new(shutdown, LIMIT, LIMIT, tasks);
    ember.refill(|_| async {
        Ok(Stalled {
            shutdowns: Arc::new(AtomicUsize::new(0)),
        })
    });
    wait_ready(&ember, 1).await;
    ember.clear();
    sleep(Duration::from_millis(1)).await;
    close(&ember, Instant::now()).await;
    assert!(lock(&ember.handles).is_empty());
    assert_eq!(ready_count(&ember).await, 0);
    tracker.close();
    tracker.wait().await;
}
