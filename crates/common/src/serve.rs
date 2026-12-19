//! What a protocol server implements for the listener that accepts its connections and
//! receives its datagrams. The listener owns the sockets, the ports and the reloads; the
//! server owns the protocol and hands each flow it opens to [`InboundCx::handler`].

use std::any::Any;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;

use crate::addr::Address;
use crate::flow::FlowHandler;
use crate::meta::{InboundInfo, InboundKind, Special};
use crate::outbound::SocketFactory;
use crate::packet::PacketBuf;
use crate::task::Tasks;

pub type ServeFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// How long a client has to finish its handshake once it has connected, so idle clients
/// on an `allow-lan` port cannot hold descriptors.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// A protocol server as a listener runs it: on its TCP port, its UDP port, or both.
#[derive(Clone)]
pub struct Protocol {
    pub kind: InboundKind,
    pub stream: Option<Arc<dyn StreamService>>,
    pub udp: Option<OnUdp>,
}

#[derive(Clone)]
pub enum OnUdp {
    /// Each datagram on its own, through the listener's socket.
    Datagram(Arc<dyn DatagramService>),
    /// The socket whole.
    Endpoint(UdpEndpointService),
}

impl Protocol {
    pub fn datagram(&self) -> Option<&Arc<dyn DatagramService>> {
        match &self.udp {
            Some(OnUdp::Datagram(service)) => Some(service),
            _ => None,
        }
    }
}

/// The listener a connection or datagram arrived at.
pub struct InboundCx {
    pub name: Arc<str>,
    pub special: Option<Arc<Special>>,
    pub handler: Arc<dyn FlowHandler>,
    /// Work that outlives the handshake, such as a stream that carries UDP, runs here.
    pub tasks: Tasks,
}

impl InboundCx {
    /// `local` is the address the listener accepted on, which `IN-PORT` matches.
    pub fn inbound(
        &self,
        kind: InboundKind,
        local: SocketAddr,
        user: Option<Arc<str>>,
    ) -> InboundInfo {
        InboundInfo {
            kind,
            name: self.name.clone(),
            addr: Some(local),
            user,
            host: false,
            user_agent: None,
            special: self.special.clone(),
            tcp_carried: false,
        }
    }
}

/// Both ends of an accepted connection, IPv4-mapped addresses unmapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub src: SocketAddr,
    pub local: SocketAddr,
}

pub trait StreamService: Send + Sync + 'static {
    /// Runs the handshake of one accepted connection and hands its flow on. The listener
    /// bounds the returned future; what runs past the handshake goes onto `cx.tasks`.
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture;
}

/// A datagram protocol served on the listener's own UDP socket.
pub trait DatagramService: Send + Sync + 'static {
    /// Unframes one datagram from `client` in place, leaving the payload in `packet`.
    /// `None` drops it: it did not authenticate or did not parse.
    fn open(&self, packet: &mut PacketBuf, client: SocketAddr) -> Option<Opened>;
}

/// Whether a running UDP endpoint accepted a reloaded service on its existing socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReloadOutcome {
    Applied,
    Rebind,
}

/// Typed reload callback returned by [`UdpEndpoint::start`]; dropping it stops the endpoint.
pub type UdpReload<S> = Box<dyn Fn(Arc<S>, Arc<InboundCx>) -> ReloadOutcome + Send + Sync>;

/// Socket whose receiver becomes ready after the descriptor is dropped.
pub struct HeldUdp {
    socket: UdpSocket,
    _release: oneshot::Sender<()>,
}

impl HeldUdp {
    pub fn new(socket: UdpSocket) -> (Self, oneshot::Receiver<()>) {
        let (_release, released) = oneshot::channel();
        (Self { socket, _release }, released)
    }

    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }
}

pub type StartedUdp<R> = (R, UdpServe);

pub struct UdpServe(ServeFuture, Option<oneshot::Receiver<()>>);

impl UdpServe {
    /// Port cleanup runs within the service task.
    pub fn in_task(run: ServeFuture) -> Self {
        Self(run, None)
    }

    /// Other tasks can hold the socket after the service task exits.
    pub fn with_release(run: ServeFuture, released: oneshot::Receiver<()>) -> Self {
        Self(run, Some(released))
    }

    pub fn into_parts(self) -> (ServeFuture, Option<oneshot::Receiver<()>>) {
        (self.0, self.1)
    }
}

/// A service whose lifetime is a listener's, but which opens and owns its sockets. Egress
/// listeners have no bind address for the listener layer to reconcile.
pub trait BackgroundService: Send + Sync + 'static {
    fn start(
        self: Arc<Self>,
        cx: Arc<InboundCx>,
        sockets: Option<&Arc<dyn SocketFactory>>,
    ) -> io::Result<StartedBackgroundService<Self>>;

    fn local_addrs(&self) -> Vec<SocketAddr> {
        Vec::new()
    }
}

pub struct StartedBackgroundService<S: BackgroundService + ?Sized> {
    pub reload: BackgroundReload<S>,
    pub serve: UdpServe,
}

/// `Applied` keeps the running service and updates its flow context; `Rebind` stops it before
/// the replacement starts. The next service is the same concrete type as `Self`.
pub type BackgroundReload<S> = Box<dyn Fn(&Arc<S>, Arc<InboundCx>) -> ReloadOutcome + Send + Sync>;

type BackgroundErasedReload = Box<dyn Fn(&dyn Any, Arc<InboundCx>) -> ReloadOutcome + Send + Sync>;

struct ErasedStartedBackground {
    reload: BackgroundErasedReload,
    serve: UdpServe,
}

trait ErasedBackground: Send + Sync {
    fn as_any(&self) -> &dyn Any;

    fn start(
        &self,
        cx: Arc<InboundCx>,
        sockets: Option<&Arc<dyn SocketFactory>>,
    ) -> io::Result<ErasedStartedBackground>;

    fn local_addrs(&self) -> Vec<SocketAddr>;
}

impl<S: BackgroundService> ErasedBackground for Arc<S> {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn start(
        &self,
        cx: Arc<InboundCx>,
        sockets: Option<&Arc<dyn SocketFactory>>,
    ) -> io::Result<ErasedStartedBackground> {
        let StartedBackgroundService { reload, serve } = self.clone().start(cx, sockets)?;
        let reload = Box::new(
            move |next: &dyn Any, cx| match next.downcast_ref::<Arc<S>>() {
                Some(next) => reload(next, cx),
                None => ReloadOutcome::Rebind,
            },
        );
        Ok(ErasedStartedBackground { reload, serve })
    }

    fn local_addrs(&self) -> Vec<SocketAddr> {
        (**self).local_addrs()
    }
}

/// A configured background service, kept in a listener definition until its run starts.
#[derive(Clone)]
pub struct BackgroundServiceHandle {
    service: Arc<dyn ErasedBackground>,
    sockets: Option<Arc<dyn SocketFactory>>,
}

impl BackgroundServiceHandle {
    pub fn new<S: BackgroundService>(service: S, sockets: Option<Arc<dyn SocketFactory>>) -> Self {
        Self::from_arc(Arc::new(service), sockets)
    }

    pub fn from_arc<S: BackgroundService>(
        service: Arc<S>,
        sockets: Option<Arc<dyn SocketFactory>>,
    ) -> Self {
        Self {
            service: Arc::new(service),
            sockets,
        }
    }

    pub fn start(&self, cx: Arc<InboundCx>) -> io::Result<RunningBackgroundService> {
        let cancel = cx.tasks.child_token();
        let _cancel = cancel.clone().drop_guard();
        let (service_tasks, scope) = cx.tasks.child_scope(cancel.clone());
        let service_cx = Arc::new(InboundCx {
            name: cx.name.clone(),
            special: cx.special.clone(),
            handler: cx.handler.clone(),
            tasks: service_tasks.clone(),
        });
        let ErasedStartedBackground { reload, serve } =
            match self.service.start(service_cx, self.sockets.as_ref()) {
                Ok(started) => started,
                Err(err) => {
                    cancel.cancel();
                    scope.close();
                    return Err(err);
                }
            };
        let (serve, released) = serve.into_parts();
        let serving_cancel = cancel.clone();
        let guard = cancel.clone();
        let task = cx.tasks.spawn(async move {
            let _cancel = guard.drop_guard();
            crate::task::until_cancelled(&serving_cancel, serve).await;
        });
        Ok(RunningBackgroundService {
            reload,
            cancel,
            _cancel,
            tasks: service_tasks,
            scope,
            task,
            local_addrs: self.service.local_addrs(),
            released,
        })
    }
}

pub struct RunningBackgroundService {
    reload: BackgroundErasedReload,
    cancel: CancellationToken,
    _cancel: DropGuard,
    tasks: Tasks,
    scope: TaskTracker,
    task: JoinHandle<()>,
    local_addrs: Vec<SocketAddr>,
    released: Option<oneshot::Receiver<()>>,
}

impl RunningBackgroundService {
    pub fn reload(&self, next: &BackgroundServiceHandle, cx: Arc<InboundCx>) -> ReloadOutcome {
        let cx = Arc::new(InboundCx {
            name: cx.name.clone(),
            special: cx.special.clone(),
            handler: cx.handler.clone(),
            tasks: self.tasks.clone(),
        });
        (self.reload)(next.service.as_any(), cx)
    }

    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    pub async fn stop(self) {
        self.cancel.cancel();
        let _ = self.task.await;
        self.scope.close();
        self.scope.wait().await;
        if let Some(released) = self.released {
            let _ = released.await;
        }
    }
}

/// A protocol that takes the listener's UDP socket whole (QUIC servers, Mieru UDP): it reads
/// and writes the socket itself and owns in-place reloads through the [`UdpReload`] handle.
pub trait UdpEndpoint: Send + Sync + Sized + 'static {
    fn start(
        self: Arc<Self>,
        socket: std::net::UdpSocket,
        cx: Arc<InboundCx>,
    ) -> io::Result<StartedUdp<UdpReload<Self>>>;
}

/// Type-erased UDP endpoint service handed from a protocol builder to the listener layer.
#[derive(Clone)]
pub struct UdpEndpointService(Arc<dyn ErasedEndpoint>);

impl UdpEndpointService {
    pub fn new<S: UdpEndpoint>(service: S) -> Self {
        Self(Arc::new(Arc::new(service)))
    }

    pub fn start(
        &self,
        socket: std::net::UdpSocket,
        cx: Arc<InboundCx>,
    ) -> io::Result<StartedUdp<RunningUdpEndpoint>> {
        self.0.start(socket, cx)
    }
}

type ErasedReload = Box<dyn Fn(&dyn Any, Arc<InboundCx>) -> ReloadOutcome + Send + Sync>;

/// Live handle to a started [`UdpEndpointService`]; dropping it closes the endpoint.
pub struct RunningUdpEndpoint(ErasedReload);

impl RunningUdpEndpoint {
    pub fn reload(&self, next: &UdpEndpointService, cx: Arc<InboundCx>) -> ReloadOutcome {
        (self.0)(next.0.as_any(), cx)
    }
}

trait ErasedEndpoint: Send + Sync {
    fn as_any(&self) -> &dyn Any;

    fn start(
        &self,
        socket: std::net::UdpSocket,
        cx: Arc<InboundCx>,
    ) -> io::Result<StartedUdp<RunningUdpEndpoint>>;
}

impl<S: UdpEndpoint> ErasedEndpoint for Arc<S> {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn start(
        &self,
        socket: std::net::UdpSocket,
        cx: Arc<InboundCx>,
    ) -> io::Result<StartedUdp<RunningUdpEndpoint>> {
        let (reload, serve) = self.clone().start(socket, cx)?;
        let handle = RunningUdpEndpoint(Box::new(move |next, cx| {
            match next.downcast_ref::<Arc<S>>() {
                Some(next) => reload(next.clone(), cx),
                None => ReloadOutcome::Rebind,
            }
        }));
        Ok((handle, serve))
    }
}

pub struct Opened {
    pub dst: Address,
    pub user: Option<Arc<str>>,
    pub seal: Arc<dyn DatagramSeal>,
    /// [`UdpFlow::conn`](crate::UdpFlow::conn) of the session the datagram belongs to.
    pub conn: u64,
}

/// Frames the replies of one client session.
pub trait DatagramSeal: Send + Sync + 'static {
    /// The datagram that carries `payload`, the reply from `from`, back to the client.
    fn seal(&self, payload: &[u8], from: &Address) -> io::Result<PacketBuf>;
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::flow::UdpReply;
    use crate::meta::{FlowMeta, UdpFlow};
    use crate::packet::UdpPayload;
    use crate::stream::BoxStream;
    use tokio::sync::watch;

    struct NullHandler;

    impl FlowHandler for NullHandler {
        fn handle_tcp(&self, _meta: FlowMeta, _stream: BoxStream) {}
        fn handle_udp(
            &self,
            _flow: UdpFlow<'_>,
            _payload: UdpPayload<'_>,
            _reply: &Arc<dyn UdpReply>,
        ) {
        }
    }

    fn test_cx(name: &str) -> Arc<InboundCx> {
        Arc::new(InboundCx {
            name: Arc::from(name),
            special: None,
            handler: Arc::new(NullHandler),
            tasks: Tasks::current(Default::default(), Default::default()),
        })
    }

    struct EpA {
        key: u64,
        reloads: Arc<AtomicUsize>,
    }

    impl UdpEndpoint for EpA {
        fn start(
            self: Arc<Self>,
            _socket: std::net::UdpSocket,
            _cx: Arc<InboundCx>,
        ) -> io::Result<StartedUdp<UdpReload<Self>>> {
            let key = self.key;
            let reloads = self.reloads.clone();
            let reload = Box::new(move |next: Arc<Self>, _| {
                reloads.fetch_add(1, Ordering::Relaxed);
                if next.key == key {
                    ReloadOutcome::Applied
                } else {
                    ReloadOutcome::Rebind
                }
            });
            Ok((reload, UdpServe::in_task(Box::pin(std::future::ready(())))))
        }
    }

    struct EpB;

    impl UdpEndpoint for EpB {
        fn start(
            self: Arc<Self>,
            _socket: std::net::UdpSocket,
            _cx: Arc<InboundCx>,
        ) -> io::Result<StartedUdp<UdpReload<Self>>> {
            Ok((
                Box::new(|_, _| ReloadOutcome::Applied),
                UdpServe::in_task(Box::pin(std::future::ready(()))),
            ))
        }
    }

    #[tokio::test]
    async fn typed_reload_applies_matching_type_and_requests_rebind_on_mismatch() {
        let reloads = Arc::new(AtomicUsize::new(0));
        let first = UdpEndpointService::new(EpA {
            key: 1,
            reloads: reloads.clone(),
        });
        let same_key = UdpEndpointService::new(EpA {
            key: 1,
            reloads: reloads.clone(),
        });
        let diff_key = UdpEndpointService::new(EpA {
            key: 2,
            reloads: reloads.clone(),
        });
        let other = UdpEndpointService::new(EpB);

        #[allow(clippy::disallowed_methods, reason = "loopback test socket")]
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind loopback");
        let (running, _serve) = first.start(socket, test_cx("a")).expect("start endpoint");

        assert_eq!(
            running.reload(&same_key, test_cx("a")),
            ReloadOutcome::Applied
        );
        assert_eq!(reloads.load(Ordering::Relaxed), 1);

        assert_eq!(
            running.reload(&diff_key, test_cx("a")),
            ReloadOutcome::Rebind
        );
        assert_eq!(reloads.load(Ordering::Relaxed), 2);

        assert_eq!(running.reload(&other, test_cx("b")), ReloadOutcome::Rebind);
        assert_eq!(reloads.load(Ordering::Relaxed), 2);
    }

    struct TestBackground {
        key: u64,
        starts: Arc<AtomicUsize>,
        stops: Arc<AtomicUsize>,
    }

    impl BackgroundService for TestBackground {
        fn start(
            self: Arc<Self>,
            cx: Arc<InboundCx>,
            _sockets: Option<&Arc<dyn SocketFactory>>,
        ) -> io::Result<StartedBackgroundService<Self>> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            let child_stops = self.stops.clone();
            cx.tasks.spawn(async move {
                let _stopped = StopOnDrop(child_stops);
                std::future::pending::<()>().await;
            });
            let key = self.key;
            let (tx, mut rx) = watch::channel((self.clone(), cx));
            let reload = Box::new(move |next: &Arc<Self>, cx| {
                if next.key != key || tx.send((next.clone(), cx)).is_err() {
                    return ReloadOutcome::Rebind;
                }
                ReloadOutcome::Applied
            });
            let stops = self.stops.clone();
            let serve = UdpServe::in_task(Box::pin(async move {
                let _stopped = StopOnDrop(stops);
                while rx.changed().await.is_ok() {}
            }));
            Ok(StartedBackgroundService { reload, serve })
        }
    }

    struct StopOnDrop(Arc<AtomicUsize>);

    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn background_service_preserves_same_config_replaces_changes_and_drains_on_stop() {
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        let definition = |key| {
            BackgroundServiceHandle::new(
                TestBackground {
                    key,
                    starts: starts.clone(),
                    stops: stops.clone(),
                },
                None,
            )
        };
        let first = definition(1);
        let running = first.start(test_cx("first")).unwrap();
        tokio::task::yield_now().await;
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(
            running.reload(&definition(1), test_cx("second")),
            ReloadOutcome::Applied
        );
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(stops.load(Ordering::SeqCst), 0);
        assert_eq!(
            running.reload(&definition(2), test_cx("third")),
            ReloadOutcome::Rebind
        );
        running.stop().await;
        assert_eq!(stops.load(Ordering::SeqCst), 2);
        let replacement = definition(2).start(test_cx("replacement")).unwrap();
        tokio::task::yield_now().await;
        replacement.stop().await;
        assert_eq!(starts.load(Ordering::SeqCst), 2);
        assert_eq!(stops.load(Ordering::SeqCst), 4);
    }
}
