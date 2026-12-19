#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "loopback unit tests"
)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use concord_common::serve::{BackgroundService, InboundCx, ReloadOutcome};
use concord_common::{
    BoxStream, ClockOffset, FlowHandler, FlowMeta, SockOpts, SocketFactory, Tasks, UdpFlow,
    UdpPayload, UdpReply,
};
use concord_config::listener::NowhereEgressServer;
use concord_platform::HomeDir;
use tokio::net::{TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{Egress, Runtime};
use crate::server::{Carried, Keep, ServerEnv};

struct RecordingSockets {
    tcp: Mutex<Vec<SockOpts>>,
    udp: Mutex<Vec<SockOpts>>,
}

impl RecordingSockets {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tcp: Mutex::new(Vec::new()),
            udp: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl SocketFactory for RecordingSockets {
    async fn connect_tcp(&self, _target: SocketAddr, opts: &SockOpts) -> io::Result<TcpStream> {
        concord_common::sync::lock(&self.tcp).push(opts.clone());
        Err(io::Error::from(io::ErrorKind::ConnectionRefused))
    }

    fn bind_udp(&self, _peer: IpAddr, opts: &SockOpts) -> io::Result<UdpSocket> {
        concord_common::sync::lock(&self.udp).push(opts.clone());
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

struct Noop;

impl FlowHandler for Noop {
    fn handle_tcp(&self, _meta: FlowMeta, _stream: BoxStream) {}
    fn handle_udp(&self, _flow: UdpFlow<'_>, _payload: UdpPayload<'_>, _reply: &Arc<dyn UdpReply>) {
    }
}

#[tokio::test]
async fn routing_mark_rebinds_and_reaches_both_socket_factories() {
    let dir = tempfile::tempdir().unwrap();
    let home = Arc::new(HomeDir::new(dir.path()));
    let tracker = TaskTracker::new();
    let stop = CancellationToken::new();
    let tasks = Tasks::current(tracker.clone(), stop.clone());
    let keep = Keep::Named("egress-routing-mark".into());
    let clock = Arc::new(ClockOffset::default());
    let recording = RecordingSockets::new();
    let sockets: Arc<dyn SocketFactory> = recording.clone();
    let cx = Arc::new(InboundCx {
        name: "egress-routing-mark".into(),
        special: None,
        handler: Arc::new(Noop),
        tasks: tasks.clone(),
    });
    let config = NowhereEgressServer {
        server: "127.0.0.1".into(),
        port: 443,
        password: "0123456789abcdef0123456789abcdef".into(),
        ..Default::default()
    };
    let build = |mark| {
        let installed = Carried::default();
        let mut carried = Carried::default();
        let env = ServerEnv {
            home: &home,
            tasks: &tasks,
            keep: &keep,
            installed: &installed,
            carried: &mut carried,
            clock: &clock,
            resolver: None,
            trust: None,
            sockets: Some(&sockets),
        };
        Arc::new(Egress::new(&config, &env, mark).unwrap())
    };
    let first = build(42);
    let same = build(42);
    let changed = build(43);
    let unmarked = build(0);
    assert_eq!(first.key, same.key);
    assert_ne!(first.key, changed.key);
    assert_eq!(unmarked.udp_opts().routing_mark, None);
    assert_eq!(unmarked.tcp_opts().routing_mark, None);
    let runtime = Arc::new(Runtime {
        sockets: sockets.clone(),
        tasks,
        stop: stop.clone(),
        cx: Mutex::new(cx.clone()),
    });
    let address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), config.port);
    let quic_deadline = tokio::time::Instant::now() + first.ctx.timeout;
    assert!(
        first
            .clone()
            .quic_at(runtime.clone(), address, quic_deadline)
            .await
            .is_err()
    );
    let tls_deadline = tokio::time::Instant::now() + first.ctx.timeout;
    assert!(
        first
            .clone()
            .tls_at(runtime, address, tls_deadline)
            .await
            .is_err()
    );
    assert_eq!(concord_common::sync::lock(&recording.udp).len(), 1);
    assert_eq!(concord_common::sync::lock(&recording.tcp).len(), 1);
    for opts in concord_common::sync::lock(&recording.udp).iter() {
        assert_eq!(opts.routing_mark, Some(42));
        assert!(opts.tunnel_udp_buffers);
    }
    for opts in concord_common::sync::lock(&recording.tcp).iter() {
        assert_eq!(opts.routing_mark, Some(42));
        assert_eq!(opts.keep_alive_idle_secs, 15);
        assert_eq!(opts.keep_alive_interval_secs, 15);
    }
    let started = first.start(cx.clone(), Some(&sockets)).unwrap();
    assert_eq!((started.reload)(&same, cx.clone()), ReloadOutcome::Applied);
    assert_eq!((started.reload)(&changed, cx), ReloadOutcome::Rebind);
    stop.cancel();
    tracker.close();
    tokio::time::timeout(std::time::Duration::from_secs(2), tracker.wait())
        .await
        .unwrap();
}
