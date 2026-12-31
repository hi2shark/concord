#![allow(
    clippy::disallowed_methods,
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "TLS integration tests dial a loopback mock portal directly"
)]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::sync::lock;
use concord_common::{Address, BoxStream, DialCx, DialEnv, Initiator, NodeDialer, PacketSession};
use concord_config::proxy::{CommonOpts, NowhereOpts, ProxyDef, ProxyKind};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::testing::{Tracked, settled, test_env_with};

const LIMIT: Duration = Duration::from_secs(5);

struct Portal {
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl Portal {
    async fn new() -> Self {
        let (mut config, _) = concord_test_support::localhost_tls(&[&rustls::version::TLS13]);
        config.alpn_protocols = vec![b"nw3".to_vec()];
        Self {
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            acceptor: Arc::new(config).into(),
        }
    }

    fn port(&self) -> u16 {
        self.listener.local_addr().unwrap().port()
    }

    async fn accept(&self) -> tokio_rustls::server::TlsStream<TcpStream> {
        self.accept_at("portal accept").await
    }

    async fn accept_at(&self, stage: &str) -> tokio_rustls::server::TlsStream<TcpStream> {
        let (socket, _) = timeout(LIMIT, self.listener.accept())
            .await
            .expect(stage)
            .unwrap();
        let mut stream = timeout(LIMIT, self.acceptor.accept(socket))
            .await
            .expect("TLS accept")
            .unwrap();
        let mut auth = [0; protocol::AUTH_FRAME_LEN];
        timeout(LIMIT, stream.read_exact(&mut auth))
            .await
            .expect("auth read")
            .unwrap();
        assert!(auth.iter().any(|byte| *byte != 0));
        stream
    }
}

fn nowhere_at(port: u16, tracked: &Tracked, dialer_proxy: &str) -> Nowhere {
    let opts = NowhereOpts {
        server: "localhost".to_string(),
        port,
        password: "0123456789abcdef0123456789abcdef".to_string(),
        morph: false,
        skip_cert_verify: true,
        ..NowhereOpts::default()
    };
    let def = ProxyDef {
        name: "nowhere".to_string(),
        common: CommonOpts {
            dialer_proxy: dialer_proxy.to_string(),
            ..CommonOpts::default()
        },
        kind: ProxyKind::Nowhere(Box::new(opts.clone())),
        smux: None,
        ignored: Vec::new(),
    };
    let shared = Arc::new(build_shared(&def, &opts, &tracked.ctx()).unwrap());
    let stop = CancellationToken::new();
    let ember = ember::Ember::new(
        stop.clone(),
        FLOW_SETUP_TIMEOUT,
        shared.timeout,
        shared.tasks.clone(),
    );
    let info = shared
        .egress
        .info(OutboundKind::Nowhere, &opts.server, port, true);
    Nowhere {
        info,
        shared,
        quic: tokio::sync::Mutex::new(Weak::new()),
        ember: Some(ember),
        stop,
    }
}

fn target() -> Target {
    Target::domain("example.com", 443).unwrap()
}

fn cx(env: &DialEnv) -> DialCx<'_> {
    DialCx::new(env, Initiator::Other, None)
}

async fn open_tcp(nowhere: &Nowhere, env: &DialEnv) -> io::Result<ember::TlsFlow> {
    nowhere
        .open_tls(&cx(env), FlowRequest::Tcp(&target()))
        .await
}

async fn open_udp(nowhere: &Nowhere, env: &DialEnv) -> io::Result<ember::TlsFlow> {
    nowhere.open_tls(&cx(env), FlowRequest::UdpSocket).await
}

async fn reply(stream: &mut (impl AsyncWrite + Unpin), result: SetupResult) {
    stream.write_all(&[result as u8]).await.unwrap();
    stream.flush().await.unwrap();
}

async fn accept_flow(
    portal: &Portal,
) -> (
    tokio_rustls::server::TlsStream<TcpStream>,
    protocol::DecodedFlowRequest,
    Vec<tokio_rustls::server::TlsStream<TcpStream>>,
) {
    let mut idle = Vec::new();
    for _ in 0..4 {
        let mut stream = portal.accept().await;
        match timeout(
            Duration::from_millis(100),
            protocol::read_flow_request(&mut stream, false),
        )
        .await
        {
            Ok(Ok(request)) => return (stream, request, idle),
            _ => idle.push(stream),
        }
    }
    panic!("no prepared flow sent its request");
}

async fn spawn_tcp(
    nowhere: Arc<Nowhere>,
    env: Arc<DialEnv>,
) -> tokio::task::JoinHandle<io::Result<ember::TlsFlow>> {
    tokio::spawn(async move { open_tcp(&nowhere, &env).await })
}

async fn spawn_udp(
    nowhere: Arc<Nowhere>,
    env: Arc<DialEnv>,
) -> tokio::task::JoinHandle<io::Result<ember::TlsFlow>> {
    tokio::spawn(async move { open_udp(&nowhere, &env).await })
}

async fn wait_calls(calls: &AtomicUsize, expected: usize) {
    timeout(LIMIT, async {
        while calls.load(Ordering::SeqCst) < expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dialer-proxy calls");
}

#[tokio::test]
async fn tcp_then_udp_share_the_prepared_tls_standby() {
    let portal = Portal::new().await;
    let tracked = Tracked::new();
    let nowhere = Arc::new(nowhere_at(portal.port(), &tracked, ""));
    let env = Arc::new(crate::testing::test_env());

    let first = spawn_tcp(nowhere.clone(), env.clone()).await;
    let mut cold = portal.accept().await;
    assert_eq!(
        timeout(LIMIT, protocol::read_flow_request(&mut cold, true))
            .await
            .unwrap()
            .unwrap(),
        protocol::DecodedFlowRequest::Tcp(target())
    );
    reply(&mut cold, SetupResult::Ready).await;
    let mut first = settled(first).await.unwrap();

    let mut warm = portal.accept().await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    let second = spawn_udp(nowhere.clone(), env).await;
    assert_eq!(
        timeout(LIMIT, protocol::read_flow_request(&mut warm, false))
            .await
            .unwrap()
            .unwrap(),
        protocol::DecodedFlowRequest::UdpSocket
    );
    reply(&mut warm, SetupResult::Ready).await;
    let mut second = settled(second).await.unwrap();

    first.write.write_u8(b't').await.unwrap();
    assert_eq!(cold.read_u8().await.unwrap(), b't');
    second.write.write_u8(b'u').await.unwrap();
    assert_eq!(warm.read_u8().await.unwrap(), b'u');
    drop(portal);
    drop((first, second, cold, warm));
    drop(nowhere);
    assert!(tracked.ended_within(LIMIT).await);
}

#[tokio::test]
async fn invalid_request_retries_cold_once_without_reusing_the_claim() {
    let portal = Portal::new().await;
    let tracked = Tracked::new();
    let hop = Arc::new(HopDialer {
        port: portal.port(),
        calls: AtomicUsize::new(0),
        destinations: std::sync::Mutex::new(Vec::new()),
    });
    let nowhere = Arc::new(nowhere_at(portal.port(), &tracked, "hop"));
    let env = Arc::new(test_env_with(hop.clone()));

    let first = spawn_tcp(nowhere.clone(), env.clone()).await;
    let mut cold = portal.accept().await;
    protocol::read_flow_request(&mut cold, true).await.unwrap();
    reply(&mut cold, SetupResult::Ready).await;
    let _first = settled(first).await.unwrap();
    let mut claimed = portal.accept().await;
    tokio::time::sleep(Duration::from_millis(10)).await;

    let second = spawn_udp(nowhere.clone(), env).await;
    assert_eq!(
        timeout(LIMIT, protocol::read_flow_request(&mut claimed, false))
            .await
            .unwrap()
            .unwrap(),
        protocol::DecodedFlowRequest::UdpSocket
    );
    reply(&mut claimed, SetupResult::InvalidRequest).await;
    let (mut retry, request, idle) = accept_flow(&portal).await;
    assert_eq!(request, protocol::DecodedFlowRequest::UdpSocket);
    reply(&mut retry, SetupResult::Ready).await;
    let mut second = settled(second).await.unwrap();
    second.write.write_u8(b'r').await.unwrap();
    assert_eq!(retry.read_u8().await.unwrap(), b'r');
    wait_calls(&hop.calls, 4).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(hop.calls.load(Ordering::SeqCst), 4);
    assert!(matches!(
        timeout(Duration::from_millis(30), claimed.read_u8()).await,
        Err(_) | Ok(Ok(0)) | Ok(Err(_))
    ));
    drop(portal);
    drop((_first, cold, claimed, retry, idle));
    drop(nowhere);
    assert!(tracked.ended_within(LIMIT).await);
}

async fn ready_standbys(
    portal: &Portal,
    nowhere: Arc<Nowhere>,
    env: Arc<DialEnv>,
    count: usize,
) -> Vec<tokio_rustls::server::TlsStream<TcpStream>> {
    assert_eq!(count, 2);
    let first = spawn_tcp(nowhere.clone(), env.clone()).await;
    let mut cold = portal.accept().await;
    protocol::read_flow_request(&mut cold, true).await.unwrap();
    reply(&mut cold, SetupResult::Ready).await;
    let _first = settled(first).await.unwrap();
    let mut active = portal.accept_at("seed active standby").await;

    let second = spawn_tcp(nowhere.clone(), env.clone()).await;
    protocol::read_flow_request(&mut active, false)
        .await
        .unwrap();
    reply(&mut active, SetupResult::Ready).await;
    let _second = settled(second).await.unwrap();
    let mut active = portal.accept_at("seed second active standby").await;
    let third = spawn_tcp(nowhere.clone(), env.clone()).await;
    protocol::read_flow_request(&mut active, false)
        .await
        .unwrap();
    reply(&mut active, SetupResult::Ready).await;
    let _third = settled(third).await.unwrap();
    let standbys = vec![
        portal.accept_at("first seeded standby").await,
        portal.accept_at("second seeded standby").await,
    ];
    drop((_first, _second, _third));
    standbys
}

#[tokio::test]
async fn setup_failures_keep_the_next_ready_standby() {
    for result in [
        SetupResult::DialFailed,
        SetupResult::FlowLimit,
        SetupResult::InternalError,
    ] {
        let portal = Portal::new().await;
        let tracked = Tracked::new();
        let hop = Arc::new(HopDialer {
            port: portal.port(),
            calls: AtomicUsize::new(0),
            destinations: std::sync::Mutex::new(Vec::new()),
        });
        let nowhere = Arc::new(nowhere_at(portal.port(), &tracked, "hop"));
        let env = Arc::new(test_env_with(hop.clone()));
        let mut standbys = ready_standbys(&portal, nowhere.clone(), env.clone(), 2).await;
        let mut claimed = standbys.remove(0);
        let first = spawn_tcp(nowhere.clone(), env.clone()).await;
        protocol::read_flow_request(&mut claimed, false)
            .await
            .unwrap();
        reply(&mut claimed, result).await;
        let error = settled(first).await.err().unwrap();
        let next = spawn_tcp(nowhere.clone(), env.clone()).await;
        let mut next_stream = standbys.remove(0);
        assert_eq!(
            timeout(LIMIT, protocol::read_flow_request(&mut next_stream, false))
                .await
                .unwrap()
                .unwrap(),
            protocol::DecodedFlowRequest::Tcp(target())
        );
        reply(&mut next_stream, SetupResult::Ready).await;
        let _next = settled(next).await.unwrap();
        drop(next_stream);
        let expected = if result == SetupResult::InternalError {
            io::ErrorKind::Other
        } else {
            io::ErrorKind::ConnectionRefused
        };
        assert_eq!(error.kind(), expected);
        drop(standbys);
        drop(nowhere);
        assert!(tracked.ended_within(LIMIT).await);
    }
}

#[tokio::test]
async fn setup_timeout_invalidates_standbys_up_to_the_claim_watermark() {
    let portal = Portal::new().await;
    let tracked = Tracked::new();
    let hop = Arc::new(HopDialer {
        port: portal.port(),
        calls: AtomicUsize::new(0),
        destinations: std::sync::Mutex::new(Vec::new()),
    });
    let nowhere = Arc::new(nowhere_at(portal.port(), &tracked, "hop"));
    let env = Arc::new(test_env_with(hop.clone()));
    let mut standbys = ready_standbys(&portal, nowhere.clone(), env.clone(), 2).await;
    let claimed = standbys.remove(0);
    let deadline = Instant::now() + Duration::from_millis(100);
    let error = nowhere
        .open_tls(
            &DialCx::new(&env, Initiator::Other, Some(deadline)),
            FlowRequest::Tcp(&target()),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        timeout(LIMIT, standbys.first_mut().unwrap().read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );

    let next = spawn_tcp(nowhere.clone(), env.clone()).await;
    let (mut later, request, idle) = accept_flow(&portal).await;
    assert_eq!(request, protocol::DecodedFlowRequest::Tcp(target()));
    reply(&mut later, SetupResult::Ready).await;
    let _next = settled(next).await.unwrap();
    drop(portal);
    drop((claimed, later, standbys, _next, idle));
    drop(nowhere);
    assert!(tracked.ended_within(LIMIT).await);
}

#[tokio::test]
async fn drop_closes_ready_standbys_and_ends_tracked_tasks() {
    let portal = Portal::new().await;
    let tracked = Tracked::new();
    let nowhere = Arc::new(nowhere_at(portal.port(), &tracked, ""));
    let env = Arc::new(crate::testing::test_env());
    let first = spawn_tcp(nowhere.clone(), env).await;
    let mut cold = portal.accept().await;
    protocol::read_flow_request(&mut cold, true).await.unwrap();
    reply(&mut cold, SetupResult::Ready).await;
    let first = settled(first).await.unwrap();
    let mut standby = portal.accept().await;

    drop(first);
    drop(cold);
    drop(nowhere);
    timeout(LIMIT, standby.read(&mut [0]))
        .await
        .expect("standby close")
        .unwrap();
    assert!(tracked.ended_within(LIMIT).await);
}

#[tokio::test]
async fn reset_closes_standby_and_allows_a_fresh_flow_and_standby() {
    let portal = Portal::new().await;
    let tracked = Tracked::new();
    let nowhere = Arc::new(nowhere_at(portal.port(), &tracked, ""));
    let env = Arc::new(crate::testing::test_env());
    let first = spawn_tcp(nowhere.clone(), env.clone()).await;
    let mut cold = portal.accept().await;
    protocol::read_flow_request(&mut cold, true).await.unwrap();
    reply(&mut cold, SetupResult::Ready).await;
    let first = settled(first).await.unwrap();
    let mut old = portal.accept().await;

    nowhere.reset_sessions();
    assert_eq!(
        timeout(LIMIT, old.read(&mut [0])).await.unwrap().unwrap(),
        0
    );

    let second = spawn_tcp(nowhere.clone(), env).await;
    let mut fresh = portal.accept().await;
    assert_eq!(
        protocol::read_flow_request(&mut fresh, true).await.unwrap(),
        protocol::DecodedFlowRequest::Tcp(target())
    );
    reply(&mut fresh, SetupResult::Ready).await;
    let mut second = settled(second).await.unwrap();
    let replacement = portal.accept().await;
    second.write.write_u8(b'n').await.unwrap();
    assert_eq!(fresh.read_u8().await.unwrap(), b'n');

    drop(portal);
    drop((first, second, cold, old, fresh, replacement));
    drop(nowhere);
    assert!(tracked.ended_within(LIMIT).await);
}

struct HopDialer {
    port: u16,
    calls: AtomicUsize,
    destinations: std::sync::Mutex<Vec<Address>>,
}

#[async_trait]
impl NodeDialer for HopDialer {
    async fn dial_via(&self, name: &str, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        assert_eq!(name, "hop");
        let _ = cx;
        assert_eq!(dst, &Address::new("localhost", self.port));
        self.calls.fetch_add(1, Ordering::SeqCst);
        lock(&self.destinations).push(dst.clone());
        let stream = TcpStream::connect(("127.0.0.1", self.port)).await?;
        Ok(Box::new(stream))
    }

    async fn associate_via(
        &self,
        _name: &str,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::Error::other("unexpected UDP association"))
    }
}

#[tokio::test]
async fn cold_and_ember_preparation_preserve_the_cloned_dialer_proxy_env() {
    let portal = Portal::new().await;
    let tracked = Tracked::new();
    let hop = Arc::new(HopDialer {
        port: portal.port(),
        calls: AtomicUsize::new(0),
        destinations: std::sync::Mutex::new(Vec::new()),
    });
    let nowhere = Arc::new(nowhere_at(portal.port(), &tracked, "hop"));
    let env = Arc::new(test_env_with(hop.clone()));

    let first = spawn_tcp(nowhere.clone(), env.clone()).await;
    let mut cold = portal.accept().await;
    protocol::read_flow_request(&mut cold, true).await.unwrap();
    reply(&mut cold, SetupResult::Ready).await;
    let first = settled(first).await.unwrap();
    let mut warm = portal.accept().await;
    wait_calls(&hop.calls, 2).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(hop.calls.load(Ordering::SeqCst), 2);

    let second = spawn_udp(nowhere.clone(), env).await;
    assert_eq!(
        protocol::read_flow_request(&mut warm, false).await.unwrap(),
        protocol::DecodedFlowRequest::UdpSocket
    );
    reply(&mut warm, SetupResult::Ready).await;
    let second = settled(second).await.unwrap();
    assert!(hop.calls.load(Ordering::SeqCst) >= 2);
    assert_eq!(
        lock(&hop.destinations).len(),
        hop.calls.load(Ordering::SeqCst)
    );
    drop(portal);
    drop((first, second, cold, warm));
    drop(nowhere);
    assert!(tracked.ended_within(LIMIT).await);
}
