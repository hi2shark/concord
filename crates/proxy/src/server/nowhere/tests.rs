#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "loopback unit tests"
)]

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use concord_common::serve::Protocol;
use concord_common::{Address, ClockOffset, InboundKind, Tasks, UdpReply};
use concord_config::listener::{ListenerKind, NowherePortalNet, NowhereServer};
use concord_platform::HomeDir;
use quinn::{ConnectionError, VarInt};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::nowhere::DRAIN_HEADROOM;
use crate::nowhere::protocol::{ConnectionRole, MAX_FLOW_ID};
use sha2::{Digest, Sha256};

use super::super::{Carried, Keep};
use super::datagram_io::SocketReply;
use super::io::Io;
use super::portal::{Portal, configure_streams};
use super::quic_hub::QuicHub;
use super::registry::{EgressRegistry, Selected};
use super::udp::{Deadline, DirectReply};
use super::{FLOW_LIMIT, ForwardCtx, TLS_PENDING_MAX, TLS_STANDBY_TTL, UDP_BUDGET, build};

mod e2e;

fn portal(net: NowherePortalNet) -> NowhereServer {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    NowhereServer {
        password: "0123456789abcdef0123456789abcdef".into(),
        certificate: certificate.cert.pem(),
        private_key: certificate.signing_key.serialize_pem(),
        net,
        egress: false,
        morph: false,
        cipher: Default::default(),
        grade: Default::default(),
        udp_mode: Default::default(),
        congestion_controller: String::new(),
        cwnd: 0,
    }
}

#[tokio::test]
async fn tls_request_timeout_sends_invalid_request_and_shuts_down() {
    let (near, mut peer) = tokio::io::duplex(64);
    let (read, write) = tokio::io::split(near);
    let io = Io::new(read, write);
    super::portal::reject_flow_request(io).await;
    let mut result = [0; 1];
    peer.read_exact(&mut result).await.unwrap();
    assert_eq!(
        result[0],
        crate::nowhere::protocol::SetupResult::InvalidRequest as u8
    );
    assert_eq!(peer.read(&mut result).await.unwrap(), 0);
}

fn env() -> (tempfile::TempDir, Arc<HomeDir>, Tasks, Keep, Carried) {
    let dir = tempfile::tempdir().unwrap();
    let home = Arc::new(HomeDir::new(dir.path()));
    let tasks = Tasks::new(
        Default::default(),
        Default::default(),
        tokio::runtime::Handle::current(),
    );
    let keep = Keep::Named("nowhere-test".into());
    let carried = Carried::default();
    (dir, home, tasks, keep, carried)
}

fn protocol(server: &NowhereServer) -> Protocol {
    let (_dir, home, tasks, keep, mut carried) = env();
    let installed = Carried::default();
    let clock = Arc::new(ClockOffset::default());
    let mut env = super::super::ServerEnv {
        home: &home,
        tasks: &tasks,
        keep: &keep,
        installed: &installed,
        carried: &mut carried,
        clock: &clock,
        resolver: None,
        trust: None,
        sockets: None,
    };
    build(&ListenerKind::Nowhere(server.clone()), &mut env)
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn portal_net_selects_only_its_carriers() {
    for (net, tcp, udp) in [
        (NowherePortalNet::Tcp, true, false),
        (NowherePortalNet::Udp, false, true),
        (NowherePortalNet::Both, true, true),
    ] {
        let protocol = protocol(&portal(net));
        assert_eq!(protocol.kind, InboundKind::Nowhere);
        assert_eq!(protocol.stream.is_some(), tcp);
        assert_eq!(protocol.udp.is_some(), udp);
    }
}

#[tokio::test]
async fn portal_reload_preserves_the_self_signed_certificate_pin() {
    let (_dir, home, tasks, keep, mut first) = env();
    let clock = Arc::new(ClockOffset::default());
    let mut server = portal(NowherePortalNet::Both);
    server.certificate.clear();
    server.private_key.clear();
    let build = |carried: &mut Carried| {
        let installed = Carried::default();
        let mut env = super::super::ServerEnv {
            home: &home,
            tasks: &tasks,
            keep: &keep,
            installed: &installed,
            carried,
            clock: &clock,
            resolver: None,
            trust: None,
            sockets: None,
        };
        Arc::new(Portal::new(&server, &mut env).unwrap())
    };
    let _first_portal = build(&mut first);
    let first_pair = first.self_signed(&keep).unwrap().test_pair().unwrap();
    let der = |pair: &(String, String)| {
        concord_tls::server::Certs::new(pair.0.as_bytes(), pair.1.as_bytes())
            .unwrap()
            .current()
            .cert
            .first()
            .unwrap()
            .as_ref()
            .to_vec()
    };
    let first_der = der(&first_pair);
    let installed = first;
    let mut second = Carried::default();
    second.declare(&installed, &keep);
    let _second_portal = build(&mut second);
    let second_pair = second.self_signed(&keep).unwrap().test_pair().unwrap();
    let second_der = der(&second_pair);
    assert_eq!(first_pair, second_pair);
    assert_eq!(first_der, second_der);
    assert_eq!(
        Sha256::digest(first_der).as_slice(),
        Sha256::digest(second_der).as_slice()
    );
}

#[tokio::test]
async fn tls_registry_claims_fifo_and_transfers_the_claimed_connection() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let registry = EgressRegistry::new();
        let (first, first_claim) = tokio::sync::oneshot::channel();
        let (second, second_claim) = tokio::sync::oneshot::channel();
        let expiry = tokio::time::Instant::now() + TLS_STANDBY_TTL;
        let _first = registry.register_tls(first, expiry);
        let _second = registry.register_tls(second, expiry);
        for (expected, portal_claim) in [
            (b"first".as_slice(), first_claim),
            (b"second".as_slice(), second_claim),
        ] {
            let Selected::Tls(claimed) = registry.claim().await.unwrap() else {
                panic!("TLS FIFO")
            };
            let (near, far) = tokio::io::duplex(64);
            let transfer = portal_claim.await.unwrap();
            transfer.send(Io::new(near, far)).map_err(|_| ()).unwrap();
            let mut io = claimed.await.unwrap();
            io.writer.write_all(expected).await.unwrap();
            let mut bytes = vec![0; expected.len()];
            io.reader.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, expected);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_pending_cap_is_enforced_and_released() {
    let registry = EgressRegistry::new();
    let mut permits = Vec::new();
    for _ in 0..TLS_PENDING_MAX {
        permits.push(registry.reserve_tls().unwrap());
    }
    assert!(registry.reserve_tls().is_none());
    permits.pop();
    assert!(registry.reserve_tls().is_some());
}

#[tokio::test(start_paused = true)]
async fn expired_tls_standby_is_skipped() {
    let registry = EgressRegistry::new();
    let (expired, _expired_rx) = tokio::sync::oneshot::channel();
    let _expired = registry.register_tls(expired, tokio::time::Instant::now());
    let (live, _live_rx) = tokio::sync::oneshot::channel();
    let _live = registry.register_tls(live, tokio::time::Instant::now() + TLS_STANDBY_TTL);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(matches!(registry.claim().await, Some(Selected::Tls(_))));
}

#[test]
fn udp_budget_accepts_empty_packets_and_is_reused() {
    let budget = Arc::new(tokio::sync::Semaphore::new(UDP_BUDGET));
    let empty = QuicHub::reserve(&budget, 0).unwrap();
    assert_eq!(budget.available_permits(), UDP_BUDGET - 1);
    drop(empty);
    assert_eq!(budget.available_permits(), UDP_BUDGET);
    let full = QuicHub::reserve(&budget, UDP_BUDGET).unwrap();
    assert!(QuicHub::reserve(&budget, 1).is_none());
    drop(full);
    assert!(QuicHub::reserve(&budget, 1).is_some());
}

struct FixedReply(bool);

impl UdpReply for FixedReply {
    fn poll_write_back(
        &self,
        _cx: &mut std::task::Context<'_>,
        _payload: &[u8],
        _from: &Address,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.0 {
            std::task::Poll::Ready(Ok(()))
        } else {
            std::task::Poll::Ready(Err(std::io::Error::other("write failed")))
        }
    }
}

impl SocketReply for FixedReply {
    fn poll_write_socket_back(
        &self,
        cx: &mut std::task::Context<'_>,
        _target: crate::nowhere::protocol::TargetRef<'_>,
        _target_wire: &[u8],
        payload: &[u8],
        from: &Address,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_write_back(cx, payload, from)
    }
}

#[tokio::test(start_paused = true)]
async fn direct_reply_only_successful_writes_extend_the_idle_deadline() {
    let from = Address::Socket((Ipv4Addr::LOCALHOST, 53).into());
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    for socket in [false, true] {
        for succeeds in [false, true] {
            let deadline = Deadline::new();
            let initial = deadline.get();
            let reply = DirectReply {
                inner: Arc::new(FixedReply(succeeds)),
                socket,
                deadline: deadline.clone(),
            };
            tokio::time::advance(Duration::from_secs(1)).await;
            let result = reply.poll_write_back(&mut cx, b"payload", &from);
            assert_eq!(matches!(result, std::task::Poll::Ready(Ok(()))), succeeds);
            if succeeds {
                assert!(deadline.get() > initial);
            } else {
                assert_eq!(deadline.get(), initial);
            }
        }
    }
}

#[test]
fn flow_limit_and_setup_deadline_are_fixed() {
    assert_eq!(FLOW_LIMIT, 1024);
    assert_eq!(crate::nowhere::FLOW_SETUP_TIMEOUT, Duration::from_secs(20));
    let ctx = ForwardCtx::new(None, false, false, Duration::from_secs(3));
    assert_eq!(ctx.flows.available_permits(), FLOW_LIMIT);
}

#[tokio::test]
async fn quic_drain_headroom_accepts_the_boundary_flow_and_keeps_the_hub_open() {
    let (_dir, _home, tasks, _keep, _carried) = env();
    let (_client, connection, _client_endpoint, _server_endpoint) =
        crate::tuic::udp::test_quic_pair(|_| {}).await;
    let hub = QuicHub::new(connection, false, &tasks);
    let flow = hub.track_flow().unwrap();
    let raw = (u64::from(MAX_FLOW_ID) - u64::from(DRAIN_HEADROOM)) << 2;
    assert_eq!(hub.flow_id(raw).unwrap(), MAX_FLOW_ID - DRAIN_HEADROOM + 1);
    assert!(hub.draining.is_cancelled());
    assert!(!hub.closed());
    assert!(hub.flow_id(raw + 4).is_err());
    assert!(
        tokio::time::timeout(Duration::from_millis(10), hub.wait_drained())
            .await
            .is_err()
    );
    drop(flow);
    tokio::time::timeout(Duration::from_secs(1), hub.wait_drained())
        .await
        .unwrap();
    hub.close();
}

struct EgressConnection {
    _dir: tempfile::TempDir,
    _tasks: Tasks,
    _client_endpoint: quinn::Endpoint,
    _server_endpoint: quinn::Endpoint,
    portal: Arc<Portal>,
    client: quinn::Connection,
    hub: Arc<QuicHub>,
    serve: tokio::task::JoinHandle<()>,
}

impl EgressConnection {
    async fn new() -> Self {
        let (dir, home, tasks, keep, mut carried) = env();
        let mut server = portal(NowherePortalNet::Both);
        server.egress = true;
        let installed = Carried::default();
        let clock = Arc::new(ClockOffset::default());
        let mut env = super::super::ServerEnv {
            home: &home,
            tasks: &tasks,
            keep: &keep,
            installed: &installed,
            carried: &mut carried,
            clock: &clock,
            resolver: None,
            trust: None,
            sockets: None,
        };
        let portal = Arc::new(Portal::new(&server, &mut env).unwrap());
        let (client, connection, client_endpoint, server_endpoint) =
            crate::tuic::udp::test_quic_pair(|_| {}).await;
        let hub = QuicHub::new(connection, true, &tasks);
        let (mut send, mut accepted) = client.open_bi().await.unwrap();
        send.finish().unwrap();
        let (reply, mut recv) = hub.connection.accept_bi().await.unwrap();
        assert!(recv.read_to_end(0).await.unwrap().is_empty());
        let portal_task = portal.clone();
        let hub_task = hub.clone();
        let serve = tokio::spawn(async move {
            portal_task
                .quic_egress(
                    hub_task.connection.clone(),
                    hub_task,
                    reply,
                    recv,
                    tokio::time::Instant::now() + Duration::from_secs(5),
                )
                .await;
        });
        accepted.read_exact(&mut [0]).await.unwrap();
        accepted.read_to_end(0).await.unwrap();
        Self {
            _dir: dir,
            _tasks: tasks,
            _client_endpoint: client_endpoint,
            _server_endpoint: server_endpoint,
            portal,
            client,
            hub,
            serve,
        }
    }
}

#[tokio::test]
async fn quic_egress_drain_waits_for_active_flows_then_exits_without_idle_timeout() {
    let mut egress = EgressConnection::new().await;
    let flow = egress.hub.track_flow().unwrap();
    egress.hub.draining.cancel();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut egress.serve)
            .await
            .is_err()
    );
    drop(flow);
    tokio::time::timeout(Duration::from_secs(1), egress.serve)
        .await
        .unwrap()
        .unwrap();
    assert!(egress.hub.connection.close_reason().is_none());
}

#[tokio::test]
async fn quic_egress_preserves_a_normal_peer_close_reason() {
    let egress = EgressConnection::new().await;
    egress.client.close(0u32.into(), b"shutdown");
    tokio::time::timeout(Duration::from_secs(1), egress.serve)
        .await
        .unwrap()
        .unwrap();
    let Some(ConnectionError::ApplicationClosed(close)) = egress.hub.connection.close_reason()
    else {
        panic!("expected the peer's application close")
    };
    assert_eq!(close.error_code, 0u32.into());
    assert_eq!(close.reason.as_ref(), b"shutdown");
}

#[tokio::test]
async fn quic_egress_cancellation_interrupts_an_active_drain() {
    let egress = EgressConnection::new().await;
    let _flow = egress.hub.track_flow().unwrap();
    egress.hub.draining.cancel();
    egress.portal.ctx.cancel.cancel();
    tokio::time::timeout(Duration::from_secs(1), egress.serve)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn quic_registry_skips_draining_hubs() {
    let (_dir, _home, tasks, _keep, _carried) = env();
    let (_client, draining_connection, _client_endpoint, _server_endpoint) =
        crate::tuic::udp::test_quic_pair(|_| {}).await;
    let draining = QuicHub::new(draining_connection, true, &tasks);
    draining.draining.cancel();
    let registry = EgressRegistry::new();
    let _draining_registration = registry.register_quic(draining.clone());
    let (_client, live_connection, _client_endpoint, _server_endpoint) =
        crate::tuic::udp::test_quic_pair(|_| {}).await;
    let live = QuicHub::new(live_connection, true, &tasks);
    let _live_registration = registry.register_quic(live.clone());
    let Selected::Quic(selected) = tokio::time::timeout(Duration::from_secs(1), registry.claim())
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected a live QUIC hub")
    };
    assert!(Arc::ptr_eq(&selected, &live));
    draining.close();
    live.close();
}

#[tokio::test]
async fn quic_role_stream_limits_keep_egress_at_one_and_raise_vector() {
    for role in [ConnectionRole::Egress, ConnectionRole::Vector] {
        let (client, server, _client_endpoint, _server_endpoint) =
            crate::tuic::udp::test_quic_pair_tuned(
                |_| {},
                |transport| {
                    transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
                },
            )
            .await;
        configure_streams(&server, role);
        let mut sync = server.open_uni().await.unwrap();
        sync.write_all(&[0]).await.unwrap();
        sync.finish().unwrap();
        let mut received = client.accept_uni().await.unwrap();
        received.read_exact(&mut [0]).await.unwrap();
        let _first = client.open_bi().await.unwrap();
        if role == ConnectionRole::Egress {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), client.open_bi())
                    .await
                    .is_err()
            );
        } else {
            tokio::time::timeout(Duration::from_secs(1), client.open_bi())
                .await
                .unwrap()
                .unwrap();
        }
    }
}
