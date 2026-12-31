#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "self-loop tests use loopback sockets"
)]

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use concord_common::serve::{
    BackgroundServiceHandle, InboundCx, Peer, ReloadOutcome, StreamService,
};
use concord_common::{
    Address, BoxStream, DialCx, DialEnv, FlowHandler, FlowMeta, HostResolver, Initiator, IpVersion,
    LookupIps, NodeDialer, NullSink, PacketBuf, PacketSession, SockOpts, Special, Stream, Tasks,
    UdpFlow, UdpPayload, UdpReply, recv_packet, send_packet,
};
use concord_config::listener::{
    ListenerKind, NowhereEgressServer, NowhereMorphCipher, NowhereMorphGrade, NowhereNet,
    NowherePortalNet, NowhereServer, NowhereUdpMode,
};
use concord_config::{Capabilities, parse_proxy};
use concord_net::Sockets;
use concord_platform::NativePlatform;
use concord_tls::{TlsConnector, TlsOptions, TrustStore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::super::super::nowhere::portal::{Portal, SharedPortal};
use super::super::super::{Carried, Keep, ServerEnv, build_background, spawn_udp};

const KEY: &str = "0123456789abcdef0123456789abcdef";
const WAIT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
enum Morph {
    Off,
    AesCore,
    ChachaFull,
}

impl Morph {
    fn all() -> [Self; 3] {
        [Self::Off, Self::AesCore, Self::ChachaFull]
    }
    fn portal(self, config: &mut NowhereServer) {
        match self {
            Self::Off => config.morph = false,
            Self::AesCore => {
                config.morph = true;
                config.cipher = NowhereMorphCipher::Aes;
                config.grade = NowhereMorphGrade::Core;
            }
            Self::ChachaFull => {
                config.morph = true;
                config.cipher = NowhereMorphCipher::Chacha;
                config.grade = NowhereMorphGrade::Full;
            }
        }
    }
    fn egress(self, config: &mut NowhereEgressServer) {
        match self {
            Self::Off => config.morph = false,
            Self::AesCore => {
                config.morph = true;
                config.cipher = NowhereMorphCipher::Aes;
                config.grade = NowhereMorphGrade::Core;
            }
            Self::ChachaFull => {
                config.morph = true;
                config.cipher = NowhereMorphCipher::Chacha;
                config.grade = NowhereMorphGrade::Full;
            }
        }
    }
    fn fields(self) -> Value {
        match self {
            Self::Off => json!({"morph": false}),
            Self::AesCore => json!({"morph": true, "cipher": "aes", "grade": "core"}),
            Self::ChachaFull => json!({"morph": true, "cipher": "chacha", "grade": "full"}),
        }
    }
}

struct IpOnly;
#[async_trait]
impl HostResolver for IpOnly {
    async fn lookup(
        &self,
        host: &str,
        _version: IpVersion,
        _initiator: Initiator,
    ) -> io::Result<LookupIps> {
        let ip: IpAddr = host
            .parse()
            .map_err(|_| concord_common::CoreError::IpNotFound(host.into()))?;
        let mut found = LookupIps::default();
        if ip.is_ipv4() {
            found.v4.push(ip);
        } else {
            found.v6.push(ip);
        }
        Ok(found)
    }
}

struct NoNodes;
#[async_trait]
impl NodeDialer for NoNodes {
    async fn dial_via(
        &self,
        name: &str,
        _cx: &DialCx<'_>,
        _dst: &Address,
    ) -> io::Result<BoxStream> {
        Err(concord_common::CoreError::UnknownNode(name.into()).into())
    }
    async fn associate_via(
        &self,
        name: &str,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(concord_common::CoreError::UnknownNode(name.into()).into())
    }
}

struct Echo {
    tasks: Tasks,
    tcp: std::sync::Mutex<Vec<FlowMeta>>,
    udp: std::sync::Mutex<Vec<Address>>,
    listener_inbound: bool,
}

impl Echo {
    fn new(tasks: Tasks) -> Arc<Self> {
        Arc::new(Self {
            tasks,
            tcp: Default::default(),
            udp: Default::default(),
            listener_inbound: true,
        })
    }

    fn without_inbound_addr(mut self: Arc<Self>) -> Arc<Self> {
        Arc::get_mut(&mut self)
            .expect("exclusive Echo")
            .listener_inbound = false;
        self
    }
}

impl FlowHandler for Echo {
    fn handle_tcp(&self, meta: FlowMeta, mut stream: BoxStream) {
        assert_eq!(meta.inbound.kind, concord_common::InboundKind::Nowhere);
        assert_eq!(meta.inbound.addr.is_some(), self.listener_inbound);
        assert_eq!(
            meta.inbound
                .special
                .as_ref()
                .and_then(|special| special.proxy.as_deref()),
            Some("rule-proxy")
        );
        concord_common::sync::lock(&self.tcp).push(meta);
        self.tasks.spawn(async move {
            let mut buffer = vec![0; 16 * 1024];
            loop {
                let Ok(n) = stream.read(&mut buffer).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                if stream.write_all(&buffer[..n]).await.is_err() {
                    return;
                }
                if stream.flush().await.is_err() {
                    return;
                }
            }
        });
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        assert_eq!(flow.inbound.kind, concord_common::InboundKind::Nowhere);
        assert_eq!(flow.inbound.addr.is_some(), self.listener_inbound);
        assert_eq!(
            flow.inbound
                .special
                .as_ref()
                .and_then(|special| special.proxy.as_deref()),
            Some("rule-proxy")
        );
        concord_common::sync::lock(&self.udp).push(flow.dst.clone());
        let payload = payload.as_slice().to_vec();
        let from = flow.dst.clone();
        let reply = reply.clone();
        self.tasks.spawn(async move {
            let _ = reply.write_back(&payload, &from).await;
        });
    }
}

struct Running {
    tracker: TaskTracker,
    stop: CancellationToken,
    tasks: Tasks,
    sockets: Arc<Sockets>,
}

impl Running {
    fn new() -> Self {
        let tracker = TaskTracker::new();
        let stop = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        Self {
            tracker,
            stop,
            tasks,
            sockets: Arc::new(Sockets::new(Arc::new(NativePlatform::new()))),
        }
    }
    fn env(&self) -> DialEnv {
        DialEnv {
            sockets: self.sockets.clone(),
            resolver: Arc::new(IpOnly),
            nodes: Arc::new(NoNodes),
            events: Arc::new(NullSink),
            sock_opts: SockOpts::default(),
            tcp_concurrent: false,
            ipv6: true,
            mesh: None,
        }
    }
    fn cx(&self, handler: Arc<Echo>) -> Arc<InboundCx> {
        Arc::new(InboundCx {
            name: "nowhere-test".into(),
            special: Some(Arc::new(Special {
                proxy: Some("rule-proxy".into()),
                rules: None,
            })),
            handler,
            tasks: self.tasks.clone(),
        })
    }
    async fn stop(self) {
        self.stop.cancel();
        self.tracker.close();
        tokio::time::timeout(WAIT, self.tracker.wait())
            .await
            .unwrap();
    }
}

fn make_portal(morph: Morph, mode: &str) -> (NowhereServer, String) {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let pin = hex(Sha256::digest(made.cert.der().as_ref()));
    let mut config = NowhereServer {
        password: KEY.into(),
        certificate: made.cert.pem(),
        private_key: made.signing_key.serialize_pem(),
        net: NowherePortalNet::Both,
        egress: false,
        morph: false,
        cipher: Default::default(),
        grade: Default::default(),
        udp_mode: if mode == "target" {
            NowhereUdpMode::Target
        } else {
            NowhereUdpMode::Socket
        },
        congestion_controller: "bbr".into(),
        cwnd: 0,
    };
    morph.portal(&mut config);
    (config, pin)
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

struct PortalRun {
    portal: Arc<Portal>,
    port: u16,
    pin: String,
    reload: concord_common::serve::RunningUdpEndpoint,
    handler: Arc<Echo>,
    _tcp: tokio::task::JoinHandle<()>,
}

impl PortalRun {
    async fn start(run: &Running, egress: bool, morph: Morph, mode: &str) -> Self {
        let (mut config, pin) = make_portal(morph, mode);
        config.egress = egress;
        Self::start_config(run, config, pin).await
    }
    async fn start_config(run: &Running, config: NowhereServer, pin: String) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(concord_platform::HomeDir::new(dir.path()));
        let keep = Keep::Named("nowhere-e2e".into());
        let mut carried = Carried::default();
        let installed = Carried::default();
        let clock = Arc::new(concord_common::ClockOffset::default());
        let resolver = Arc::new(IpOnly) as Arc<dyn HostResolver>;
        let sockets = run.sockets.clone() as Arc<dyn concord_common::SocketFactory>;
        let mut env = ServerEnv {
            home: &home,
            tasks: &run.tasks,
            keep: &keep,
            installed: &installed,
            carried: &mut carried,
            clock: &clock,
            resolver: Some(&resolver),
            trust: None,
            sockets: Some(&sockets),
        };
        let portal = Arc::new(Portal::new(&config, &mut env).unwrap());
        let stream: Arc<dyn StreamService> = Arc::new(SharedPortal(portal.clone()));
        let handler = Echo::new(run.tasks.clone());
        let cx = run.cx(handler.clone());
        let udp_cx = cx.clone();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let local = listener.local_addr().unwrap();
        let port = local.port();
        let tasks = run.tasks.clone();
        let stop = run.stop.clone();
        let tcp = run.tasks.spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = stop.cancelled() => break,
                    accepted = listener.accept() => accepted,
                };
                let Ok((socket, src)) = accepted else { break };
                let service = stream.clone();
                let cx = cx.clone();
                tasks.spawn(async move {
                    service.serve(socket, Peer { src, local }, cx).await;
                });
            }
        });
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        let service = super::super::super::quic::endpoint(SharedPortal(portal.clone()));
        let (reload, serve) = service.start(socket, udp_cx).unwrap();
        drop(spawn_udp(serve, &run.tasks));
        Self {
            portal,
            port,
            pin,
            reload,
            handler,
            _tcp: tcp,
        }
    }
}

fn egress_config(
    port: u16,
    net: NowhereNet,
    morph: Morph,
    mode: &str,
    pin: &str,
) -> NowhereEgressServer {
    let mut config = NowhereEgressServer {
        server: "127.0.0.1".into(),
        port,
        password: KEY.into(),
        net,
        sni: "localhost".into(),
        pin: pin.into(),
        skip_cert_verify: false,
        morph: false,
        cipher: Default::default(),
        grade: Default::default(),
        udp_mode: if mode == "target" {
            NowhereUdpMode::Target
        } else {
            NowhereUdpMode::Socket
        },
        congestion_controller: "bbr".into(),
        cwnd: 0,
    };
    morph.egress(&mut config);
    config
}

fn start_egress(
    run: &Running,
    config: NowhereEgressServer,
) -> concord_common::serve::RunningBackgroundService {
    let dir = tempfile::tempdir().unwrap();
    let home = Arc::new(concord_platform::HomeDir::new(dir.path()));
    let keep = Keep::Named("nowhere-egress-e2e".into());
    let mut carried = Carried::default();
    let installed = Carried::default();
    let clock = Arc::new(concord_common::ClockOffset::default());
    let resolver = Arc::new(IpOnly) as Arc<dyn HostResolver>;
    let sockets = run.sockets.clone() as Arc<dyn concord_common::SocketFactory>;
    let mut env = ServerEnv {
        home: &home,
        tasks: &run.tasks,
        keep: &keep,
        installed: &installed,
        carried: &mut carried,
        clock: &clock,
        resolver: Some(&resolver),
        trust: None,
        sockets: Some(&sockets),
    };
    let handle = build_background(&ListenerKind::NowhereEgress(config), &mut env, 0)
        .unwrap()
        .unwrap();
    handle
        .start(run.cx(Echo::new(run.tasks.clone()).without_inbound_addr()))
        .unwrap()
}

fn outbound(
    _run: &Running,
    port: u16,
    pin: &str,
    net: &str,
    mode: &str,
    morph: Morph,
) -> Arc<dyn concord_common::Outbound> {
    let mut value = json!({"name":"vector","type":"nowhere","server":"127.0.0.1","port":port,"password":KEY,"net":net,"udp-mode":mode,"pin":pin,"skip-cert-verify":false,"congestion-controller":"bbr"});
    if let (Some(value), Some(fields)) = (value.as_object_mut(), morph.fields().as_object()) {
        value.extend(fields.clone());
    }
    let Value::Object(value) = value else {
        unreachable!()
    };
    let concord_config::ProxyParse::Ok(def) = parse_proxy(&value, &Capabilities::full()).unwrap()
    else {
        panic!("parse")
    };
    let tracker = TaskTracker::new();
    let tasks = Tasks::current(tracker, CancellationToken::new());
    let ctx = crate::BuildCtx::new(TrustStore::new(b"", Vec::new()), tasks);
    crate::build_outbound(&def, &ctx).unwrap()
}

async fn tcp_case(run: &Running, port: u16, pin: &str, net: &str, morph: Morph) {
    let outbound = outbound(run, port, pin, net, "socket", morph);
    let env = run.env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let mut stream = tokio::time::timeout(
        WAIT,
        outbound.connect(&cx, &Address::new("origin.test", 443)),
    )
    .await
    .unwrap()
    .unwrap();
    let payload = b"exact Nowhere TCP payload without a leading NUL";
    stream.write_all(payload).await.unwrap();
    let mut got = vec![0; payload.len()];
    tokio::time::timeout(WAIT, stream.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
}

async fn udp_case(run: &Running, port: u16, pin: &str, net: &str, mode: &str, morph: Morph) {
    let outbound = outbound(run, port, pin, net, mode, morph);
    let env = run.env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let target = Address::new("origin.test", 53);
    let session = tokio::time::timeout(WAIT, outbound.associate(&cx, &target))
        .await
        .unwrap()
        .unwrap();
    let payload = vec![0x5a; 4096];
    let mut packet = PacketBuf::from_slice(&payload);
    tokio::time::timeout(WAIT, send_packet(session.as_ref(), &mut packet, &target))
        .await
        .unwrap()
        .unwrap();
    let (got, from) = tokio::time::timeout(WAIT, recv_packet(session.as_ref()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.as_slice(), payload.as_slice());
    assert_eq!(from, target);
    session.close();
}

#[tokio::test]
async fn self_loop_portal_direct_tcp_udp_socket_target_morph_pin() {
    for morph in Morph::all() {
        for mode in ["socket", "target"] {
            let run = Running::new();
            let portal = PortalRun::start(&run, false, morph, mode).await;
            for net in ["tcp", "udp"] {
                tcp_case(&run, portal.port, &portal.pin, net, morph).await;
                udp_case(&run, portal.port, &portal.pin, net, mode, morph).await;
            }
            assert!(!concord_common::sync::lock(&portal.handler.tcp).is_empty());
            assert!(!concord_common::sync::lock(&portal.handler.udp).is_empty());
            run.stop().await;
        }
    }
}

#[tokio::test]
async fn self_loop_egress_bridge_tcp_exact_payload_all_carrier_pairs_morph_pin() {
    for morph in Morph::all() {
        for (vector, egress) in [
            ("tcp", NowhereNet::Udp),
            ("udp", NowhereNet::Tcp),
            ("tcp", NowhereNet::Tcp),
            ("udp", NowhereNet::Udp),
        ] {
            let run = Running::new();
            let portal = PortalRun::start(&run, true, morph, "socket").await;
            let egress = start_egress(
                &run,
                egress_config(portal.port, egress, morph, "socket", &portal.pin),
            );
            tcp_case(&run, portal.port, &portal.pin, vector, morph).await;
            egress.stop().await;
            run.stop().await;
        }
    }
}

#[tokio::test]
async fn self_loop_egress_bridge_udp_socket_target_all_carrier_pairs_morph_pin() {
    for morph in Morph::all() {
        for (vector, egress) in [
            ("tcp", NowhereNet::Udp),
            ("udp", NowhereNet::Tcp),
            ("tcp", NowhereNet::Tcp),
            ("udp", NowhereNet::Udp),
        ] {
            for mode in ["socket", "target"] {
                let run = Running::new();
                let portal = PortalRun::start(&run, true, morph, mode).await;
                let egress = start_egress(
                    &run,
                    egress_config(portal.port, egress, morph, mode, &portal.pin),
                );
                udp_case(&run, portal.port, &portal.pin, vector, mode, morph).await;
                egress.stop().await;
                run.stop().await;
            }
        }
    }
}

fn endpoint_for_reload(
    run: &Running,
    config: NowhereServer,
) -> concord_common::serve::UdpEndpointService {
    let dir = tempfile::tempdir().unwrap();
    let home = Arc::new(concord_platform::HomeDir::new(dir.path()));
    let keep = Keep::Named("reload".into());
    let mut carried = Carried::default();
    let installed = Carried::default();
    let clock = Arc::new(concord_common::ClockOffset::default());
    let mut env = ServerEnv {
        home: &home,
        tasks: &run.tasks,
        keep: &keep,
        installed: &installed,
        carried: &mut carried,
        clock: &clock,
        resolver: None,
        trust: None,
        sockets: None,
    };
    super::super::super::quic::endpoint(SharedPortal(Arc::new(
        Portal::new(&config, &mut env).unwrap(),
    )))
}

fn background_handle(run: &Running, config: NowhereEgressServer) -> BackgroundServiceHandle {
    let dir = tempfile::tempdir().unwrap();
    let home = Arc::new(concord_platform::HomeDir::new(dir.path()));
    let keep = Keep::Named("reload-egress".into());
    let mut carried = Carried::default();
    let installed = Carried::default();
    let clock = Arc::new(concord_common::ClockOffset::default());
    let sockets = run.sockets.clone() as Arc<dyn concord_common::SocketFactory>;
    let mut env = ServerEnv {
        home: &home,
        tasks: &run.tasks,
        keep: &keep,
        installed: &installed,
        carried: &mut carried,
        clock: &clock,
        resolver: None,
        trust: None,
        sockets: Some(&sockets),
    };
    build_background(&ListenerKind::NowhereEgress(config), &mut env, 0)
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn self_loop_same_config_reload_preserves_portal_socket_and_egress() {
    let run = Running::new();
    let (mut config, pin) = make_portal(Morph::Off, "socket");
    config.egress = true;
    let portal = PortalRun::start_config(&run, config.clone(), pin.clone()).await;
    let egress = start_egress(
        &run,
        egress_config(portal.port, NowhereNet::Tcp, Morph::Off, "socket", &pin),
    );
    let mut next_config = config.clone();
    next_config.cwnd = 64;
    assert_eq!(
        portal.reload.reload(
            &endpoint_for_reload(&run, next_config),
            run.cx(Echo::new(run.tasks.clone()))
        ),
        ReloadOutcome::Rebind
    );
    assert_eq!(
        portal.reload.reload(
            &endpoint_for_reload(&run, config),
            run.cx(Echo::new(run.tasks.clone()))
        ),
        ReloadOutcome::Applied
    );
    assert_eq!(
        egress.reload(
            &background_handle(
                &run,
                egress_config(portal.port, NowhereNet::Tcp, Morph::Off, "socket", &pin)
            ),
            run.cx(Echo::new(run.tasks.clone()))
        ),
        ReloadOutcome::Applied
    );
    let mut changed = egress_config(portal.port, NowhereNet::Tcp, Morph::Off, "socket", &pin);
    changed.password = "fedcba9876543210fedcba9876543210".into();
    assert_eq!(
        egress.reload(
            &background_handle(&run, changed),
            run.cx(Echo::new(run.tasks.clone()))
        ),
        ReloadOutcome::Rebind
    );
    egress.stop().await;
    run.stop().await;
}

#[tokio::test]
async fn self_loop_egress_tls_start_dials_once_and_keeps_standby() {
    let run = Running::new();
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(tokio::sync::Notify::new());
    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tasks = run.tasks.clone();
    let (notify, count) = (accepted.clone(), counter.clone());
    let stop = run.stop.clone();
    tasks.spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = stop.cancelled() => break,
                accepted = listener.accept() => accepted,
            };
            let Ok((_socket, _)) = accepted else { break };
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            notify.notify_one();
        }
    });
    let egress = start_egress(
        &run,
        egress_config(
            port,
            NowhereNet::Tcp,
            Morph::Off,
            "socket",
            &"00".repeat(32),
        ),
    );
    tokio::time::timeout(WAIT, accepted.notified())
        .await
        .unwrap();
    assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 1);
    egress.stop().await;
    run.stop().await;
}

#[tokio::test]
async fn tls_standby_eof_before_flow_request_retires_silently() {
    let run = Running::new();
    let portal = PortalRun::start(&run, false, Morph::Off, "socket").await;
    let options = TlsOptions {
        server_name: Some("localhost".to_string()),
        alpn: vec!["nw3".to_string()],
        skip_cert_verify: true,
        ..TlsOptions::default()
    };
    let connector = TlsConnector::tls13_only(options, TrustStore::new(b"", Vec::new())).unwrap();
    let raw = TcpStream::connect((Ipv4Addr::LOCALHOST, portal.port))
        .await
        .unwrap();
    let (conn, exporter) = connector
        .connect_with_exporter(Box::new(raw), "localhost")
        .await
        .unwrap();
    let credentials =
        crate::nowhere::protocol::Credentials::from_shared_key(KEY.as_bytes()).unwrap();
    let auth = credentials
        .auth_frame(
            crate::nowhere::protocol::ConnectionRole::Vector,
            crate::nowhere::protocol::AuthTransport::TlsTcp,
            &exporter,
        )
        .unwrap();
    let (mut read, mut write) = Box::new(conn).into_split();
    write.write_all(&auth).await.unwrap();
    write.flush().await.unwrap();
    write.shutdown().await.unwrap();
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(WAIT, read.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(concord_common::sync::lock(&portal.handler.tcp).is_empty());
    run.stop().await;
}

#[tokio::test]
async fn self_loop_stop_cancels_an_active_tcp_flow() {
    let run = Running::new();
    let portal = PortalRun::start(&run, false, Morph::Off, "socket").await;
    let outbound = outbound(&run, portal.port, &portal.pin, "tcp", "socket", Morph::Off);
    let env = run.env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let mut stream = tokio::time::timeout(
        WAIT,
        outbound.connect(&cx, &Address::new("origin.test", 443)),
    )
    .await
    .unwrap()
    .unwrap();
    stream.write_all(b"active").await.unwrap();
    let mut got = [0; 6];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"active");
    tokio::time::timeout(WAIT, run.stop()).await.unwrap();
}

#[tokio::test]
async fn self_loop_quic_reuses_connection_after_tcp_for_udp() {
    let run = Running::new();
    let portal = PortalRun::start(&run, false, Morph::Off, "socket").await;
    let outbound = outbound(&run, portal.port, &portal.pin, "udp", "socket", Morph::Off);
    let env = run.env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let mut stream = tokio::time::timeout(
        WAIT,
        outbound.connect(&cx, &Address::new("origin.test", 443)),
    )
    .await
    .unwrap()
    .unwrap();
    stream.write_all(b"first").await.unwrap();
    let mut got = [0; 5];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"first");
    drop(stream);
    let target = Address::new("origin.test", 53);
    let session = tokio::time::timeout(WAIT, outbound.associate(&cx, &target))
        .await
        .unwrap()
        .unwrap();
    let payload = vec![0x5a; 4096];
    let mut packet = PacketBuf::from_slice(&payload);
    tokio::time::timeout(WAIT, send_packet(session.as_ref(), &mut packet, &target))
        .await
        .unwrap()
        .unwrap();
    let (got, from) = tokio::time::timeout(WAIT, recv_packet(session.as_ref()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.as_slice(), payload.as_slice());
    assert_eq!(from, target);
    session.close();
    drop(session);
    drop(outbound);
    run.stop().await;
}

#[tokio::test]
async fn self_loop_quic_udp_close_ends_portal_flow_promptly() {
    let run = Running::new();
    let portal = PortalRun::start(&run, false, Morph::Off, "socket").await;
    let outbound = outbound(&run, portal.port, &portal.pin, "udp", "socket", Morph::Off);
    let env = run.env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let target = Address::new("origin.test", 53);
    let session = tokio::time::timeout(WAIT, outbound.associate(&cx, &target))
        .await
        .unwrap()
        .unwrap();
    let payload = vec![0x5a; 4096];
    let mut packet = PacketBuf::from_slice(&payload);
    send_packet(session.as_ref(), &mut packet, &target)
        .await
        .unwrap();
    let (got, from) = recv_packet(session.as_ref()).await.unwrap();
    assert_eq!(got.as_slice(), payload.as_slice());
    assert_eq!(from, target);

    assert!(portal.portal.ctx.flows.available_permits() < super::super::FLOW_LIMIT);
    session.close();
    drop(session);
    let mut tick = tokio::time::interval(Duration::from_millis(10));
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if portal.portal.ctx.flows.available_permits() == super::super::FLOW_LIMIT {
                break;
            }
            tick.tick().await;
        }
    })
    .await
    .expect("QUIC UDP close left the Portal flow active");

    let session = tokio::time::timeout(WAIT, outbound.associate(&cx, &target))
        .await
        .unwrap()
        .unwrap();
    let mut packet = PacketBuf::from_slice(&payload);
    send_packet(session.as_ref(), &mut packet, &target)
        .await
        .unwrap();
    let (got, from) = recv_packet(session.as_ref()).await.unwrap();
    assert_eq!(got.as_slice(), payload.as_slice());
    assert_eq!(from, target);
    session.close();
    run.stop().await;
}

#[tokio::test]
async fn self_loop_quic_udp_peer_stop_wakes_session_without_idle_timeout() {
    let run = Running::new();
    let portal = PortalRun::start(&run, false, Morph::Off, "socket").await;
    let outbound = outbound(&run, portal.port, &portal.pin, "udp", "socket", Morph::Off);
    let env = run.env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let target = Address::new("origin.test", 53);
    let session = tokio::time::timeout(WAIT, outbound.associate(&cx, &target))
        .await
        .unwrap()
        .unwrap();
    let payload = vec![0x5a; 4096];
    let mut packet = PacketBuf::from_slice(&payload);
    send_packet(session.as_ref(), &mut packet, &target)
        .await
        .unwrap();
    let (got, from) = recv_packet(session.as_ref()).await.unwrap();
    assert_eq!(got.as_slice(), payload.as_slice());
    assert_eq!(from, target);

    let (_, received) = tokio::time::timeout(WAIT, async {
        tokio::join!(run.stop(), recv_packet(session.as_ref()))
    })
    .await
    .expect("peer QUIC close did not wake the UDP session");
    assert!(received.is_err());
}
