use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use concord_common::serve::{InboundCx, OnUdp, Peer};
use concord_common::{
    BoxStream, ClockOffset, FlowHandler, FlowMeta, HostResolver, SocketFactory, Tasks, UdpFlow,
    UdpPayload, UdpReply,
};
use concord_config::listener;
use concord_config::report::{LoadReport, Platform};
use concord_net::Sockets;
use concord_platform::HomeDir;
use concord_platform::NativePlatform;
use concord_proxy::server::{Carried, Keep, ServerEnv, build, build_background};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{KEY, Morph, PATIENCE, hex};
use sha2::{Digest, Sha256};

struct Echo {
    tasks: Tasks,
}

impl FlowHandler for Echo {
    fn handle_tcp(&self, _meta: FlowMeta, stream: BoxStream) {
        let tasks = self.tasks.clone();
        tasks.spawn(async move {
            let (mut read, mut write) = stream.into_split();
            let _ = tokio::io::copy(&mut read, &mut write).await;
        });
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        let reply = reply.clone();
        let from = flow.dst.clone();
        let payload = payload.as_slice().to_vec();
        self.tasks.spawn(async move {
            let _ = reply.write_back(&payload, &from).await;
        });
    }
}

struct ReversePortal {
    child: Child,
    socks: u16,
    pin: String,
    port: u16,
    _dir: tempfile::TempDir,
    _udp: Option<concord_common::serve::RunningUdpEndpoint>,
    _tracker: TaskTracker,
    _stop: CancellationToken,
}

impl ReversePortal {
    async fn start(binary: &str, net: &str, morph: Morph, port: u16) -> Self {
        Self::start_with_egress(binary, net, morph, port, false).await
    }

    async fn start_with_egress(
        binary: &str,
        net: &str,
        morph: Morph,
        port: u16,
        egress: bool,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let pin = hex(Sha256::digest(made.cert.der().as_ref()));
        let mut value = serde_json::json!({
            "name": "portal",
            "type": "nowhere",
            "listen": "127.0.0.1",
            "port": port,
            "password": KEY,
            "net": net,
            "egress": egress,
            "certificate": made.cert.pem(),
            "private-key": made.signing_key.serialize_pem(),
        });
        if let (Some(value), Some(fields)) = (value.as_object_mut(), morph.fields().as_object()) {
            value.extend(fields.clone());
        }
        let listeners = vec![value.as_object().unwrap().clone()];
        let mut report = LoadReport::default();
        let defs = listener::read(&listeners, &[], "", "", Platform::TARGET, &mut report).unwrap();
        let tracker = TaskTracker::new();
        let stop = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let sockets: Arc<dyn SocketFactory> =
            Arc::new(Sockets::new(Arc::new(NativePlatform::new())));
        let resolver: Arc<dyn HostResolver> = Arc::new(super::IpOnly);
        let home = Arc::new(HomeDir::new(dir.path()));
        let keep = Keep::Named("portal".into());
        let installed = Carried::default();
        let mut carried = Carried::default();
        let clock = Arc::new(ClockOffset::default());
        let mut env = ServerEnv {
            home: &home,
            tasks: &tasks,
            keep: &keep,
            installed: &installed,
            carried: &mut carried,
            clock: &clock,
            resolver: Some(&resolver),
            trust: None,
            sockets: Some(&sockets),
        };
        let protocol = build(&defs.listeners.first().unwrap().kind, &mut env)
            .unwrap()
            .unwrap();
        let cx = Arc::new(InboundCx {
            name: "portal".into(),
            special: None,
            handler: Arc::new(Echo {
                tasks: tasks.clone(),
            }),
            tasks,
        });
        let mut udp = None;
        if net == "udp" || net == "both" {
            let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
            socket.set_nonblocking(true).unwrap();
            let Some(OnUdp::Endpoint(service)) = protocol.udp else {
                panic!("nowhere UDP endpoint missing");
            };
            let (reload, serve) = service.start(socket, cx.clone()).unwrap();
            udp = Some(reload);
            let (serve, released) = serve.into_parts();
            cx.clone().tasks.spawn(async move {
                serve.await;
                if let Some(released) = released {
                    let _ = released.await;
                }
            });
        }
        if net == "tcp" || net == "both" {
            let Some(service) = protocol.stream else {
                panic!("nowhere stream endpoint missing");
            };
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
                .await
                .unwrap();
            let local = listener.local_addr().unwrap();
            cx.clone().tasks.spawn(async move {
                while let Ok((stream, src)) = listener.accept().await {
                    let service = service.clone();
                    let cx = cx.clone();
                    cx.clone().tasks.spawn(async move {
                        let peer = Peer { src, local };
                        service.serve(stream, peer, cx).await;
                    });
                }
            });
        }
        let carrier = if net == "both" { "tcp" } else { net };
        let (child, socks) = spawn_vector(binary, carrier, port, &pin, morph);
        let child = wait_vector(child, socks).await;
        Self {
            child,
            socks,
            pin,
            port,
            _dir: dir,
            _udp: udp,
            _tracker: tracker,
            _stop: stop,
        }
    }
}

fn spawn_vector(binary: &str, net: &str, port: u16, pin: &str, morph: Morph) -> (Child, u16) {
    let socks = super::port_to_bind_later();
    let url = format!(
        "vector://{KEY}@127.0.0.1/{net}:{port}?in=127.0.0.1:{socks}&pin={pin}&{}",
        morph.query()
    );
    let child = Command::new(binary)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    (child, socks)
}

async fn wait_vector(mut child: Child, socks: u16) -> Child {
    for _ in 0..100 {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, socks))
            .await
            .is_ok()
        {
            return child;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = child.kill();
    panic!("upstream Vector did not listen on SOCKS {socks}");
}

impl Drop for ReversePortal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self._stop.cancel();
        self._tracker.close();
    }
}

struct ConcordEgress {
    _running: concord_common::serve::RunningBackgroundService,
    _tracker: TaskTracker,
    _stop: CancellationToken,
}

impl ConcordEgress {
    async fn start(portal: &super::Portal, net: &str, morph: Morph) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        let mut value = serde_json::json!({
            "name": "egress",
            "type": "nowhere-egress",
            "server": "127.0.0.1",
            "server-port": if net == "tcp" { portal.tls } else { portal.quic },
            "password": KEY,
            "net": net,
            "pin": portal.pin,
            "skip-cert-verify": false,
        });
        if let (Some(value), Some(fields)) = (value.as_object_mut(), morph.fields().as_object()) {
            value.extend(fields.clone());
        }
        let listeners = vec![value.as_object().unwrap().clone()];
        let mut report = LoadReport::default();
        let defs = listener::read(&listeners, &[], "", "", Platform::TARGET, &mut report).unwrap();
        let tracker = TaskTracker::new();
        let stop = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let sockets: Arc<dyn SocketFactory> =
            Arc::new(Sockets::new(Arc::new(NativePlatform::new())));
        let resolver: Arc<dyn HostResolver> = Arc::new(super::IpOnly);
        let keep = Keep::Named("egress".into());
        let installed = Carried::default();
        let mut carried = Carried::default();
        let clock = Arc::new(ClockOffset::default());
        let mut env = ServerEnv {
            home: &home,
            tasks: &tasks,
            keep: &keep,
            installed: &installed,
            carried: &mut carried,
            clock: &clock,
            resolver: Some(&resolver),
            trust: None,
            sockets: Some(&sockets),
        };
        let listener = defs.listeners.first().unwrap();
        let handle = build_background(&listener.kind, &mut env, listener.routing_mark)
            .unwrap()
            .unwrap();
        let cx = Arc::new(InboundCx {
            name: "egress".into(),
            special: None,
            handler: Arc::new(Echo {
                tasks: tasks.clone(),
            }),
            tasks,
        });
        let running = handle.start(cx).unwrap();
        Self {
            _running: running,
            _tracker: tracker,
            _stop: stop,
        }
    }
}

impl Drop for ConcordEgress {
    fn drop(&mut self) {
        self._stop.cancel();
        self._tracker.close();
    }
}

struct UpstreamEgress(Child);

impl UpstreamEgress {
    fn start(binary: &str, net: &str, port: u16, pin: &str, morph: Morph) -> Self {
        let url = format!(
            "egress://{KEY}@127.0.0.1/{net}:{port}?pin={pin}&{}",
            morph.query()
        );
        Self(
            Command::new(binary)
                .arg(url)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }
}

struct UpstreamVector {
    child: Child,
    socks: u16,
}

impl UpstreamVector {
    async fn start(binary: &str, net: &str, port: u16, pin: &str, morph: Morph) -> Self {
        let (child, socks) = spawn_vector(binary, net, port, pin, morph);
        let child = wait_vector(child, socks).await;
        Self { child, socks }
    }
}

impl Drop for UpstreamVector {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for UpstreamEgress {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn greeting(stream: &mut TcpStream) {
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
}

async fn tcp_through_socks(port: u16, target: SocketAddr) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    greeting(&mut stream).await;
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(
        &target
            .ip()
            .to_string()
            .parse::<Ipv4Addr>()
            .unwrap()
            .octets(),
    );
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.first(), Some(&5));
    assert_eq!(reply.get(1), Some(&0));
    let payload = b"upstream vector to concord portal";
    stream.write_all(payload).await.unwrap();
    let mut got = vec![0; payload.len()];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
}

async fn udp_through_socks(port: u16, target: SocketAddr) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client_port = socket.local_addr().unwrap().port();
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    greeting(&mut control).await;
    let mut request = vec![5, 3, 0, 1, 0, 0, 0, 0];
    request.extend_from_slice(&client_port.to_be_bytes());
    control.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    tokio::time::timeout(PATIENCE, control.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.first(), Some(&5));
    assert_eq!(reply.get(1), Some(&0));
    assert_eq!(reply.get(3), Some(&1));
    let relay = SocketAddr::new(
        Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]).into(),
        u16::from_be_bytes([reply[8], reply[9]]),
    );
    let payload = vec![0x5a; 4096];
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(
        &target
            .ip()
            .to_string()
            .parse::<Ipv4Addr>()
            .unwrap()
            .octets(),
    );
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(&payload);
    socket.send_to(&packet, relay).await.unwrap();
    let mut got = vec![0; 65536];
    let (len, _) = tokio::time::timeout(PATIENCE, socket.recv_from(&mut got))
        .await
        .unwrap()
        .unwrap();
    let body = got.get(10..len).unwrap();
    assert_eq!(body, payload.as_slice());
}

use std::time::Duration;

pub(super) async fn run(binary: String, tcp_target: SocketAddr, udp_target: SocketAddr) {
    for morph in [Morph::Off, Morph::AesCore, Morph::ChachaFull] {
        for net in ["tcp", "udp"] {
            let portal =
                ReversePortal::start(&binary, net, morph, super::port_to_bind_later()).await;
            let socks = portal.socks;
            tcp_through_socks(socks, tcp_target).await;
            udp_through_socks(socks, udp_target).await;
            println!(
                "passed upstream vector -> concord portal {net}/{}",
                morph.query()
            );
        }
    }
}

pub(super) async fn run_egress_roles(
    binary: String,
    tcp_target: SocketAddr,
    udp_target: SocketAddr,
) {
    for morph in [Morph::Off, Morph::AesCore, Morph::ChachaFull] {
        for carrier in ["tcp", "udp"] {
            let port = super::port_to_bind_later();
            let portal = ReversePortal::start_with_egress(&binary, "both", morph, port, true).await;
            let _egress = UpstreamEgress::start(&binary, carrier, port, &portal.pin, morph);
            tokio::time::sleep(Duration::from_millis(500)).await;
            tcp_through_socks(portal.socks, tcp_target).await;
            udp_through_socks(portal.socks, udp_target).await;
            let tracker = TaskTracker::new();
            let stop = CancellationToken::new();
            let tasks = Tasks::current(tracker.clone(), stop.clone());
            let env = super::env();
            for net in ["tcp", "udp"] {
                let outbound =
                    super::outbound(&tasks, portal.port, &portal.pin, net, morph, "socket");
                super::tcp_case(outbound.as_ref(), &env, tcp_target).await;
                super::udp_case(outbound.as_ref(), &env, udp_target, Some(udp_target)).await;
            }
            tracker.close();
            stop.cancel();
            tracker.wait().await;
            println!(
                "passed concord portal + upstream egress {carrier}/{} with both vectors",
                morph.query()
            );
        }
        for carrier in ["tcp", "udp"] {
            let portal = super::Portal::start_with_egress(&binary, morph, true);
            portal.ready().await;
            let _egress = ConcordEgress::start(&portal, carrier, morph).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            let port = if carrier == "tcp" {
                portal.tls
            } else {
                portal.quic
            };
            let vector = UpstreamVector::start(&binary, carrier, port, &portal.pin, morph).await;
            tcp_through_socks(vector.socks, tcp_target).await;
            udp_through_socks(vector.socks, udp_target).await;
            println!(
                "passed upstream portal + concord egress {carrier}/{}",
                morph.query()
            );
        }
    }
}
