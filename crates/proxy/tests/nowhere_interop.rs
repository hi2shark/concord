#![allow(
    clippy::disallowed_methods,
    reason = "the harness talks to loopback peers and sockets directly"
)]

//! Nowhere v3.7.1 interoperability. Run with
//! `CONCORD_NOWHERE=<nowhere binary> cargo test -p concord-proxy --test nowhere_interop --features server -- --ignored`.
//! Upstream v3.7.1 exposes UDP socket mode only; target mode belongs to the Concord self-loop tests.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use concord_common::{
    Address, DialCx, DialEnv, HostResolver, Initiator, IpVersion, LookupIps, NodeDialer, NullSink,
    PacketBuf, PacketSession, SockOpts, Tasks, recv_packet, send_packet,
};
use concord_config::{Capabilities, parse_proxy};
use concord_net::Sockets;
use concord_platform::NativePlatform;
use concord_proxy::{BuildCtx, build_outbound};
use concord_test_support::{peer, port_to_bind_later, tcp_echo, udp_echo};
use concord_tls::TrustStore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

#[cfg(feature = "server")]
#[path = "nowhere_interop/reverse.rs"]
mod reverse;

const KEY: &str = "0123456789abcdef0123456789abcdef";
const PATIENCE: Duration = Duration::from_secs(15);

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
    ) -> io::Result<concord_common::BoxStream> {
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

fn env() -> DialEnv {
    DialEnv {
        sockets: Arc::new(Sockets::new(Arc::new(NativePlatform::new()))),
        resolver: Arc::new(IpOnly),
        nodes: Arc::new(NoNodes),
        events: Arc::new(NullSink),
        sock_opts: SockOpts::default(),
        tcp_concurrent: false,
        ipv6: true,
        mesh: None,
    }
}

struct Portal {
    child: Child,
    _dir: tempfile::TempDir,
    tls: u16,
    quic: u16,
    pin: String,
}

impl Portal {
    fn start(binary: &str, morph: Morph) -> Self {
        Self::start_with_egress(binary, morph, false)
    }

    fn start_with_egress(binary: &str, morph: Morph, egress: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, made.cert.pem()).unwrap();
        std::fs::write(&key, made.signing_key.serialize_pem()).unwrap();
        let pin = hex(Sha256::digest(made.cert.der().as_ref()));
        let tls = port_to_bind_later();
        let quic = port_to_bind_later();
        let exit = if egress { "&out=egress" } else { "" };
        let url = format!(
            "portal://{KEY}@*/tcp:{tls}/udp:{quic}?tls=2&crt={}&key={}&{}{exit}",
            cert.display(),
            key.display(),
            morph.query()
        );
        let child = Command::new(binary)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            child,
            _dir: dir,
            tls,
            quic,
            pin,
        }
    }

    async fn ready(&self) {
        for _ in 0..100 {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, self.tls))
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("upstream Portal did not listen on TCP {}", self.tls);
    }
}

impl Drop for Portal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Clone, Copy)]
enum Morph {
    Off,
    AesCore,
    ChachaFull,
}

impl Morph {
    fn query(self) -> &'static str {
        match self {
            Self::Off => "morph=0",
            Self::AesCore => "morph=1&grade=core&cipher=aes",
            Self::ChachaFull => "morph=1&grade=full&cipher=chacha",
        }
    }

    fn fields(self) -> Value {
        match self {
            Self::Off => json!({"morph": false}),
            Self::AesCore => json!({"morph": true, "grade": "core", "cipher": "aes"}),
            Self::ChachaFull => json!({"morph": true, "grade": "full", "cipher": "chacha"}),
        }
    }
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn outbound(
    tasks: &Tasks,
    port: u16,
    pin: &str,
    net: &str,
    morph: Morph,
    udp_mode: &str,
) -> Arc<dyn concord_common::Outbound> {
    let mut value = json!({
        "name": "nowhere",
        "type": "nowhere",
        "server": "127.0.0.1",
        "port": port,
        "password": KEY,
        "net": net,
        "udp-mode": udp_mode,
        "pin": pin,
        "congestion-controller": "bbr",
    });
    if let (Some(value), Some(fields)) = (value.as_object_mut(), morph.fields().as_object()) {
        value.extend(fields.clone());
    }
    let parsed = parse_proxy(value.as_object().unwrap(), &Capabilities::full()).unwrap();
    let concord_config::ProxyParse::Ok(def) = parsed else {
        panic!("nowhere config rejected: {parsed:?}");
    };
    let ctx = BuildCtx::new(TrustStore::new(b"", Vec::new()), tasks.clone());
    build_outbound(&def, &ctx).unwrap()
}

async fn tcp_case(outbound: &dyn concord_common::Outbound, env: &DialEnv, target: SocketAddr) {
    let cx = DialCx::new(env, Initiator::Other, None);
    let mut stream = outbound
        .connect(&cx, &Address::Socket(target))
        .await
        .unwrap();
    let payload = b"nowhere tcp interop payload";
    stream.write_all(payload).await.unwrap();
    let mut got = vec![0; payload.len()];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);
    stream.shutdown().await.unwrap();
}

async fn udp_case(
    outbound: &dyn concord_common::Outbound,
    env: &DialEnv,
    target: SocketAddr,
    second: Option<SocketAddr>,
) {
    let cx = DialCx::new(env, Initiator::Other, None);
    let session = outbound
        .associate(&cx, &Address::Socket(target))
        .await
        .unwrap();
    assert_eq!(outbound.multi_destination_udp(), second.is_some());
    let payload = vec![0x5a; 4096];
    for destination in std::iter::once(target).chain(second) {
        let mut packet = PacketBuf::from_slice(&payload);
        tokio::time::timeout(
            PATIENCE,
            send_packet(session.as_ref(), &mut packet, &Address::Socket(destination)),
        )
        .await
        .unwrap()
        .unwrap();
        let (got, from) = tokio::time::timeout(PATIENCE, recv_packet(session.as_ref()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.as_slice(), payload.as_slice());
        assert_eq!(from.to_string(), destination.to_string());
    }
    session.close();
}

#[tokio::test]
#[ignore = "needs CONCORD_NOWHERE"]
async fn concord_vector_to_upstream_portal_supported_matrix() {
    let binary = peer("CONCORD_NOWHERE");
    let tracker = TaskTracker::new();
    let stop = CancellationToken::new();
    let tasks = Tasks::current(tracker.clone(), stop.clone());
    let env = env();
    let tcp_target = tcp_echo().await;
    let udp_target = udp_echo().await;
    let second_target = udp_echo().await;
    for morph in [Morph::Off, Morph::AesCore, Morph::ChachaFull] {
        let portal = Portal::start(&binary, morph);
        portal.ready().await;
        for net in ["tcp", "udp"] {
            for mode in ["socket"] {
                let label = format!("{net}/{mode}/{}", morph.query());
                let port = if net == "tcp" {
                    portal.tls
                } else {
                    portal.quic
                };
                let outbound = outbound(&tasks, port, &portal.pin, net, morph, mode);
                tcp_case(outbound.as_ref(), &env, tcp_target).await;
                udp_case(
                    outbound.as_ref(),
                    &env,
                    udp_target,
                    (mode == "socket").then_some(second_target),
                )
                .await;
                println!("passed {label}");
            }
        }
    }
    tracker.close();
    stop.cancel();
    tracker.wait().await;
}

#[tokio::test]
#[ignore = "needs CONCORD_NOWHERE"]
async fn concord_vector_reuses_upstream_portal_tls_ember_for_sequential_tcp_udp() {
    let binary = peer("CONCORD_NOWHERE");
    let tracker = TaskTracker::new();
    let stop = CancellationToken::new();
    let tasks = Tasks::current(tracker.clone(), stop.clone());
    let env = env();
    let tcp_target = tcp_echo().await;
    let udp_target = udp_echo().await;
    let portal = Portal::start(&binary, Morph::AesCore);
    portal.ready().await;
    let outbound = outbound(
        &tasks,
        portal.tls,
        &portal.pin,
        "tcp",
        Morph::AesCore,
        "socket",
    );
    for _ in 0..3 {
        tcp_case(outbound.as_ref(), &env, tcp_target).await;
        udp_case(outbound.as_ref(), &env, udp_target, Some(udp_target)).await;
    }
    println!("passed sequential TLS TCP+UDP through v3.7.1 Ember standbys");
    tracker.close();
    stop.cancel();
    tracker.wait().await;
}

#[tokio::test]
#[ignore = "needs CONCORD_NOWHERE"]
async fn concord_vector_opens_concurrent_fresh_quic_flows_to_upstream_portal() {
    let binary = peer("CONCORD_NOWHERE");
    let tracker = TaskTracker::new();
    let stop = CancellationToken::new();
    let tasks = Tasks::current(tracker.clone(), stop.clone());
    let env = env();
    let target = tcp_echo().await;
    let portal = Portal::start(&binary, Morph::ChachaFull);
    portal.ready().await;
    let outbound = outbound(
        &tasks,
        portal.quic,
        &portal.pin,
        "udp",
        Morph::ChachaFull,
        "socket",
    );
    let mut flows = Vec::new();
    for _ in 0..16 {
        let outbound = outbound.clone();
        let env = env.clone();
        flows.push(tokio::spawn(async move {
            tcp_case(outbound.as_ref(), &env, target).await;
        }));
    }
    for flow in flows {
        tokio::time::timeout(PATIENCE, flow)
            .await
            .expect("concurrent QUIC flow timed out")
            .unwrap();
    }
    println!("passed 16 concurrent fresh QUIC flows through one shared outbound");
    tracker.close();
    stop.cancel();
    tracker.wait().await;
}

#[cfg(feature = "server")]
#[tokio::test]
#[ignore = "needs CONCORD_NOWHERE"]
async fn upstream_vector_to_concord_portal_supported_matrix() {
    let binary = peer("CONCORD_NOWHERE");
    reverse::run(binary, tcp_echo().await, udp_echo().await).await;
}

#[cfg(feature = "server")]
#[tokio::test]
#[ignore = "needs CONCORD_NOWHERE"]
async fn upstream_and_concord_egress_roles() {
    let binary = peer("CONCORD_NOWHERE");
    reverse::run_egress_roles(binary, tcp_echo().await, udp_echo().await).await;
}
