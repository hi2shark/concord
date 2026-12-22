#![allow(clippy::disallowed_methods, reason = "raw loopback test client")]

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_api::{Control, ControlOptions, ControlService, EventBus, Origin, Reload};
use concord_engine::{Engine, EngineConfig, HostProfile};
use concord_platform::NativePlatform;
use concord_proto::MAX_MESSAGE;
use concord_proto::types::CoreInitParams;
use http::header::{HOST, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::auth::{ControlToken, authorized, host_is_loopback};
use super::ws::LoopbackControl;
use super::{LoopbackError, parse_listen_addr, serve};

#[path = "token_tests.rs"]
mod token;

const WAIT: Duration = Duration::from_secs(5);
const PROFILE: &str = "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n";
const TOKEN: &str = "loopback-secret";

struct Rig {
    control: Arc<Control>,
    stop: CancellationToken,
    task: JoinHandle<()>,
    addr: SocketAddr,
    _home: tempfile::TempDir,
}

impl Rig {
    async fn new(token: Option<ControlToken>) -> Self {
        let home = tempfile::tempdir().unwrap();
        let bus = EventBus::new();
        let engine = Engine::new(EngineConfig {
            sink: bus.clone(),
            host: HostProfile::native(),
            platform: Arc::new(NativePlatform::new()),
        });
        let control = Control::new(
            engine,
            bus,
            ControlOptions {
                privileged: false,
                capabilities: Vec::new(),
                build: "test".to_owned(),
                profile_controller: true,
            },
        );
        control
            .core_init(CoreInitParams {
                home: home.path().to_string_lossy().into_owned(),
                sdk_int: None,
            })
            .await
            .unwrap();
        control
            .reload_profile_as(Origin::Host, Reload::Text(PROFILE.to_owned()))
            .await
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let task = tokio::spawn(serve(
            control.clone(),
            listener,
            token.clone(),
            stop.clone(),
        ));
        Self {
            control,
            stop,
            task,
            addr,
            _home: home,
        }
    }

    async fn close(mut self) {
        self.stop.cancel();
        timeout(WAIT, &mut self.task)
            .await
            .expect("loopback server stopped")
            .expect("loopback server task");
        timeout(WAIT, self.control.shutdown())
            .await
            .expect("engine shutdown");
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Reply {
        request(self.addr, method, path, headers, body).await
    }

    async fn get(&self, path: &str) -> Reply {
        self.request("GET", path, &[], &[]).await
    }

    async fn post(&self, path: &str, value: &Value) -> Reply {
        post_json(self.addr, path, value).await
    }

    async fn status(&self, method: &str, path: &str, body: &[u8]) -> u16 {
        self.request(method, path, &[], body).await.status
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

#[derive(Debug)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

async fn read_head(reader: &mut BufReader<TcpStream>) -> io::Result<Reply> {
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let status = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    let mut headers = Vec::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok(Reply {
        status,
        headers,
        body: Vec::new(),
    })
}

async fn read_chunked(reader: &mut BufReader<TcpStream>) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        reader.read_line(&mut line).await?;
        let size = usize::from_str_radix(line.trim().split(';').next().unwrap(), 16).unwrap();
        if size == 0 {
            loop {
                line.clear();
                reader.read_line(&mut line).await?;
                if line == "\r\n" || line == "\n" {
                    return Ok(body);
                }
            }
        }
        let start = body.len();
        body.resize(start + size, 0);
        reader.read_exact(&mut body[start..]).await?;
        reader.read_exact(&mut [0; 2]).await?;
    }
}

async fn read_full(reader: &mut BufReader<TcpStream>, mut reply: Reply) -> io::Result<Reply> {
    if reply
        .header("transfer-encoding")
        .is_some_and(|v| v.contains("chunked"))
    {
        reply.body = read_chunked(reader).await?;
    } else if let Some(length) = reply.header("content-length") {
        reply.body.resize(length.parse().unwrap(), 0);
        reader.read_exact(&mut reply.body).await?;
    } else if reply.status != 204 && reply.status != 304 && !(100..200).contains(&reply.status) {
        reader.read_to_end(&mut reply.body).await?;
    }
    Ok(reply)
}

async fn request_at(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    declared: Option<usize>,
) -> Reply {
    timeout(WAIT, async {
        let mut socket = TcpStream::connect(addr).await?;
        let mut request = format!("{method} {path} HTTP/1.1\r\n");
        if !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("host"))
        {
            request.push_str(&format!("Host: {addr}\r\n"));
        }
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("Connection: close\r\n");
        request.push_str(&format!(
            "Content-Length: {}\r\n\r\n",
            declared.unwrap_or(body.len())
        ));
        socket.write_all(request.as_bytes()).await?;
        if !body.is_empty() {
            socket.write_all(body).await?;
        }
        socket.flush().await?;
        let mut reader = BufReader::new(socket);
        let head = read_head(&mut reader).await?;
        read_full(&mut reader, head).await
    })
    .await
    .expect("HTTP response")
    .expect("HTTP IO")
}

async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Reply {
    request_at(addr, method, path, headers, body, None).await
}

async fn post_json(addr: SocketAddr, path: &str, value: &Value) -> Reply {
    request(
        addr,
        "POST",
        path,
        &[("content-type", "application/json")],
        &serde_json::to_vec(value).unwrap(),
    )
    .await
}

#[test]
#[rustfmt::skip]
fn listen_addresses_accept_only_literal_loopback_socket_addrs() {
    for text in ["127.0.0.1:0", "127.1.2.3:9090", "[::1]:0"] {
        assert_eq!(parse_listen_addr(text).unwrap().to_string(), text);
    }
    for text in ["0.0.0.0:9090", "192.0.2.1:9090", "localhost:9090", "127.0.0.1", "[::1]", "127.0.0.1:70000", ":::1"] {
        assert!(matches!(parse_listen_addr(text), Err(LoopbackError::Address(_))), "{text}");
    }
}

#[test]
#[rustfmt::skip]
fn authorization_requires_bearer_and_ignores_query_tokens() {
    let token = ControlToken::new(TOKEN.to_owned());
    let headers = |value: Option<&str>| {
        let mut headers = HeaderMap::new();
        if let Some(value) = value {
            headers.insert(http::header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        }
        headers
    };
    assert!(authorized(None, &headers(None)));
    for value in [None, Some("Bearer wrong"), Some("Basic loopback-secret"), Some("bearer loopback-secret")] {
        assert!(!authorized(Some(&token), &headers(value)), "{value:?}");
    }
    assert!(authorized(Some(&token), &headers(Some("Bearer loopback-secret"))));
}

#[test]
#[rustfmt::skip]
fn host_validation_rejects_missing_multiple_remote_and_malformed_values() {
    let mut headers = HeaderMap::new();
    assert!(!host_is_loopback(&headers));
    headers.append(HOST, HeaderValue::from_static("localhost"));
    headers.append(HOST, HeaderValue::from_static("127.0.0.1"));
    assert!(!host_is_loopback(&headers));
    for value in ["example.test", "0.0.0.0:80", "127.0.0.1:no", "127.0.0.1:70000", "127.0.0.1:+80", "localhost:+80", "[::1]:+80", "[::1", "[::1]bad", "::1", ""] {
        headers.clear();
        headers.insert(HOST, HeaderValue::from_str(value).unwrap());
        assert!(!host_is_loopback(&headers), "{value}");
    }
    for value in ["localhost", "LOCALHOST:80", "127.0.0.1", "127.1.2.3:80", "[::1]", "[::1]:80"] {
        headers.clear();
        headers.insert(HOST, HeaderValue::from_str(value).unwrap());
        assert!(host_is_loopback(&headers), "{value}");
    }
}

#[tokio::test]
async fn disabling_rules_enables_stats_only_when_disabling() {
    let rig = Rig::new(None).await;
    assert!(!rig.control.engine().rules()[0].disabled);

    assert_eq!(rig.post("/rules/disable", &json!({})).await.status, 204);
    assert!(!rig.control.engine().rules()[0].disabled);

    assert_eq!(
        rig.post("/rules/disable", &json!({"0": false}))
            .await
            .status,
        204
    );
    assert!(!rig.control.engine().rules()[0].disabled);

    assert_eq!(
        rig.post("/rules/disable", &json!({"0": true})).await.status,
        204
    );
    assert!(rig.control.engine().rules()[0].disabled);

    assert_eq!(
        rig.post("/rules/disable", &json!({"0": false}))
            .await
            .status,
        204
    );
    assert!(!rig.control.engine().rules()[0].disabled);
    rig.close().await;
}

#[tokio::test]
async fn rest_routes_cover_success_and_input_errors() {
    let rig = Rig::new(None).await;
    let health = rig.get("/health").await;
    assert_eq!(health.status, 200);
    assert_eq!(
        health.header("content-type"),
        Some("application/json; charset=utf-8")
    );
    assert_eq!(health.json()["ok"], true);
    assert!(health.json()["state"].is_string());
    assert!(health.body.ends_with(b"\n"));

    for path in ["/stats", "/stats?view=summary", "/stats?view=detail"] {
        let reply = rig.get(path).await;
        assert_eq!(reply.status, 200, "{path}");
        assert!(reply.json()["rss"].is_u64());
    }
    assert_eq!(rig.status("GET", "/stats?view=bad", &[]).await, 400);
    assert_eq!(rig.status("GET", "/stats?view=%ZZ", &[]).await, 400);
    let traffic = rig.get("/traffic").await.json();
    assert!(traffic["totalUp"].is_i64() && traffic["totalDown"].is_i64());
    let connections = rig.get("/connections").await.json();
    assert!(connections["connections"].is_array());

    assert_eq!(rig.status("DELETE", "/connections", &[]).await, 204);
    assert_eq!(rig.status("DELETE", "/connections/123", &[]).await, 204);
    assert_eq!(rig.status("DELETE", "/connections/nope", &[]).await, 400);
    assert_eq!(rig.status("POST", "/memory/release", &[]).await, 204);
    for body in [json!({"0": true}), json!({})] {
        assert_eq!(rig.post("/rules/disable", &body).await.status, 204);
    }
    for body in [json!({"x": true}), json!({"0": "yes"}), json!([])] {
        assert_eq!(rig.post("/rules/disable", &body).await.status, 400);
    }
    for path in ["/cache/dns/flush", "/cache/fakeip/flush"] {
        assert_eq!(rig.status("POST", path, &[]).await, 204);
    }
    let reload = rig
        .post("/config/reload?force=true", &json!({ "payload": PROFILE }))
        .await;
    assert_eq!(reload.status, 200);
    assert!(reload.json()["warnings"].is_array());
    assert_eq!(
        rig.post("/config/reload?force=false", &json!({ "payload": PROFILE }))
            .await
            .status,
        200
    );
    let whitespace = rig.request("POST", "/config/reload", &[], b" \r\n").await;
    assert_eq!(whitespace.status, 200);
    assert!(whitespace.json()["warnings"].is_array());
    assert_eq!(
        rig.status("POST", "/config/reload?force=maybe", &[]).await,
        400
    );
    assert_eq!(rig.status("GET", "/missing", &[]).await, 404);
    let wrong_method = rig.request("POST", "/health", &[], &[]).await;
    assert_eq!(wrong_method.status, 405);
    assert_eq!(wrong_method.header("allow"), Some("GET"));
    rig.close().await;
}

#[tokio::test]
#[rustfmt::skip]
async fn authentication_host_and_options_are_enforced() {
    let rig = Rig::new(Some(ControlToken::new(TOKEN.to_owned()))).await;
    let auth = [("authorization", "Bearer loopback-secret")];
    for headers in [vec![], vec![("authorization", "Bearer wrong")], vec![("authorization", "Basic loopback-secret")]] {
        assert_eq!(rig.request("GET", "/health", &headers, &[]).await.status, 401);
    }
    assert_eq!(rig.status("GET", "/health?token=loopback-secret", &[]).await, 401);
    assert_eq!(rig.request("GET", "/health", &auth, &[]).await.status, 200);
    let remote = [("host", "example.test"), ("authorization", "Bearer loopback-secret")];
    assert_eq!(rig.request("GET", "/health", &remote, &[]).await.status, 403);
    assert_eq!(rig.request("GET", "/health", &[("host", "example.test")], &[]).await.status, 403);
    let options = rig.request("OPTIONS", "/health", &[("origin", "https://example.test"), ("access-control-request-method", "GET"), ("authorization", "Bearer loopback-secret")], &[]).await;
    assert!([204, 404, 405].contains(&options.status));
    assert!(!options.headers.iter().any(|(name, _)| name.starts_with("access-control-allow-")));
    rig.close().await;
}

async fn rpc_result(rig: &Rig, method: &str, params: Value) -> Value {
    let reply = rig
        .post(
            "/rpc",
            &json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }),
        )
        .await;
    assert_eq!(
        reply.status,
        200,
        "{method}: {}",
        String::from_utf8_lossy(&reply.body)
    );
    let value = reply.json();
    assert!(value.get("error").is_none(), "{method}: {value}");
    value["result"].clone()
}

#[tokio::test]
async fn rpc_unary_methods_and_errors() {
    let rig = Rig::new(None).await;
    let hello = rpc_result(
        &rig,
        "core.hello",
        json!({"protocol": {"min": 1, "max": 1}, "client": {"name": "loopback-test", "version": "1"}}),
    )
    .await;
    assert_eq!(hello["server"]["build"], "test");
    assert!(rpc_result(&rig, "core.stats", json!({})).await["rss"].is_u64());
    assert!(rpc_result(&rig, "core.lastWarnings", json!({})).await["warnings"].is_array());
    assert!(rpc_result(&rig, "usage.take", json!({})).await["entries"].is_array());
    assert!(
        rpc_result(&rig, "config.general", json!({}))
            .await
            .is_object()
    );
    assert!(rpc_result(&rig, "rule.list", json!({})).await["rules"].is_array());
    assert!(
        rpc_result(&rig, "proxy.groups", json!({}))
            .await
            .is_object()
    );
    assert_eq!(rpc_result(&rig, "engine.start", json!({})).await, json!({}));
    assert_eq!(rpc_result(&rig, "engine.stop", json!({})).await, json!({}));
    assert_eq!(
        rpc_result(&rig, "core.setPressure", json!({ "level": 0 })).await,
        json!({})
    );

    for (method, params, code) in [
        ("missing.method", json!({}), -32601),
        ("debug.crash", json!({}), -32601),
        ("engine.state", json!({}), -32600),
        ("core.stats", json!([]), -32602),
    ] {
        let reply = rig
            .post(
                "/rpc",
                &json!({ "jsonrpc": "2.0", "id": 2, "method": method, "params": params }),
            )
            .await;
        assert_eq!(reply.status, 200);
        assert_eq!(reply.json()["error"]["code"], code, "{method}");
    }
    let bad_version = rig
        .post(
            "/rpc",
            &json!({ "jsonrpc": "1.0", "id": 3, "method": "core.stats" }),
        )
        .await;
    assert_eq!(bad_version.status, 400);
    assert_eq!(bad_version.json()["error"]["code"], -32600);
    let bad_json = rig.request("POST", "/rpc", &[], b"{").await;
    assert_eq!(bad_json.status, 400);
    assert_eq!(bad_json.json()["error"]["code"], -32700);
    let oversized = request_at(
        rig.addr,
        "POST",
        "/rpc",
        &[],
        &[],
        Some((MAX_MESSAGE + 1) as usize),
    )
    .await;
    assert_eq!(oversized.status, 413);
    assert_eq!(oversized.json()["error"], "Payload too large");
    rig.close().await;
}

struct SseClient {
    reader: BufReader<TcpStream>,
}

#[tokio::test]
async fn sse_dropped_events_are_wrapped_and_resync_is_explicit() {
    use concord_api::Delivery;
    use futures_util::StreamExt;

    let events = futures_util::stream::iter(vec![
        Delivery::Event {
            data: br#"{"n":1}"#.to_vec(),
            dropped: 0,
        },
        Delivery::Event {
            data: br#"{"n":2}"#.to_vec(),
            dropped: 2,
        },
        Delivery::Resync,
    ])
    .boxed();
    let frames = super::rpc::sse_frames(
        super::rpc::StreamReply {
            snapshot: Some(br#"{"state":"running"}"#.to_vec()),
            events,
        },
        CancellationToken::new(),
    );
    let mut text = String::new();
    let mut frames = frames;
    while let Some(frame) = frames.next().await {
        let data = frame.unwrap().into_data().unwrap();
        text.push_str(std::str::from_utf8(&data).unwrap());
    }
    assert_eq!(
        text,
        concat!(
            "event: snapshot\ndata: {\"state\":\"running\"}\n\n",
            "event: event\ndata: {\"n\":1}\n\n",
            "event: event\ndata: {\"data\":{\"n\":2},\"dropped\":2}\n\n",
            "event: resync\ndata: {}\n\n",
        )
    );
}

impl SseClient {
    async fn open(addr: SocketAddr, method: &str, path: &str, body: &[u8]) -> Self {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: keep-alive\r\nContent-Length: {}\r\n",
            body.len()
        );
        if !body.is_empty() {
            request.push_str("Content-Type: application/json\r\n");
        }
        request.push_str("\r\n");
        socket.write_all(request.as_bytes()).await.unwrap();
        socket.write_all(body).await.unwrap();
        let mut reader = BufReader::new(socket);
        let head = read_head(&mut reader).await.unwrap();
        assert_eq!(head.status, 200, "{}", String::from_utf8_lossy(&head.body));
        assert!(
            head.header("content-type")
                .unwrap()
                .starts_with("text/event-stream")
        );
        Self { reader }
    }

    async fn next(&mut self) -> io::Result<Option<(String, Value)>> {
        let mut event = None;
        let mut data: Option<String> = None;
        let mut line = String::new();
        loop {
            line.clear();
            if self.reader.read_line(&mut line).await? == 0 {
                return Ok(None);
            }
            if line == "\r\n" || line == "\n" {
                if let (Some(event), Some(data)) = (event.take(), data.take()) {
                    return Ok(Some((event, serde_json::from_str(&data)?)));
                }
            } else if let Some(value) = line.strip_prefix("event:") {
                event = Some(value.trim().to_owned());
            } else if let Some(value) = line.strip_prefix("data:") {
                data = Some(value.trim().to_owned());
            }
        }
    }
}

#[tokio::test]
async fn sse_streams_publish_snapshots_and_stop_promptly() {
    let rig = Rig::new(None).await;
    assert_eq!(rig.status("GET", "/stream/missing.method", &[]).await, 404);
    assert_eq!(rig.status("GET", "/stream/debug.crash", &[]).await, 404);
    assert_eq!(
        rig.post(
            "/rpc/stream",
            &json!({ "method": "core.stats", "params": {} })
        )
        .await
        .status,
        400
    );
    assert_eq!(
        rig.status("GET", "/stream/engine.state?params=%7B", &[])
            .await,
        400
    );
    let mut get = SseClient::open(rig.addr, "GET", "/stream/engine.state", &[]).await;
    let (event, snapshot) = get.next().await.unwrap().unwrap();
    assert_eq!(event, "snapshot");
    assert!(snapshot["state"].is_string());
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "engine.state", "params": {}
    }))
    .unwrap();
    let mut post = SseClient::open(rig.addr, "POST", "/rpc/stream", &body).await;
    let (event, snapshot) = post.next().await.unwrap().unwrap();
    assert_eq!(event, "snapshot");
    assert!(snapshot["state"].is_string());
    rpc_result(&rig, "engine.start", json!({})).await;
    for client in [&mut get, &mut post] {
        let (event, state) = timeout(WAIT, client.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(event, "event");
        assert_eq!(state["state"], "running");
    }
    rig.stop.cancel();
    for client in [&mut get, &mut post] {
        let ended = timeout(Duration::from_secs(2), client.next())
            .await
            .expect("idle SSE stopped");
        assert!(ended.is_ok_and(|event| event.is_none()));
    }
    rig.close().await;
}

#[derive(Debug)]
struct WsClient {
    reader: BufReader<TcpStream>,
}

impl WsClient {
    async fn open(
        addr: SocketAddr,
        path: &str,
        authorization: Option<&str>,
    ) -> Result<Self, Reply> {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        let mut request = format!(
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
        );
        if let Some(authorization) = authorization {
            request.push_str(&format!("Authorization: {authorization}\r\n"));
        }
        request.push_str("\r\n");
        socket.write_all(request.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(socket);
        let head = read_head(&mut reader).await.unwrap();
        if head.status != 101 {
            return Err(read_full(&mut reader, head).await.unwrap());
        }
        assert_eq!(
            head.header("sec-websocket-accept"),
            Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        );
        Ok(Self { reader })
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) {
        let mut frame = vec![0x80 | opcode];
        let mask = [1, 2, 3, 4];
        match payload.len() {
            0..=125 => frame.push(0x80 | payload.len() as u8),
            126..=65535 => {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            length => {
                frame.push(0x80 | 127);
                frame.extend_from_slice(&(length as u64).to_be_bytes());
            }
        }
        frame.extend_from_slice(&mask);
        frame.extend(
            payload
                .iter()
                .zip(mask.into_iter().cycle())
                .map(|(byte, key)| byte ^ key),
        );
        self.reader.get_mut().write_all(&frame).await.unwrap();
        self.reader.get_mut().flush().await.unwrap();
    }

    async fn send_text(&mut self, text: &str) {
        self.send_frame(1, text.as_bytes()).await;
    }

    async fn next_text(&mut self) -> io::Result<Option<String>> {
        loop {
            let mut head = [0; 2];
            if let Err(error) = self.reader.read_exact(&mut head).await {
                return if error.kind() == io::ErrorKind::UnexpectedEof {
                    Ok(None)
                } else {
                    Err(error)
                };
            }
            let opcode = head[0] & 0x0f;
            let length = match head[1] & 0x7f {
                126 => {
                    let mut bytes = [0; 2];
                    self.reader.read_exact(&mut bytes).await?;
                    u64::from(u16::from_be_bytes(bytes))
                }
                127 => {
                    let mut bytes = [0; 8];
                    self.reader.read_exact(&mut bytes).await?;
                    u64::from_be_bytes(bytes)
                }
                length => u64::from(length),
            };
            assert_eq!(head[1] & 0x80, 0, "server frame must not be masked");
            let mut payload = vec![0; length as usize];
            self.reader.read_exact(&mut payload).await?;
            match opcode {
                8 => return Ok(None),
                9 => self.send_frame(10, &payload).await,
                1 | 0 => return Ok(Some(String::from_utf8(payload).map_err(io::Error::other)?)),
                _ => {}
            }
        }
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        self.send_text(
            &json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string(),
        )
        .await;
        serde_json::from_str(&self.next_text().await.unwrap().unwrap()).unwrap()
    }
}

#[tokio::test]
#[rustfmt::skip]
async fn websocket_rpc_authenticates_and_closes_cleanly() {
    let rig = Rig::new(Some(ControlToken::new(TOKEN.to_owned()))).await;
    for (path, authorization) in [("/ws", None), ("/ws?token=loopback-secret", None), ("/ws", Some("Bearer wrong"))] {
        assert_eq!(WsClient::open(rig.addr, path, authorization).await.unwrap_err().status, 401);
    }
    let mut socket = timeout(
        WAIT,
        WsClient::open(rig.addr, "/ws", Some("Bearer loopback-secret")),
    )
    .await
    .expect("WebSocket handshake")
    .unwrap();
    let hello = timeout(
        WAIT,
        socket.call(
            "core.hello",
            json!({"protocol": {"min": 1, "max": 1}, "client": {"name": "loopback-test", "version": "1"}, "capabilities": ["debug"]}),
        ),
    )
    .await
    .expect("WebSocket hello reply");
    assert_eq!(hello["result"]["server"]["build"], "test");
    let methods = hello["result"]["methods"].as_array().unwrap();
    assert!(!methods.iter().any(|method| method == "debug.crash"));
    let crash = timeout(WAIT, socket.call("debug.crash", json!({})))
        .await
        .expect("WebSocket debug rejection");
    assert_eq!(crash["error"]["code"], -32601);
    assert!(crash["error"]["message"].as_str().unwrap().contains("debug.crash"));
    assert!(socket.call("core.stats", json!({})).await["result"]["rss"].is_u64());
    rig.stop.cancel();
    let ended = timeout(Duration::from_secs(2), socket.next_text())
        .await
        .expect("WebSocket closed");
    assert!(ended.is_ok_and(|frame| frame.is_none()));
    rig.close().await;
}

#[tokio::test]
async fn websocket_service_reports_debug_disabled() {
    use concord_proto::types::Empty;

    let rig = Rig::new(None).await;
    let service = Arc::new(LoopbackControl(rig.control.clone()));
    assert!(!service.info().debug);
    assert_eq!(rig.control.info().debug, cfg!(feature = "debug"));
    let error = service.debug_crash(Empty {}).await.unwrap_err();
    assert_eq!(error.code(), concord_proto::METHOD_NOT_FOUND);
    assert!(error.message.contains("debug.crash") && error.message.contains("disabled"));
    rig.close().await;
}
