use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;

use ::http::{HeaderValue, Response, StatusCode, Uri, header};
use bytes::Bytes;
use concord_api::{Control, ControlService, Delivery, EventStream, ServiceInfo};
use concord_proto::types::{
    ClientInfo, HelloParams, HelloResult, Limits, ProtocolRange, ServerInfo,
};
use concord_proto::{ApiError, ErrorData, MAX_REPLY, METHODS, PROTOCOL_VERSION, with_methods};
use futures_util::future::BoxFuture;
use futures_util::{Stream, StreamExt};
use http_body_util::BodyExt;
use http_body_util::StreamBody;
use hyper::body::{Frame, Incoming};
use serde::de::{DeserializeOwned, MapAccess};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use tokio_util::sync::CancellationToken;

use super::http::{self, Body};
use super::routes::Serial;

type FrameResult = Result<Frame<Bytes>, Infallible>;
type FrameStream = Pin<Box<dyn Stream<Item = FrameResult> + Send>>;

pub async fn unary(
    request: hyper::Request<Incoming>,
    control: Arc<Control>,
    serial: Serial,
) -> Response<Body> {
    let bytes = match http::read_body_limited(request).await {
        Ok(bytes) => bytes,
        Err(http::BodyReadError::TooLarge) => return http::payload_too_large(),
        Err(err) => return http::bad_request(&format!("invalid body: {err}")),
    };
    let envelope = match Envelope::parse(&bytes) {
        Ok(envelope) => envelope,
        Err(err) => {
            return http::json_bytes(StatusCode::BAD_REQUEST, rpc_error(None, err));
        }
    };
    let id = envelope.id.as_deref();
    let room = MAX_REPLY.saturating_sub(33 + id.map_or(4, |id| id.get().len()) as u64) as usize;
    let outcome = dispatch(
        control,
        serial,
        &envelope.method,
        envelope.params,
        false,
        room,
    )
    .await;
    http::json_bytes(StatusCode::OK, rpc_reply(id, outcome))
}

pub async fn stream_post(
    request: hyper::Request<Incoming>,
    control: Arc<Control>,
    serial: Serial,
    stop: CancellationToken,
) -> Response<Body> {
    let bytes = match http::read_body_limited(request).await {
        Ok(bytes) => bytes,
        Err(http::BodyReadError::TooLarge) => return http::payload_too_large(),
        Err(err) => return http::bad_request(&format!("invalid body: {err}")),
    };
    let value: serde_json::Value = match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(value) if value.is_object() => value,
        _ => return http::bad_request("expected a JSON object"),
    };
    let Some(method) = value.get("method").and_then(|method| method.as_str()) else {
        return http::bad_request("method must be a string");
    };
    let params = value.get("params").cloned();
    stream_response(control, serial, method, params, stop).await
}

pub async fn stream_get(
    uri: &Uri,
    control: Arc<Control>,
    serial: Serial,
    stop: CancellationToken,
) -> Response<Body> {
    let segments = http::segments(uri.path());
    if segments.len() != 2 || segments[0] != "stream" {
        return http::not_found();
    }
    let params = match http::query(uri, "params") {
        Some(text) => match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(value) if value.is_object() => Some(value),
            _ => return http::bad_request("params must be a JSON object"),
        },
        None => None,
    };
    stream_response(control, serial, &segments[1], params, stop).await
}

async fn stream_response(
    control: Arc<Control>,
    serial: Serial,
    method: &str,
    params: Option<serde_json::Value>,
    stop: CancellationToken,
) -> Response<Body> {
    let raw = params.map(|value| value.to_string());
    let raw = raw
        .as_deref()
        .map(|text| serde_json::from_str::<Box<RawValue>>(text).expect("serialized JSON is valid"));
    let reply = match dispatch(control, serial, method, raw, true, 0).await {
        Ok(Reply::Stream(reply)) => reply,
        Ok(_) => return http::bad_request("method is not a stream"),
        Err(err) => {
            let status = if err.error.code() == concord_proto::METHOD_NOT_FOUND {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            };
            return http::api_error(status, &err.error);
        }
    };
    let frames = StreamBody::new(sse_frames(reply, stop));
    let mut response = Response::new(frames.boxed_unsync());
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}

pub(super) fn sse_frames(reply: StreamReply, stop: CancellationToken) -> FrameStream {
    let initial = reply
        .snapshot
        .map(|snapshot| Ok(frame("snapshot", &snapshot)));
    let events =
        futures_util::stream::unfold((reply.events, stop), |(mut events, stop)| async move {
            let delivery = tokio::select! {
                () = stop.cancelled() => return None,
                delivery = events.next() => delivery,
            };
            let frame = match delivery {
                Some(Delivery::Event { data, dropped }) => {
                    if dropped == 0 {
                        frame("event", &data)
                    } else {
                        let wrapped = format!(
                            "{{\"data\":{},\"dropped\":{dropped}}}",
                            String::from_utf8_lossy(&data)
                        );
                        frame("event", wrapped.as_bytes())
                    }
                }
                Some(Delivery::Resync) => frame("resync", b"{}"),
                None => return None,
            };
            Some((Ok(frame), (events, stop)))
        });
    futures_util::stream::iter(initial).chain(events).boxed()
}

fn frame(event: &str, data: &[u8]) -> Frame<Bytes> {
    let mut text = format!("event: {event}\ndata: ");
    text.push_str(&String::from_utf8_lossy(data));
    text.push_str("\n\n");
    Frame::data(Bytes::from(text.into_bytes()))
}

struct Envelope {
    id: Option<Box<RawValue>>,
    method: String,
    params: Option<Box<RawValue>>,
}

impl Envelope {
    fn parse(bytes: &[u8]) -> Result<Self, RpcError> {
        serde_json::from_slice(bytes).map_err(|err| {
            if err.is_syntax() || err.is_eof() {
                RpcError {
                    error: ApiError::new(ErrorData::InvalidParams { path: None }, "parse error"),
                    code: Some(-32700),
                }
            } else {
                RpcError::invalid_request("invalid request")
            }
        })
    }
}

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(Visitor)
    }
}

struct Visitor;

impl<'de> serde::de::Visitor<'de> for Visitor {
    type Value = Envelope;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON-RPC request object")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut id = None;
        let mut method = None;
        let mut params = None;
        let mut jsonrpc = None;
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value::<Box<RawValue>>()?;
            match key.as_str() {
                "id" => id = Some(value),
                "method" => method = Some(value),
                "params" => params = Some(value),
                "jsonrpc" => jsonrpc = Some(value),
                _ => {}
            }
        }
        if jsonrpc
            .as_ref()
            .is_some_and(|value| value.get() != "\"2.0\"")
        {
            return Err(serde::de::Error::custom("jsonrpc must be 2.0"));
        }
        if let Some(id) = &id {
            let text = id.get().trim();
            let valid = text == "null"
                || text.starts_with('"')
                || serde_json::from_str::<serde_json::Number>(text).is_ok();
            if !valid {
                return Err(serde::de::Error::custom("invalid id"));
            }
        }
        let method = method
            .as_deref()
            .and_then(|raw| serde_json::from_str::<String>(raw.get()).ok())
            .ok_or_else(|| serde::de::Error::custom("method must be a string"))?;
        Ok(Envelope { id, method, params })
    }
}

enum Reply {
    Unary(Vec<u8>),
    Stream(StreamReply),
}

pub(super) struct StreamReply {
    pub(super) snapshot: Option<Vec<u8>>,
    pub(super) events: EventStream<Vec<u8>>,
}

async fn dispatch(
    control: Arc<Control>,
    serial: Serial,
    method: &str,
    raw: Option<Box<RawValue>>,
    stream_only: bool,
    room: usize,
) -> Result<Reply, RpcError> {
    if method == "debug.crash" {
        return Err(disabled_debug().into());
    }
    invoke(control, serial, method, raw, room, stream_only).await
}

pub(super) fn disabled_debug() -> ApiError {
    ApiError::new(
        ErrorData::Unsupported {
            method: Some("debug.crash".to_owned()),
            capability: None,
        },
        "debug.crash is disabled on loopback control",
    )
}

struct RpcError {
    error: ApiError,
    code: Option<i32>,
}

impl RpcError {
    fn invalid_request(message: &'static str) -> Self {
        Self {
            error: ApiError::new(ErrorData::InvalidParams { path: None }, message),
            code: Some(-32600),
        }
    }
}

impl From<ApiError> for RpcError {
    fn from(error: ApiError) -> Self {
        Self { error, code: None }
    }
}

fn decode<T: DeserializeOwned>(raw: Option<&RawValue>) -> Result<T, ApiError> {
    let text = match raw.map(RawValue::get) {
        None | Some("null") => "{}",
        Some(text) if text.trim_start().starts_with('{') => text,
        Some(_) => return Err(ApiError::invalid_params("params must be an object")),
    };
    serde_json::from_str(text).map_err(|err| ApiError::invalid_params(err.to_string()))
}

fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, ApiError> {
    serde_json::to_vec(value).map_err(|err| ApiError::internal(format!("encode result: {err}")))
}

fn hello(control: &Control, raw: Option<&RawValue>) -> Result<Vec<u8>, ApiError> {
    let params = match raw {
        Some(raw) if raw.get() != "null" => decode(Some(raw))?,
        _ => HelloParams {
            protocol: ProtocolRange { min: 1, max: 1 },
            client: ClientInfo {
                name: "loopback".to_owned(),
                version: "1".to_owned(),
            },
            capabilities: Vec::new(),
        },
    };
    if params.protocol.min > PROTOCOL_VERSION || params.protocol.max < PROTOCOL_VERSION {
        return Err(ApiError::unsupported_capability(
            "protocol",
            format!(
                "this core speaks protocol {PROTOCOL_VERSION}, the client {}..{}",
                params.protocol.min, params.protocol.max
            ),
        ));
    }
    let _ = params.capabilities;
    let info: ServiceInfo = control.info();
    let methods = METHODS
        .iter()
        .filter(|method| match method.capability {
            concord_proto::Cap::Debug => false,
            concord_proto::Cap::Mitm => info.features.mitm,
            concord_proto::Cap::None => true,
        })
        .map(|method| method.name.to_owned())
        .collect();
    encode(&HelloResult {
        protocol: PROTOCOL_VERSION,
        server: ServerInfo {
            implementation: info.server.implementation,
            version: info.server.version,
            build: info.server.build,
        },
        platform: info.platform,
        limits: Limits {
            max_message: concord_proto::MAX_MESSAGE,
            max_batch_bytes: concord_proto::MAX_BATCH_BYTES,
        },
        methods,
        features: info.features,
        engine: info.engine,
    })
}

macro_rules! invoke_one {
    (rpc, $control:ident, $fun:ident, $raw:ident, $room:ident, $stream_only:ident) => {
        Box::pin(async move {
            if $stream_only {
                Err(RpcError::invalid_request("method is not a stream"))
            } else {
                Ok(Reply::Unary(hello(&$control, $raw.as_deref())?))
            }
        }) as BoxFuture<'static, Result<Reply, RpcError>>
    };
    (unary, $control:ident, $fun:ident, $raw:ident, $room:ident, $stream_only:ident) => {
        Box::pin(async move {
            if $stream_only {
                return Err(RpcError::invalid_request("method is not a stream"));
            }
            let params = decode($raw.as_deref())?;
            let result = $control.$fun(params).await?;
            Ok(Reply::Unary(encode(&result)?))
        }) as BoxFuture<'static, Result<Reply, RpcError>>
    };
    (sized, $control:ident, $fun:ident, $raw:ident, $room:ident, $stream_only:ident) => {
        Box::pin(async move {
            if $stream_only {
                return Err(RpcError::invalid_request("method is not a stream"));
            }
            let params = decode($raw.as_deref())?;
            let result = $control.$fun(params, $room).await?;
            Ok(Reply::Unary(encode(&result)?))
        }) as BoxFuture<'static, Result<Reply, RpcError>>
    };
    (stream, $control:ident, $fun:ident, $raw:ident, $room:ident, $stream_only:ident) => {
        Box::pin(async move {
            if !$stream_only {
                return Err(RpcError::invalid_request(
                    "stream method requires /rpc/stream, /stream/{method}, or /ws",
                ));
            }
            let params = decode($raw.as_deref())?;
            let subscription = $control.$fun(params).await?;
            let snapshot = subscription.snapshot.as_ref().map(encode).transpose()?;
            let events = subscription
                .events
                .filter_map(|delivery| async move {
                    match delivery {
                        Delivery::Event { data, dropped } => match encode(&data) {
                            Ok(data) => Some(Delivery::Event { data, dropped }),
                            Err(err) => {
                                tracing::warn!(
                                    "SSE event dropped, it does not encode: {}",
                                    err.message
                                );
                                None
                            }
                        },
                        Delivery::Resync => Some(Delivery::Resync),
                    }
                })
                .boxed();
            Ok(Reply::Stream(StreamReply { snapshot, events }))
        }) as BoxFuture<'static, Result<Reply, RpcError>>
    };
}

macro_rules! invoke_table {
    ($({ kind: $kind:ident, fun: $fun:ident, name: $name:literal, exec: $exec:ident, params: $params:ty, result: $result:ty, event: $event:ty, policy: $policy:ident, cap: $cap:ident })*) => {
        fn invoke(
            control: Arc<Control>,
            serial: Serial,
            name: &str,
            raw: Option<Box<RawValue>>,
            room: usize,
            stream_only: bool,
        ) -> BoxFuture<'static, Result<Reply, RpcError>> {
            match name {
                $(
                    $name => {
                        let call = invoke_one!($kind, control, $fun, raw, room, stream_only);
                        let serial_exec = concord_proto::Exec::$exec == concord_proto::Exec::Serial;
                        Box::pin(async move {
                            if serial_exec {
                                let _guard = serial.lock().await;
                                call.await
                            } else {
                                call.await
                            }
                        })
                                       }
                )*
                _ => {
                    let name = name.to_owned();
                    Box::pin(async move { Err(ApiError::unsupported_method(name).into()) })
                }
            }
               }
       };
}

with_methods!(invoke_table);

fn rpc_reply(id: Option<&RawValue>, outcome: Result<Reply, RpcError>) -> Vec<u8> {
    let id = id.map(RawValue::get).unwrap_or("null");
    match outcome {
        Ok(Reply::Unary(result)) => format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{}}}",
            String::from_utf8_lossy(&result)
        )
        .into_bytes(),
        Ok(Reply::Stream(_)) => rpc_error(
            Some(id),
            RpcError::invalid_request(
                "stream method requires /rpc/stream, /stream/{method}, or /ws",
            ),
        ),
        Err(error) => rpc_error(Some(id), error),
    }
}

fn rpc_error(id: Option<&str>, error: RpcError) -> Vec<u8> {
    let id = id.unwrap_or("null");
    let mut object = error.error.to_object();
    if let Some(code) = error.code {
        object.code = code;
    }
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{}}}",
        serde_json::to_string(&object).unwrap_or_default()
    )
    .into_bytes()
}
