use std::convert::Infallible;

use bytes::Bytes;
use concord_proto::{ApiError, MAX_MESSAGE};
use http::header::{HeaderMap, HeaderValue};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{Full, Limited};
use hyper::body::Incoming;
use serde_json::json;

use super::CLIENT_TIMEOUT;

pub type Body = UnsyncBoxBody<Bytes, Infallible>;

fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into()).boxed_unsync()
}

pub fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(full(Bytes::new()));
    *response.status_mut() = status;
    response
}

pub fn json(value: &impl serde::Serialize) -> Response<Body> {
    json_status(StatusCode::OK, value)
}

pub fn json_status(status: StatusCode, value: &impl serde::Serialize) -> Response<Body> {
    let mut bytes = serde_json::to_vec(value).unwrap_or_default();
    bytes.push(b'\n');
    let mut response = Response::new(full(bytes));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

pub fn json_bytes(status: StatusCode, bytes: Vec<u8>) -> Response<Body> {
    let mut response = Response::new(full(bytes));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

pub fn error_json(status: StatusCode, message: &str) -> Response<Body> {
    json_status(status, &json!({ "error": message }))
}

pub fn api_error(status: StatusCode, error: &ApiError) -> Response<Body> {
    json_status(status, &error.to_object())
}

pub fn unauthorized() -> Response<Body> {
    let mut response = error_json(StatusCode::UNAUTHORIZED, "Unauthorized");
    response.headers_mut().insert(
        http::header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer"),
    );
    response
}

pub fn forbidden() -> Response<Body> {
    error_json(StatusCode::FORBIDDEN, "Forbidden")
}

pub fn bad_request(message: &str) -> Response<Body> {
    error_json(StatusCode::BAD_REQUEST, message)
}

pub fn not_found() -> Response<Body> {
    error_json(StatusCode::NOT_FOUND, "Not found")
}

pub fn method_not_allowed(methods: &[&str]) -> Response<Body> {
    let mut response = error_json(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed");
    if let Ok(value) = HeaderValue::from_str(&methods.join(", ")) {
        response.headers_mut().insert(http::header::ALLOW, value);
    }
    response
}

pub fn payload_too_large() -> Response<Body> {
    error_json(StatusCode::PAYLOAD_TOO_LARGE, "Payload too large")
}

pub async fn read_body_limited(request: Request<Incoming>) -> Result<Bytes, BodyReadError> {
    let limit = usize::try_from(MAX_MESSAGE).unwrap_or(usize::MAX);
    if hyper::body::Body::size_hint(request.body()).lower() > MAX_MESSAGE {
        return Err(BodyReadError::TooLarge);
    }
    let limited = Limited::new(request.into_body(), limit);
    let bytes = tokio::time::timeout(CLIENT_TIMEOUT, limited.collect())
        .await
        .map_err(|_| BodyReadError::Timeout)?
        .map_err(|err| {
            if err
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                BodyReadError::TooLarge
            } else {
                BodyReadError::Body(err.to_string())
            }
        })?
        .to_bytes();
    if bytes.len() as u64 > MAX_MESSAGE {
        return Err(BodyReadError::TooLarge);
    }
    Ok(bytes)
}

#[derive(Debug)]
pub enum BodyReadError {
    TooLarge,
    Timeout,
    Body(String),
}

impl std::fmt::Display for BodyReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("payload too large"),
            Self::Timeout => f.write_str("request body timed out"),
            Self::Body(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for BodyReadError {}

pub fn segments(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| decode(segment).unwrap_or_else(|| segment.to_owned()))
        .collect()
}

pub fn query(uri: &Uri, key: &str) -> Option<String> {
    uri.query()?.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if decode(&name.replace('+', " "))? != key {
            return None;
        }
        let value = value.replace('+', " ");
        Some(decode(&value).unwrap_or(value))
    })
}

fn decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let byte = u8::from_str_radix(text.get(index + 1..index + 3)?, 16).ok()?;
            decoded.push(byte);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

pub fn is_websocket(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| header_has_token(value, "websocket"))
}

pub fn header_has_token(value: &str, expected: &str) -> bool {
    value
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case(expected))
}

pub fn ws_handshake(headers: &HeaderMap) -> Result<String, (StatusCode, &'static str)> {
    let connected = headers
        .get(http::header::CONNECTION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| header_has_token(value, "upgrade"));
    if !connected {
        return Err((StatusCode::BAD_REQUEST, "Connection"));
    }
    let key = headers
        .get(http::header::SEC_WEBSOCKET_KEY)
        .filter(|key| key.len() == 24)
        .ok_or((StatusCode::BAD_REQUEST, "Sec-WebSocket-Key"))?;
    match headers.get(http::header::SEC_WEBSOCKET_VERSION) {
        Some(version) if version.as_bytes() == b"13" => {}
        _ => return Err((StatusCode::UPGRADE_REQUIRED, "Sec-WebSocket-Version")),
    }
    Ok(tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes()))
}
