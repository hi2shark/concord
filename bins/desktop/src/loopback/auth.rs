use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use http::header::HeaderMap;

use super::LoopbackError;

#[derive(Clone, PartialEq, Eq)]
pub struct ControlToken(String);

impl ControlToken {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ControlToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ControlToken([redacted])")
    }
}

pub async fn load_token(path: Option<&Path>) -> Result<Option<ControlToken>, LoopbackError> {
    let value = match path {
        Some(path) => tokio::fs::read_to_string(path)
            .await
            .map_err(|err| LoopbackError::Io("cannot read control token file", err))?,
        None => match std::env::var_os("CONCORD_CONTROL_TOKEN") {
            Some(value) => value
                .into_string()
                .map_err(|_| LoopbackError::Token("control token is not valid UTF-8"))?,
            None => return Ok(None),
        },
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(LoopbackError::Token("control token is empty"));
    }
    Ok(Some(ControlToken::new(trimmed.to_owned())))
}

fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

pub fn authorized(token: Option<&ControlToken>, headers: &HeaderMap) -> bool {
    let Some(token) = token else {
        return true;
    };
    let Some(value) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    value
        .split_once(' ')
        .is_some_and(|(scheme, value)| scheme == "Bearer" && same(value, token.as_str()))
}

pub fn host_is_loopback(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(http::header::HOST).iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(value) = value.to_str() else {
        return false;
    };
    host_value_is_loopback(value)
}

fn host_value_is_loopback(value: &str) -> bool {
    if let Some(bracketed) = value.strip_prefix('[') {
        let Some((address, suffix)) = bracketed.split_once(']') else {
            return false;
        };
        return valid_host_port(suffix)
            && address
                .parse::<Ipv6Addr>()
                .is_ok_and(|address| address.is_loopback());
    }
    let (host, port) = match value.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (value, None),
    };
    if port.is_some_and(|port| !is_valid_port(port)) {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<Ipv4Addr>()
        .is_ok_and(|address| address.is_loopback())
}

fn valid_host_port(suffix: &str) -> bool {
    suffix.is_empty() || suffix.strip_prefix(':').is_some_and(is_valid_port)
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}
