use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
#[cfg(any(test, feature = "server"))]
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};
#[cfg(any(test, feature = "server"))]
use tokio::io::{AsyncWrite, AsyncWriteExt};

use concord_common::{Address, Host};

pub const TLS_EXPORTER_LEN: usize = 32;
pub const AUTH_FRAME_LEN: usize = 16;
pub const AUTH_EXPORTER_LABEL: &[u8] = b"EXPORTER-Nowhere-nw3-Auth";
pub const AUTH_ROOT_SALT_LABEL: &[u8] = b"nowhere/nw3/auth-root";
pub type AuthKey = [u8; 32];
pub type TlsExporter = [u8; TLS_EXPORTER_LEN];
pub type AuthFrame = [u8; AUTH_FRAME_LEN];
pub const MAX_FLOW_ID: u32 = (1 << 30) - 1;
#[cfg(any(test, feature = "server"))]
pub const UOT_HEADER_LEN: usize = 2;
#[cfg(any(test, feature = "server"))]
pub const UOT_PACKET_MAX: usize = u16::MAX as usize;
pub const SETUP_RESULT_LEN: usize = 1;
pub const HANDSHAKE_TIMEOUT_BASE_MS: u64 = 3000;
pub const HANDSHAKE_TIMEOUT_STEP_MS: u64 = 100;
pub const HANDSHAKE_TIMEOUT_MODULUS: u64 = 271;

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum ProtocolError {
    #[error("invalid authentication frame")]
    InvalidAuth,
    #[error("invalid target")]
    InvalidTarget,
    #[error("invalid flow request")]
    InvalidFlow,
    #[error("invalid setup result")]
    InvalidResult,
    #[error("Morph HMAC initialization failed")]
    Hmac,
}

impl From<ProtocolError> for io::Error {
    fn from(error: ProtocolError) -> Self {
        Self::new(io::ErrorKind::InvalidData, error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AuthTransport {
    TlsTcp = 1,
    Quic = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionRole {
    Vector,
    #[cfg(any(test, feature = "server"))]
    Egress,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Credentials {
    pub vector_key: AuthKey,
    pub egress_key: AuthKey,
}

impl Credentials {
    pub fn from_shared_key(shared_key: &[u8]) -> Result<Self, ProtocolError> {
        if shared_key.is_empty() || shared_key.len() > u8::MAX as usize {
            return Err(ProtocolError::InvalidAuth);
        }
        let salt = Sha256::digest(AUTH_ROOT_SALT_LABEL);
        let root = hmac_sha256(&salt, shared_key)?;
        Ok(Self {
            vector_key: hmac_sha256(&root, b"vector-authentication\x01")?,
            egress_key: hmac_sha256(&root, b"egress-authentication\x01")?,
        })
    }

    pub fn auth_frame(
        &self,
        role: ConnectionRole,
        transport: AuthTransport,
        exporter: &TlsExporter,
    ) -> Result<AuthFrame, ProtocolError> {
        let key = match role {
            ConnectionRole::Vector => &self.vector_key,
            #[cfg(any(test, feature = "server"))]
            ConnectionRole::Egress => &self.egress_key,
        };
        encode_auth_frame(key, transport, exporter)
    }
}

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], ProtocolError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| ProtocolError::Hmac)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

pub fn encode_auth_frame(
    key: &AuthKey,
    transport: AuthTransport,
    exporter: &TlsExporter,
) -> Result<AuthFrame, ProtocolError> {
    let mut input = [0; TLS_EXPORTER_LEN + 1];
    if let Some(first) = input.first_mut() {
        *first = transport as u8;
    }
    if let Some(output) = input.get_mut(1..) {
        output.copy_from_slice(exporter);
    }
    let digest = hmac_sha256(key, &input)?;
    digest
        .get(..AUTH_FRAME_LEN)
        .and_then(|tag| tag.try_into().ok())
        .ok_or(ProtocolError::InvalidAuth)
}

#[cfg(any(test, feature = "server"))]
pub fn validate_auth_frame(
    frame: &[u8],
    credentials: &Credentials,
    transport: AuthTransport,
    exporter: &TlsExporter,
) -> Result<ConnectionRole, ProtocolError> {
    let vector = encode_auth_frame(&credentials.vector_key, transport, exporter)?;
    let egress = encode_auth_frame(&credentials.egress_key, transport, exporter)?;
    let is_vector = bool::from(frame.ct_eq(&vector));
    let is_egress = bool::from(frame.ct_eq(&egress));
    match (is_vector, is_egress) {
        (true, false) => Ok(ConnectionRole::Vector),
        (false, true) => Ok(ConnectionRole::Egress),
        _ => Err(ProtocolError::InvalidAuth),
    }
}

pub fn derive_handshake_timeout(shared_key: &[u8]) -> Result<Duration, ProtocolError> {
    let digest = hmac_sha256(shared_key, b"nowhere/handshake-timeout")?;
    let bytes: [u8; 8] = digest
        .get(..8)
        .and_then(|v| v.try_into().ok())
        .ok_or(ProtocolError::Hmac)?;
    let value = u64::from_be_bytes(bytes);
    Ok(Duration::from_millis(
        HANDSHAKE_TIMEOUT_BASE_MS + HANDSHAKE_TIMEOUT_STEP_MS * (value % HANDSHAKE_TIMEOUT_MODULUS),
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FlowKind {
    Tcp = 0,
    Udp = 1,
}

impl TryFrom<u8> for FlowKind {
    type Error = ProtocolError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Ok(if value & 1 == 0 { Self::Tcp } else { Self::Udp })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlowRequest<'a> {
    Tcp(&'a Target),
    UdpSocket,
    UdpTarget(&'a Target),
}

#[cfg(any(test, feature = "server"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecodedFlowRequest {
    Tcp(Target),
    UdpSocket,
    UdpTarget(Target),
}

pub const TARGET_ATYP_IPV4: u8 = 0x01;
pub const TARGET_ATYP_DOMAIN: u8 = 0x03;
pub const TARGET_ATYP_IPV6: u8 = 0x04;
pub const TARGET_IPV4_LEN: usize = 7;
pub const TARGET_IPV6_LEN: usize = 19;
pub const DOMAIN_LEN_MAX: usize = 253;
pub const TARGET_MAX_ENCODED_LEN: usize = DOMAIN_LEN_MAX + 4;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Target {
    Ip(SocketAddr),
    Domain { host: String, port: u16 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetRef<'a> {
    Ip(SocketAddr),
    Domain { host: &'a str, port: u16 },
}

impl<'a> From<&'a Target> for TargetRef<'a> {
    fn from(target: &'a Target) -> Self {
        match target {
            Target::Ip(address) => Self::Ip(*address),
            Target::Domain { host, port } => Self::Domain { host, port: *port },
        }
    }
}

impl<'a> TryFrom<&'a Address> for TargetRef<'a> {
    type Error = ProtocolError;

    fn try_from(address: &'a Address) -> Result<Self, Self::Error> {
        match address {
            Address::Socket(address) => {
                Self::ip(*address)?;
                Ok(Self::Ip(*address))
            }
            Address::Domain(host, port) => Self::domain(host, *port),
        }
    }
}

impl<'a> TargetRef<'a> {
    pub fn ip(address: SocketAddr) -> Result<Self, ProtocolError> {
        validate_port(address.port())?;
        Ok(Self::Ip(address))
    }

    pub fn domain(host: &'a str, port: u16) -> Result<Self, ProtocolError> {
        validate_domain(host.as_bytes())?;
        validate_port(port)?;
        Ok(Self::Domain { host, port })
    }

    pub fn encoded_len(&self) -> Result<usize, ProtocolError> {
        match self {
            Self::Ip(address) => {
                validate_port(address.port())?;
                Ok(match address.ip() {
                    IpAddr::V4(_) => TARGET_IPV4_LEN,
                    IpAddr::V6(_) => TARGET_IPV6_LEN,
                })
            }
            Self::Domain { host, port } => {
                validate_domain(host.as_bytes())?;
                validate_port(*port)?;
                Ok(host.len() + 4)
            }
        }
    }

    pub fn to_owned(self) -> Target {
        match self {
            Self::Ip(address) => Target::Ip(address),
            Self::Domain { host, port } => Target::Domain {
                host: host.to_owned(),
                port,
            },
        }
    }
}

pub fn address_of_ref(target: TargetRef<'_>) -> Address {
    match target {
        TargetRef::Ip(address) => Address::Socket(address),
        TargetRef::Domain { host, port } => Address::Domain(Host::from(host), port),
    }
}

impl Target {
    pub fn ip(address: SocketAddr) -> Result<Self, ProtocolError> {
        if address.port() == 0 {
            return Err(ProtocolError::InvalidTarget);
        }
        Ok(Self::Ip(address))
    }

    pub fn domain(host: impl Into<String>, port: u16) -> Result<Self, ProtocolError> {
        let host = host.into();
        validate_domain(host.as_bytes())?;
        validate_port(port)?;
        Ok(Self::Domain { host, port })
    }
}

impl fmt::Display for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(address) => address.fmt(formatter),
            Self::Domain { host, port } => write!(formatter, "{host}:{port}"),
        }
    }
}

impl FromStr for Target {
    type Err = ProtocolError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Ok(address) = SocketAddr::from_str(value) {
            return Self::ip(address);
        }
        let (host, port) = value.rsplit_once(':').ok_or(ProtocolError::InvalidTarget)?;
        if host.contains(':') {
            return Err(ProtocolError::InvalidTarget);
        }
        let port = port.parse().map_err(|_| ProtocolError::InvalidTarget)?;
        Self::domain(host, port)
    }
}

fn validate_port(port: u16) -> Result<(), ProtocolError> {
    if port == 0 {
        Err(ProtocolError::InvalidTarget)
    } else {
        Ok(())
    }
}

fn validate_domain(domain: &[u8]) -> Result<(), ProtocolError> {
    if domain.is_empty() || domain.len() > DOMAIN_LEN_MAX || !domain.is_ascii() {
        return Err(ProtocolError::InvalidTarget);
    }
    for label in domain.split(|byte| *byte == b'.') {
        if label.is_empty()
            || label.len() > 63
            || label.first() == Some(&b'-')
            || label.last() == Some(&b'-')
            || !label
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return Err(ProtocolError::InvalidTarget);
        }
    }
    Ok(())
}

pub fn encode_target_into(target: &Target, output: &mut [u8]) -> Result<usize, ProtocolError> {
    encode_target_ref_into(TargetRef::from(target), output)
}

pub fn encode_target_ref_into(
    target: TargetRef<'_>,
    output: &mut [u8],
) -> Result<usize, ProtocolError> {
    let len = target.encoded_len()?;
    if output.len() < len {
        return Err(ProtocolError::InvalidTarget);
    }
    match target {
        TargetRef::Ip(SocketAddr::V4(address)) => {
            if let Some(out) = output.get_mut(..TARGET_IPV4_LEN) {
                if let Some(first) = out.first_mut() {
                    *first = TARGET_ATYP_IPV4;
                }
                if let Some(bytes) = out.get_mut(1..5) {
                    bytes.copy_from_slice(&address.ip().octets());
                }
                if let Some(bytes) = out.get_mut(5..) {
                    bytes.copy_from_slice(&address.port().to_be_bytes());
                }
            }
        }
        TargetRef::Ip(SocketAddr::V6(address)) => {
            if let Some(out) = output.get_mut(..TARGET_IPV6_LEN) {
                if let Some(first) = out.first_mut() {
                    *first = TARGET_ATYP_IPV6;
                }
                if let Some(bytes) = out.get_mut(1..17) {
                    bytes.copy_from_slice(&address.ip().octets());
                }
                if let Some(bytes) = out.get_mut(17..) {
                    bytes.copy_from_slice(&address.port().to_be_bytes());
                }
            }
        }
        TargetRef::Domain { host, port } => {
            if let Some(out) = output.get_mut(..len) {
                if let Some(first) = out.first_mut() {
                    *first = TARGET_ATYP_DOMAIN;
                }
                if let Some(length) = out.get_mut(1) {
                    *length = u8::try_from(host.len()).map_err(|_| ProtocolError::InvalidTarget)?;
                }
                if let Some(body) = out.get_mut(2..)
                    && let Some((prefix, suffix)) = body.split_at_mut_checked(host.len())
                {
                    prefix.copy_from_slice(host.as_bytes());
                    suffix.copy_from_slice(&port.to_be_bytes());
                }
            }
        }
    }
    Ok(len)
}

#[allow(
    dead_code,
    reason = "owned target decoding is retained for server and test callers"
)]
pub fn decode_target(input: &[u8]) -> Result<(Target, usize), ProtocolError> {
    let (target, used) = decode_target_ref(input)?;
    Ok((target.to_owned(), used))
}

pub fn decode_target_ref(input: &[u8]) -> Result<(TargetRef<'_>, usize), ProtocolError> {
    let kind = *input.first().ok_or(ProtocolError::InvalidTarget)?;
    match kind {
        TARGET_ATYP_IPV4 => {
            let bytes = input
                .get(..TARGET_IPV4_LEN)
                .ok_or(ProtocolError::InvalidTarget)?;
            let octets: [u8; 4] = bytes
                .get(1..5)
                .and_then(|v| v.try_into().ok())
                .ok_or(ProtocolError::InvalidTarget)?;
            let port_bytes: [u8; 2] = bytes
                .get(5..7)
                .and_then(|v| v.try_into().ok())
                .ok_or(ProtocolError::InvalidTarget)?;
            let port = u16::from_be_bytes(port_bytes);
            Ok((
                TargetRef::ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))?,
                TARGET_IPV4_LEN,
            ))
        }
        TARGET_ATYP_IPV6 => {
            let bytes = input
                .get(..TARGET_IPV6_LEN)
                .ok_or(ProtocolError::InvalidTarget)?;
            let octets: [u8; 16] = bytes
                .get(1..17)
                .and_then(|v| v.try_into().ok())
                .ok_or(ProtocolError::InvalidTarget)?;
            let port_bytes: [u8; 2] = bytes
                .get(17..19)
                .and_then(|v| v.try_into().ok())
                .ok_or(ProtocolError::InvalidTarget)?;
            let port = u16::from_be_bytes(port_bytes);
            Ok((
                TargetRef::ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))?,
                TARGET_IPV6_LEN,
            ))
        }
        TARGET_ATYP_DOMAIN => {
            let len = usize::from(*input.get(1).ok_or(ProtocolError::InvalidTarget)?);
            let end = len.checked_add(4).ok_or(ProtocolError::InvalidTarget)?;
            let bytes = input.get(..end).ok_or(ProtocolError::InvalidTarget)?;
            validate_domain(bytes.get(2..len + 2).ok_or(ProtocolError::InvalidTarget)?)?;
            let host =
                std::str::from_utf8(bytes.get(2..len + 2).ok_or(ProtocolError::InvalidTarget)?)
                    .map_err(|_| ProtocolError::InvalidTarget)?;
            let port_bytes: [u8; 2] = bytes
                .get(len + 2..end)
                .and_then(|v| v.try_into().ok())
                .ok_or(ProtocolError::InvalidTarget)?;
            let port = u16::from_be_bytes(port_bytes);
            Ok((TargetRef::domain(host, port)?, end))
        }
        _ => Err(ProtocolError::InvalidTarget),
    }
}

pub fn encode_flow_request_into(
    request: FlowRequest<'_>,
    output: &mut [u8],
) -> Result<usize, ProtocolError> {
    let Some((kind, rest)) = output.split_first_mut() else {
        return Err(ProtocolError::InvalidFlow);
    };
    let target_len = match request {
        FlowRequest::Tcp(target) => {
            *kind = FlowKind::Tcp as u8;
            encode_target_into(target, rest)?
        }
        FlowRequest::UdpSocket => {
            *kind = FlowKind::Udp as u8;
            0
        }
        FlowRequest::UdpTarget(target) => {
            *kind = FlowKind::Udp as u8;
            encode_target_into(target, rest)?
        }
    };
    Ok(target_len + 1)
}

#[cfg(feature = "server")]
pub async fn read_flow_start<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<FlowKind>> {
    let mut byte = [0u8; 1];
    if reader.read(&mut byte).await? == 0 {
        return Ok(None);
    }
    Ok(Some(FlowKind::try_from(
        *byte.first().ok_or(ProtocolError::InvalidFlow)?,
    )?))
}

#[cfg(any(test, feature = "server"))]
pub async fn read_flow_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    udp_target: bool,
) -> io::Result<DecodedFlowRequest> {
    let mut kind = [0u8; 1];
    reader.read_exact(&mut kind).await?;
    match FlowKind::try_from(*kind.first().ok_or(ProtocolError::InvalidFlow)?)? {
        FlowKind::Tcp => Ok(DecodedFlowRequest::Tcp(read_target(reader).await?)),
        FlowKind::Udp if udp_target => {
            Ok(DecodedFlowRequest::UdpTarget(read_target(reader).await?))
        }
        FlowKind::Udp => Ok(DecodedFlowRequest::UdpSocket),
    }
}

#[cfg(any(test, feature = "server"))]
pub async fn read_target<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Target> {
    let mut input = Vec::with_capacity(TARGET_MAX_ENCODED_LEN);
    read_target_remainder(reader, &mut input).await?;
    decode_target(&input)
        .map(|(target, _)| target)
        .map_err(io::Error::from)
}

#[cfg(any(test, feature = "server"))]
async fn read_target_remainder<R: AsyncRead + Unpin>(
    reader: &mut R,
    input: &mut Vec<u8>,
) -> io::Result<()> {
    let mut byte = [0u8; 1];
    reader.read_exact(&mut byte).await?;
    let first = *byte.first().ok_or(ProtocolError::InvalidTarget)?;
    input.push(first);
    let len = match first {
        TARGET_ATYP_IPV4 => TARGET_IPV4_LEN - 1,
        TARGET_ATYP_IPV6 => TARGET_IPV6_LEN - 1,
        TARGET_ATYP_DOMAIN => {
            reader.read_exact(&mut byte).await?;
            input.push(*byte.first().ok_or(ProtocolError::InvalidTarget)?);
            let len = usize::from(*byte.first().ok_or(ProtocolError::InvalidTarget)?);
            if len == 0 || len > DOMAIN_LEN_MAX {
                return Err(ProtocolError::InvalidTarget.into());
            }
            len + 2
        }
        _ => return Err(ProtocolError::InvalidTarget.into()),
    };
    let start = input.len();
    input.resize(start + len, 0);
    reader
        .read_exact(input.get_mut(start..).ok_or(ProtocolError::InvalidTarget)?)
        .await?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SetupResult {
    Ready = 0,
    InvalidRequest = 1,
    FlowLimit = 2,
    DialFailed = 3,
    InternalError = 4,
}

impl TryFrom<u8> for SetupResult {
    type Error = ProtocolError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Ready),
            1 => Ok(Self::InvalidRequest),
            2 => Ok(Self::FlowLimit),
            3 => Ok(Self::DialFailed),
            4 => Ok(Self::InternalError),
            _ => Err(ProtocolError::InvalidResult),
        }
    }
}

#[cfg(any(test, feature = "server"))]
pub const fn encode_setup_result(result: SetupResult) -> [u8; SETUP_RESULT_LEN] {
    [result as u8]
}

pub fn decode_setup_result(bytes: &[u8]) -> Result<SetupResult, ProtocolError> {
    if bytes.len() != SETUP_RESULT_LEN {
        return Err(ProtocolError::InvalidResult);
    }
    SetupResult::try_from(*bytes.first().ok_or(ProtocolError::InvalidResult)?)
}

pub async fn read_setup_result<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<SetupResult> {
    let mut byte = [0u8; 1];
    reader.read_exact(&mut byte).await?;
    decode_setup_result(&byte).map_err(io::Error::from)
}

#[cfg(feature = "server")]
pub async fn write_setup_result<W: AsyncWrite + Unpin>(
    writer: &mut W,
    result: SetupResult,
) -> io::Result<()> {
    writer.write_all(&encode_setup_result(result)).await?;
    writer.flush().await
}

#[cfg(any(test, feature = "server"))]
pub fn encode_udp_packet_header(payload_len: usize) -> Result<[u8; UOT_HEADER_LEN], ProtocolError> {
    if payload_len > UOT_PACKET_MAX {
        return Err(ProtocolError::InvalidFlow);
    }
    let len = u16::try_from(payload_len).map_err(|_| ProtocolError::InvalidFlow)?;
    Ok(len.to_be_bytes())
}

#[cfg(test)]
pub async fn write_udp_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> io::Result<()> {
    let header = encode_udp_packet_header(payload.len())?;
    writer.write_all(&header).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

pub fn udp_flow_id(stream_id: u64, server_initiated: bool) -> Result<u32, ProtocolError> {
    if stream_id & 2 != 0 || (stream_id & 1 != 0) != server_initiated {
        return Err(ProtocolError::InvalidFlow);
    }
    let id = (stream_id >> 2)
        .checked_add(1)
        .ok_or(ProtocolError::InvalidFlow)?;
    u32::try_from(id)
        .ok()
        .filter(|id| *id <= MAX_FLOW_ID)
        .ok_or(ProtocolError::InvalidFlow)
}

#[cfg(test)]
#[path = "protocol_tests.rs"]
mod tests;
