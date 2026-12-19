pub(crate) mod cipher;
pub(crate) mod prelude;
mod tcp;
pub(crate) mod udp;

use std::fmt;
use std::io;

use rand::RngExt;

#[cfg(any(test, feature = "server"))]
pub use prelude::AuthenticatedPrelude;
pub use prelude::{ClientPrelude, PreludePolicy};
pub use tcp::MorphTcpStream;
#[cfg(feature = "server")]
pub use udp::configure_morph_mtu;
pub use udp::{UdpRole, morph_endpoint_config, wrap_morph_udp_socket};

pub const NONCE_LEN: usize = 12;
pub const TCP_PRELUDE_LEN: usize = 64;
pub const UDP_PRELUDE_LEN: usize = 12;
pub const TCP_STREAM_LIMIT: u64 = 1 << 48;
pub const CHACHA_STREAM_LIMIT: u64 = (1 << 38) - 64;
pub const MORPH_UDP_OVERHEAD: usize = NONCE_LEN;
#[cfg(any(test, feature = "server"))]
const TCP_PRELUDE_COUNTER_MAX: u64 = (1 << 48) - 1;
pub type MorphKeyBytes = [u8; 32];

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MorphGrade {
    Full,
    #[default]
    Core,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MorphCipher {
    ChaCha,
    #[default]
    Aes,
}

#[derive(Clone)]
pub struct MorphKeys {
    pub cipher: MorphCipher,
    pub grade: MorphGrade,
    pub tcp_c2s: MorphKeyBytes,
    pub tcp_s2c: MorphKeyBytes,
    pub udp_c2s: MorphKeyBytes,
    pub udp_s2c: MorphKeyBytes,
    pub tcp_prelude_auth: MorphKeyBytes,
    pub tcp_prelude_mask: MorphKeyBytes,
}

impl fmt::Debug for MorphKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MorphKeys(REDACTED)")
    }
}

impl MorphKeys {
    pub fn derive(shared_key: &[u8]) -> Result<Self, io::Error> {
        let root = super::protocol::hmac_sha256(b"nowhere/nw3/morph", shared_key)?;
        Ok(Self {
            cipher: MorphCipher::default(),
            grade: MorphGrade::default(),
            tcp_c2s: hkdf_expand_one(&root, b"tcp c2s")?,
            tcp_s2c: hkdf_expand_one(&root, b"tcp s2c")?,
            udp_c2s: hkdf_expand_one(&root, b"udp c2s")?,
            udp_s2c: hkdf_expand_one(&root, b"udp s2c")?,
            tcp_prelude_auth: hkdf_expand_one(&root, b"tcp prelude auth")?,
            tcp_prelude_mask: hkdf_expand_one(&root, b"tcp prelude mask")?,
        })
    }

    pub fn with(mut self, cipher: MorphCipher, grade: MorphGrade) -> Self {
        self.cipher = cipher;
        self.grade = grade;
        self
    }

    pub fn udp_keys(&self) -> (MorphKeyBytes, MorphKeyBytes) {
        (self.udp_c2s, self.udp_s2c)
    }
}

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> io::Result<MorphKeyBytes> {
    super::protocol::hmac_sha256(key, data).map_err(io::Error::from)
}

fn hkdf_expand_one(root: &MorphKeyBytes, info: &[u8]) -> io::Result<MorphKeyBytes> {
    let mut input = [0u8; 64];
    let len = info.len();
    if len > input.len() - 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Morph HKDF info too long",
        ));
    }
    if let Some(prefix) = input.get_mut(..len) {
        prefix.copy_from_slice(info);
    }
    if let Some(last) = input.get_mut(len) {
        *last = 1;
    }
    hmac_sha256(
        root,
        input
            .get(..len + 1)
            .ok_or_else(|| io::Error::other("Morph HKDF length"))?,
    )
}

pub(crate) fn random_fill(bytes: &mut [u8]) -> io::Result<()> {
    rand::rng().fill(bytes);
    Ok(())
}

pub(crate) fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    random_fill(&mut bytes)?;
    Ok(bytes)
}

#[cfg(any(test, feature = "server"))]
pub(crate) fn prelude_counter_is_valid(counter: u64) -> bool {
    (1..=TCP_PRELUDE_COUNTER_MAX).contains(&counter)
}
