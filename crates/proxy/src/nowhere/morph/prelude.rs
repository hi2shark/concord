use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(any(test, feature = "server"))]
use subtle::ConstantTimeEq;

#[cfg(any(test, feature = "server"))]
use super::prelude_counter_is_valid;
use super::{
    MorphKeys, NONCE_LEN, TCP_PRELUDE_LEN, UDP_PRELUDE_LEN, hmac_sha256, random_bytes, random_fill,
};

const MAX_COUNTER: u64 = (1 << 48) - 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreludePolicy {
    Fade,
    #[cfg(test)]
    Full8,
    #[cfg(test)]
    Low7,
}

pub const PRELUDE_TCP_A_MIN: usize = 8;
pub const PRELUDE_TCP_A_SPAN: u8 = 5;
pub const PRELUDE_TCP_B_MIN: usize = 16;
pub const PRELUDE_TCP_B_SPAN: u8 = 17;
pub const PRELUDE_UDP_ASCII_LEN: usize = 2;
pub const PRELUDE_UDP_LOW7_LEN: usize = 8;
pub const PRELUDE_ASCII_MIN: u8 = 0x20;
pub const PRELUDE_ASCII_SPAN: u8 = 95;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthenticatedPrelude {
    pub identity: u64,
    pub counter: u64,
}

impl AuthenticatedPrelude {
    #[cfg(any(test, feature = "server"))]
    pub fn is_valid(self) -> bool {
        prelude_counter_is_valid(self.counter)
    }
}

struct Identity {
    value: u64,
    counter: AtomicU64,
}

#[derive(Default)]
pub struct ClientPrelude {
    identity: OnceLock<io::Result<Identity>>,
}

impl ClientPrelude {
    pub fn allocate(&self) -> io::Result<AuthenticatedPrelude> {
        let identity = self.identity.get_or_init(|| {
            random_bytes::<8>().map(|bytes| Identity {
                value: u64::from_be_bytes(bytes),
                counter: AtomicU64::new(0),
            })
        });
        let identity = identity
            .as_ref()
            .map_err(|_| io::Error::other("Morph identity randomness unavailable"))?;
        let mut previous = identity.counter.load(Ordering::Relaxed);
        loop {
            if previous >= MAX_COUNTER {
                return Err(io::Error::other("Morph prelude counter exhausted"));
            }
            match identity.counter.compare_exchange_weak(
                previous,
                previous + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Ok(AuthenticatedPrelude {
                        identity: identity.value,
                        counter: previous + 1,
                    });
                }
                Err(current) => previous = current,
            }
        }
    }
}

impl PreludePolicy {
    pub fn generate_tcp(self) -> io::Result<[u8; TCP_PRELUDE_LEN]> {
        self.generate_tcp_with(random_fill)
    }
    pub fn generate_udp(self) -> io::Result<[u8; UDP_PRELUDE_LEN]> {
        self.generate_with(random_fill)
    }

    pub fn generate_tcp_with(
        self,
        mut fill: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<[u8; TCP_PRELUDE_LEN]> {
        self.generate_with(|bytes| fill(bytes))
    }

    #[cfg(test)]
    pub fn generate_udp_with(
        self,
        fill: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<[u8; UDP_PRELUDE_LEN]> {
        self.generate_with(fill)
    }

    fn generate_with<const N: usize>(
        self,
        mut fill: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<[u8; N]> {
        let mut prelude = [0u8; N];
        fill(&mut prelude)?;
        match self {
            Self::Fade => {
                let (a, b) = if N == TCP_PRELUDE_LEN {
                    let mut boundaries = [0u8; 2];
                    fill(&mut boundaries)?;
                    (
                        PRELUDE_TCP_A_MIN
                            + usize::from(sample_below(
                                boundaries.first().copied().unwrap_or(0),
                                PRELUDE_TCP_A_SPAN,
                                &mut fill,
                            )?),
                        PRELUDE_TCP_B_MIN
                            + usize::from(sample_below(
                                boundaries.get(1).copied().unwrap_or(0),
                                PRELUDE_TCP_B_SPAN,
                                &mut fill,
                            )?),
                    )
                } else {
                    (
                        PRELUDE_UDP_ASCII_LEN,
                        PRELUDE_UDP_ASCII_LEN + PRELUDE_UDP_LOW7_LEN,
                    )
                };
                for byte in prelude
                    .get_mut(..a)
                    .ok_or_else(|| io::Error::other("Morph prelude"))?
                    .iter_mut()
                {
                    *byte = PRELUDE_ASCII_MIN + sample_below(*byte, PRELUDE_ASCII_SPAN, &mut fill)?;
                }
                for byte in prelude
                    .get_mut(a..b)
                    .ok_or_else(|| io::Error::other("Morph prelude"))?
                    .iter_mut()
                {
                    *byte &= 0x7f;
                }
            }
            #[cfg(test)]
            Self::Full8 => {}
            #[cfg(test)]
            Self::Low7 => {
                for byte in &mut prelude {
                    *byte &= 0x7f;
                }
            }
        }
        Ok(prelude)
    }
}

fn sample_below(
    mut byte: u8,
    upper: u8,
    fill: &mut impl FnMut(&mut [u8]) -> io::Result<()>,
) -> io::Result<u8> {
    let limit = 256u16 - 256 % u16::from(upper);
    while u16::from(byte) >= limit {
        fill(std::slice::from_mut(&mut byte))?;
    }
    Ok(byte % upper)
}

impl MorphKeys {
    pub fn encode_prelude(
        &self,
        prelude: &mut [u8; TCP_PRELUDE_LEN],
        nonce: &[u8; NONCE_LEN],
        authentication: AuthenticatedPrelude,
    ) -> io::Result<()> {
        let mut input = authentication_input(prelude, nonce)?;
        if let Some(identity) = input.get_mut(48..56) {
            identity.copy_from_slice(&authentication.identity.to_be_bytes());
        }
        if let Some(counter) = input.get_mut(56..) {
            counter.copy_from_slice(
                authentication
                    .counter
                    .to_be_bytes()
                    .get(2..)
                    .ok_or_else(|| io::Error::other("Morph counter"))?,
            );
        }
        let tag = hmac_sha256(&self.tcp_prelude_auth, &input)?;
        let mask = hmac_sha256(
            &self.tcp_prelude_mask,
            input
                .get(..48)
                .ok_or_else(|| io::Error::other("Morph prelude"))?,
        )?;
        let mut payload = [0u8; 28];
        if let Some((identity, rest)) = payload.split_at_mut_checked(14) {
            identity.copy_from_slice(
                input
                    .get(48..)
                    .ok_or_else(|| io::Error::other("Morph prelude"))?,
            );
            if let Some(tag_out) = rest.get_mut(..14) {
                tag_out
                    .copy_from_slice(tag.get(..14).ok_or_else(|| io::Error::other("Morph tag"))?);
            }
        }
        for (byte, mask) in payload.iter_mut().zip(mask) {
            *byte ^= mask;
        }
        let mut accumulator = 0u16;
        let mut bits = 0usize;
        let mut tail = prelude
            .get_mut(32..)
            .ok_or_else(|| io::Error::other("Morph prelude"))?
            .iter_mut();
        for byte in payload {
            accumulator = (accumulator << 8) | u16::from(byte);
            bits += 8;
            while bits >= 7 {
                bits -= 7;
                if let Some(output) = tail.next() {
                    *output = (*output & 0x80) | ((accumulator >> bits) as u8 & 0x7f);
                }
            }
        }
        Ok(())
    }

    #[cfg(any(test, feature = "server"))]
    pub fn decode_prelude(
        &self,
        prelude: &[u8; TCP_PRELUDE_LEN],
        nonce: &[u8; NONCE_LEN],
    ) -> Option<AuthenticatedPrelude> {
        let mut input = authentication_input(prelude, nonce).ok()?;
        let mask = hmac_sha256(&self.tcp_prelude_mask, input.get(..48)?).ok()?;
        let mut payload = [0u8; 28];
        let mut accumulator = 0u16;
        let mut bits = 0usize;
        let mut output = payload.iter_mut();
        for byte in prelude.get(32..)? {
            accumulator = (accumulator << 7) | u16::from(byte & 0x7f);
            bits += 7;
            if bits >= 8 {
                bits -= 8;
                *output.next()? = (accumulator >> bits) as u8;
            }
        }
        for (byte, mask) in payload.iter_mut().zip(mask) {
            *byte ^= mask;
        }
        input.get_mut(48..)?.copy_from_slice(payload.get(..14)?);
        let tag = hmac_sha256(&self.tcp_prelude_auth, &input).ok()?;
        if !bool::from(tag.get(..14)?.ct_eq(payload.get(14..)?)) {
            return None;
        }
        let identity_bytes: [u8; 8] = payload.get(..8)?.try_into().ok()?;
        let mut counter = [0u8; 8];
        counter.get_mut(2..)?.copy_from_slice(payload.get(8..14)?);
        Some(AuthenticatedPrelude {
            identity: u64::from_be_bytes(identity_bytes),
            counter: u64::from_be_bytes(counter),
        })
    }
}

pub(crate) fn authentication_input(
    prelude: &[u8; TCP_PRELUDE_LEN],
    nonce: &[u8; NONCE_LEN],
) -> io::Result<[u8; 62]> {
    let mut input = [0u8; 62];
    input
        .get_mut(..12)
        .ok_or_else(|| io::Error::other("Morph nonce"))?
        .copy_from_slice(nonce);
    input
        .get_mut(12..44)
        .ok_or_else(|| io::Error::other("Morph prelude"))?
        .copy_from_slice(
            prelude
                .get(..32)
                .ok_or_else(|| io::Error::other("Morph prelude"))?,
        );
    for (index, byte) in prelude
        .get(32..)
        .ok_or_else(|| io::Error::other("Morph prelude"))?
        .iter()
        .enumerate()
    {
        if let Some(target) = input.get_mut(44 + index / 8) {
            *target |= (byte >> 7) << (7 - index % 8);
        }
    }
    Ok(input)
}
