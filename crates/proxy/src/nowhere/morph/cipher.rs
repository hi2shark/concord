use std::io;

use aes::Aes128;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherError, StreamCipherSeek};
use ctr::Ctr128BE;

use super::{
    CHACHA_STREAM_LIMIT, MorphCipher, MorphGrade, MorphKeyBytes, NONCE_LEN, TCP_STREAM_LIMIT,
    hmac_sha256,
};

type AesCtr = Ctr128BE<Aes128>;

impl MorphCipher {
    pub fn apply_datagram(
        self,
        grade: MorphGrade,
        opening: bool,
        key: &MorphKeyBytes,
        nonce: &[u8; NONCE_LEN],
        input: &[u8],
        output: &mut [u8],
    ) -> io::Result<()> {
        if input.len() != output.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Morph datagram length mismatch",
            ));
        }
        match self {
            Self::ChaCha => mask_datagram(
                ChaCha20::new(key.into(), nonce.into()),
                grade,
                opening,
                input,
                output,
            )
            .map_err(|_| exhausted()),
            Self::Aes => {
                let mut counter = [0u8; 16];
                if let Some(prefix) = counter.get_mut(..NONCE_LEN) {
                    prefix.copy_from_slice(nonce);
                }
                let cipher = AesCtr::new_from_slices(
                    key.get(..16)
                        .ok_or_else(|| io::Error::other("Morph AES key"))?,
                    &counter,
                )
                .map_err(|_| io::Error::other("Morph AES initialization"))?;
                mask_datagram(cipher, grade, opening, input, output)
                    .map_err(|_| io::Error::other("Morph AES datagram keystream exhausted"))
            }
        }
    }
}

fn mask_datagram(
    mut cipher: impl StreamCipher + StreamCipherSeek,
    grade: MorphGrade,
    opening: bool,
    input: &[u8],
    output: &mut [u8],
) -> Result<(), StreamCipherError> {
    if input.len() != output.len() {
        return Err(StreamCipherError);
    }
    if grade == MorphGrade::Full
        || input.len() <= 41
        || (!opening && input.first().is_some_and(|byte| byte & 0x80 != 0))
    {
        return cipher.try_apply_keystream_b2b(input, output);
    }
    let (head_in, rest_in) = input.split_at(25);
    let (head_out, rest_out) = output.split_at_mut(25);
    cipher.try_apply_keystream_b2b(head_in, head_out)?;
    if opening && head_out.first().is_some_and(|byte| byte & 0x80 != 0) {
        return cipher.try_apply_keystream_b2b(rest_in, rest_out);
    }
    let tail = input.len() - 16;
    let (middle_in, tail_in) = rest_in.split_at(tail - 25);
    let (middle_out, tail_out) = rest_out.split_at_mut(tail - 25);
    middle_out.copy_from_slice(middle_in);
    cipher.try_seek(tail as u64)?;
    cipher.try_apply_keystream_b2b(tail_in, tail_out)
}

enum CipherInner {
    ChaCha(ChaCha20),
    Aes(Box<AesCtr>),
}

pub struct TcpCipher {
    inner: CipherInner,
    position: u64,
}

impl TcpCipher {
    pub fn new(
        cipher: MorphCipher,
        key: &MorphKeyBytes,
        nonce: &[u8; NONCE_LEN],
    ) -> io::Result<Self> {
        match cipher {
            MorphCipher::ChaCha => Ok(Self {
                inner: CipherInner::ChaCha(ChaCha20::new(key.into(), nonce.into())),
                position: 0,
            }),
            MorphCipher::Aes => {
                let key = hmac_sha256(key, nonce)?;
                let aes_key = key
                    .get(..16)
                    .ok_or_else(|| io::Error::other("Morph AES key"))?;
                let zero = [0u8; 16];
                let inner = AesCtr::new_from_slices(aes_key, &zero)
                    .map_err(|_| io::Error::other("Morph AES initialization"))?;
                Ok(Self {
                    inner: CipherInner::Aes(Box::new(inner)),
                    position: 0,
                })
            }
        }
    }

    pub fn limit(&self) -> u64 {
        match self.inner {
            CipherInner::ChaCha(_) => CHACHA_STREAM_LIMIT,
            CipherInner::Aes(_) => TCP_STREAM_LIMIT,
        }
    }

    pub fn exhausted(&self) -> io::Error {
        match self.inner {
            CipherInner::ChaCha(_) => exhausted(),
            CipherInner::Aes(_) => io::Error::other("Morph AES TCP keystream exhausted"),
        }
    }

    pub fn try_apply_keystream(&mut self, data: &mut [u8]) -> io::Result<()> {
        self.check_limit(self.position, data.len())?;
        let result = match self {
            Self {
                inner: CipherInner::ChaCha(cipher),
                ..
            } => cipher.try_apply_keystream(data),
            Self {
                inner: CipherInner::Aes(cipher),
                ..
            } => cipher.try_apply_keystream(data),
        };
        result.map_err(|_| self.exhausted())?;
        self.position += data.len() as u64;
        Ok(())
    }

    pub fn try_apply_keystream_b2b(&mut self, input: &[u8], output: &mut [u8]) -> io::Result<()> {
        if input.len() != output.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Morph cipher length mismatch",
            ));
        }
        self.check_limit(self.position, input.len())?;
        let result = match self {
            Self {
                inner: CipherInner::ChaCha(cipher),
                ..
            } => cipher.try_apply_keystream_b2b(input, output),
            Self {
                inner: CipherInner::Aes(cipher),
                ..
            } => cipher.try_apply_keystream_b2b(input, output),
        };
        result.map_err(|_| self.exhausted())?;
        self.position += input.len() as u64;
        Ok(())
    }

    pub fn try_seek(&mut self, offset: u64) -> io::Result<()> {
        if offset > self.limit() {
            return Err(self.exhausted());
        }
        let result = match self {
            Self {
                inner: CipherInner::ChaCha(cipher),
                ..
            } => cipher.try_seek(offset),
            Self {
                inner: CipherInner::Aes(cipher),
                ..
            } => cipher.try_seek(offset),
        };
        result.map_err(|_| self.exhausted())?;
        self.position = offset;
        Ok(())
    }

    fn check_limit(&self, position: u64, len: usize) -> io::Result<()> {
        let end = position
            .checked_add(len as u64)
            .ok_or_else(|| self.exhausted())?;
        if end > self.limit() {
            Err(self.exhausted())
        } else {
            Ok(())
        }
    }
}

fn exhausted() -> io::Error {
    io::Error::other("Morph ChaCha20 keystream exhausted")
}
