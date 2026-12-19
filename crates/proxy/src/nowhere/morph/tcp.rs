use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

#[cfg(any(test, feature = "server"))]
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

#[cfg(any(test, feature = "server"))]
use super::AuthenticatedPrelude;
use super::cipher::TcpCipher;
use super::{
    ClientPrelude, MorphGrade, MorphKeys, NONCE_LEN, PreludePolicy, TCP_PRELUDE_LEN, random_bytes,
};
use concord_common::{BoxRead, BoxWrite, Stream};

pub struct MorphTcpStream<S> {
    inner: S,
    morph: Option<TcpMorph>,
}

struct TcpMorph {
    read_cipher: TcpCipher,
    write_cipher: TcpCipher,
    read_record: Option<RecordState>,
    write_record: Option<RecordState>,
    read_offset: u64,
    write_offset: u64,
    write_buffer: Vec<u8>,
}

struct MorphReadHalf {
    inner: BoxRead,
    cipher: TcpCipher,
    record: Option<RecordState>,
    offset: u64,
}

struct MorphWriteHalf {
    inner: BoxWrite,
    cipher: TcpCipher,
    record: Option<RecordState>,
    offset: u64,
    buffer: Vec<u8>,
}

#[derive(Clone, Copy, Default)]
struct RecordState {
    header: [u8; 5],
    header_len: usize,
    payload_left: usize,
    skip_payload: bool,
}

impl RecordState {
    fn span(self, available: usize) -> (usize, bool) {
        if self.payload_left == 0 {
            (available.min(self.header.len() - self.header_len), true)
        } else {
            (available.min(self.payload_left), !self.skip_payload)
        }
    }

    fn advance(&mut self, plain: &[u8]) -> io::Result<()> {
        if self.payload_left != 0 {
            self.payload_left -= plain.len();
            return Ok(());
        }
        let end = self.header_len + plain.len();
        if end > self.header.len() {
            return Err(io::Error::other("Morph TLS record header overflow"));
        }
        if let Some(output) = self.header.get_mut(self.header_len..end) {
            output.copy_from_slice(
                plain
                    .get(..plain.len())
                    .ok_or_else(|| io::Error::other("Morph TLS record"))?,
            );
        }
        self.header_len = end;
        if end == self.header.len() {
            let header: [u8; 5] = self.header;
            self.header_len = 0;
            let length = header
                .get(3..5)
                .and_then(|v| v.try_into().ok())
                .map(u16::from_be_bytes)
                .unwrap_or(0);
            self.payload_left = usize::from(length);
            self.skip_payload = header.first() == Some(&23)
                && header.get(1) == Some(&3)
                && header.get(2) == Some(&3)
                && self.payload_left <= 18432;
        }
        Ok(())
    }

    fn apply(
        &mut self,
        cipher: &mut TcpCipher,
        mut offset: u64,
        data: &mut [u8],
        opening: bool,
    ) -> io::Result<()> {
        let mut position = None;
        let mut rest = data;
        while !rest.is_empty() {
            let whole = rest;
            let (count, mask) = self.span(whole.len());
            let (span, remaining) = whole.split_at_mut(count);
            if !opening {
                self.advance(span)?;
            }
            if mask {
                if position != Some(offset) {
                    cipher.try_seek(offset)?;
                }
                cipher.try_apply_keystream(span)?;
                position = Some(offset + count as u64);
            }
            if opening {
                self.advance(span)?;
            }
            rest = remaining;
            offset += count as u64;
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> MorphTcpStream<S> {
    pub async fn connect(
        inner: S,
        keys: Option<MorphKeys>,
        identity: &ClientPrelude,
    ) -> io::Result<Self> {
        Self::connect_with_policy(inner, keys, identity, PreludePolicy::Fade).await
    }

    pub async fn connect_with_policy(
        inner: S,
        keys: Option<MorphKeys>,
        identity: &ClientPrelude,
        policy: PreludePolicy,
    ) -> io::Result<Self> {
        let Some(keys) = keys else {
            return Ok(Self { inner, morph: None });
        };
        let mut prelude = policy.generate_tcp()?;
        let nonce = random_bytes::<NONCE_LEN>()?;
        keys.encode_prelude(&mut prelude, &nonce, identity.allocate()?)?;
        Self::connect_with_bootstrap(inner, keys, prelude, nonce).await
    }

    pub async fn connect_with_bootstrap(
        mut inner: S,
        keys: MorphKeys,
        prelude: [u8; TCP_PRELUDE_LEN],
        nonce: [u8; NONCE_LEN],
    ) -> io::Result<Self> {
        inner.write_all(&prelude).await?;
        inner.write_all(&nonce).await?;
        inner.flush().await?;
        let morph = Self::initialized(&keys, nonce, true)?;
        Ok(Self {
            inner,
            morph: Some(morph),
        })
    }

    #[cfg(any(test, feature = "server"))]
    pub async fn accept_bootstrap(
        mut inner: S,
        keys: Option<MorphKeys>,
    ) -> Result<(Self, Option<AuthenticatedPrelude>), (io::Error, S)> {
        let Some(keys) = keys else {
            return Ok((Self { inner, morph: None }, None));
        };
        let mut prelude = [0u8; TCP_PRELUDE_LEN];
        if let Err(error) = inner.read_exact(&mut prelude).await {
            return Err((error, inner));
        }
        let mut nonce = [0u8; NONCE_LEN];
        if let Err(error) = inner.read_exact(&mut nonce).await {
            return Err((error, inner));
        }
        let Some(authentication) = keys
            .decode_prelude(&prelude, &nonce)
            .filter(|value| value.is_valid())
        else {
            return Err((
                io::Error::new(io::ErrorKind::InvalidData, "invalid Morph prelude"),
                inner,
            ));
        };
        let morph = match Self::initialized(&keys, nonce, false) {
            Ok(morph) => morph,
            Err(error) => return Err((error, inner)),
        };
        let stream = Self {
            inner,
            morph: Some(morph),
        };
        Ok((stream, Some(authentication)))
    }

    fn initialized(keys: &MorphKeys, nonce: [u8; NONCE_LEN], client: bool) -> io::Result<TcpMorph> {
        let (read_key, write_key) = if client {
            (&keys.tcp_s2c, &keys.tcp_c2s)
        } else {
            (&keys.tcp_c2s, &keys.tcp_s2c)
        };
        let core = keys.grade == MorphGrade::Core;
        Ok(TcpMorph {
            read_cipher: TcpCipher::new(keys.cipher, read_key, &nonce)?,
            write_cipher: TcpCipher::new(keys.cipher, write_key, &nonce)?,
            read_record: core.then(RecordState::default),
            write_record: core.then(RecordState::default),
            read_offset: 0,
            write_offset: 0,
            write_buffer: Vec::new(),
        })
    }
}

impl<S: Stream> Stream for MorphTcpStream<S> {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let Self { inner, morph } = *self;
        let Some(morph) = morph else {
            return Stream::into_split(Box::new(inner));
        };
        let TcpMorph {
            read_cipher,
            write_cipher,
            read_record,
            write_record,
            read_offset,
            write_offset,
            write_buffer,
        } = morph;
        let (read, write) = Box::new(inner).into_split();
        (
            Box::new(MorphReadHalf {
                inner: read,
                cipher: read_cipher,
                record: read_record,
                offset: read_offset,
            }),
            Box::new(MorphWriteHalf {
                inner: write,
                cipher: write_cipher,
                record: write_record,
                offset: write_offset,
                buffer: write_buffer,
            }),
        )
    }
}

impl<S: fmt::Debug> fmt::Debug for MorphTcpStream<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MorphTcpStream")
            .field("inner", &self.inner)
            .field("enabled", &self.morph.is_some())
            .finish()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MorphTcpStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.morph.is_none() {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let Some(state) = self.morph.as_ref() else {
            return Poll::Ready(Err(io::Error::other("Morph state")));
        };
        let remaining = state.read_cipher.limit().saturating_sub(state.read_offset);
        if remaining == 0 {
            return Poll::Ready(Err(state.read_cipher.exhausted()));
        }
        let allowed = usize::try_from(remaining.min(buf.remaining() as u64))
            .map_err(|_| io::Error::other("Morph read size"))?;
        let unfilled = buf.initialize_unfilled_to(allowed);
        let mut inner_buf = ReadBuf::new(unfilled);
        match Pin::new(&mut self.inner).poll_read(cx, &mut inner_buf) {
            Poll::Ready(Ok(())) => {
                let count = inner_buf.filled().len();
                let Some(state) = self.morph.as_mut() else {
                    return Poll::Ready(Err(io::Error::other("Morph state")));
                };
                let data = inner_buf.filled_mut();
                if let Some(record) = &mut state.read_record {
                    record.apply(&mut state.read_cipher, state.read_offset, data, true)?;
                } else {
                    state.read_cipher.try_apply_keystream(data)?;
                }
                state.read_offset += count as u64;
                buf.advance(count);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncRead for MorphReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let Self {
            inner,
            cipher,
            record,
            offset,
        } = self.as_mut().get_mut();
        let remaining = cipher.limit().saturating_sub(*offset);
        if remaining == 0 {
            return Poll::Ready(Err(cipher.exhausted()));
        }
        let allowed = usize::try_from(remaining.min(buf.remaining() as u64))
            .map_err(|_| io::Error::other("Morph read size"))?;
        let unfilled = buf.initialize_unfilled_to(allowed);
        let mut inner_buf = ReadBuf::new(unfilled);
        match Pin::new(inner).poll_read(cx, &mut inner_buf) {
            Poll::Ready(Ok(())) => {
                let count = inner_buf.filled().len();
                let data = inner_buf.filled_mut();
                if let Some(record) = record {
                    record.apply(cipher, *offset, data, true)?;
                } else {
                    cipher.try_apply_keystream(data)?;
                }
                *offset += count as u64;
                buf.advance(count);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for MorphWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Self {
            inner,
            cipher,
            record: current_record,
            offset,
            buffer,
        } = self.as_mut().get_mut();
        let remaining = cipher.limit().saturating_sub(*offset);
        if remaining == 0 {
            return Poll::Ready(Err(cipher.exhausted()));
        }
        let count = usize::try_from(remaining.min(input.len() as u64))
            .map_err(|_| io::Error::other("Morph write size"))?;
        if buffer.len() < count {
            buffer.resize(count, 0);
        }
        let Some(output) = buffer.get_mut(..count) else {
            return Poll::Ready(Err(io::Error::other("Morph write buffer")));
        };
        let Some(plain) = input.get(..count) else {
            return Poll::Ready(Err(io::Error::other("Morph write input")));
        };
        let mut next_record = *current_record;
        if let Some(record) = &mut next_record {
            output.copy_from_slice(plain);
            record.apply(cipher, *offset, output, false)?;
        } else {
            cipher.try_apply_keystream_b2b(plain, output)?;
        }
        let result = Pin::new(inner).poll_write(cx, output);
        if let Some(mut record) = *current_record {
            let outcome = match result {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    if n == count {
                        if let Some(next) = next_record {
                            record = next;
                        }
                    } else if let Some(written) = plain.get(..n) {
                        let mut rest = written;
                        while !rest.is_empty() {
                            let (span, _) = record.span(rest.len());
                            if span == 0 {
                                break;
                            }
                            if let Some((part, next)) = rest.split_at_checked(span) {
                                if record.advance(part).is_err() {
                                    break;
                                }
                                rest = next;
                            } else {
                                break;
                            }
                        }
                    }
                    *offset += n as u64;
                    Poll::Ready(Ok(n))
                }
                other => other,
            };
            *current_record = Some(record);
            return outcome;
        }
        match result {
            Poll::Ready(Ok(0)) => {
                cipher.try_seek(*offset)?;
                Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
            }
            Poll::Ready(Ok(n)) => {
                *offset += n as u64;
                if n != count {
                    cipher.try_seek(*offset)?;
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(error)) => {
                cipher.try_seek(*offset)?;
                Poll::Ready(Err(error))
            }
            Poll::Pending => {
                cipher.try_seek(*offset)?;
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MorphTcpStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.morph.is_none() {
            return Pin::new(&mut self.inner).poll_write(cx, input);
        }
        let this = self.as_mut().get_mut();
        let Some(state) = this.morph.as_ref() else {
            return Poll::Ready(Err(io::Error::other("Morph state")));
        };
        let remaining = state
            .write_cipher
            .limit()
            .saturating_sub(state.write_offset);
        if remaining == 0 {
            return Poll::Ready(Err(state.write_cipher.exhausted()));
        }
        let count = usize::try_from(remaining.min(input.len() as u64))
            .map_err(|_| io::Error::other("Morph write size"))?;
        let Some(state) = this.morph.as_mut() else {
            return Poll::Ready(Err(io::Error::other("Morph state")));
        };
        if state.write_buffer.len() < count {
            state.write_buffer.resize(count, 0);
        }
        let Some(output) = state.write_buffer.get_mut(..count) else {
            return Poll::Ready(Err(io::Error::other("Morph write buffer")));
        };
        let Some(plain) = input.get(..count) else {
            return Poll::Ready(Err(io::Error::other("Morph write input")));
        };
        let mut next_record = state.write_record;
        if let Some(record) = &mut next_record {
            output.copy_from_slice(plain);
            record.apply(&mut state.write_cipher, state.write_offset, output, false)?;
        } else {
            state.write_cipher.try_apply_keystream_b2b(plain, output)?;
        }
        let result = Pin::new(&mut this.inner).poll_write(cx, output);
        if let Some(mut record) = state.write_record {
            let outcome = match result {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    if n == count {
                        if let Some(next) = next_record {
                            record = next;
                        }
                    } else if let Some(written) = plain.get(..n) {
                        let mut rest = written;
                        while !rest.is_empty() {
                            let (span, _) = record.span(rest.len());
                            if span == 0 {
                                break;
                            }
                            if let Some((part, next)) = rest.split_at_checked(span) {
                                if record.advance(part).is_err() {
                                    break;
                                }
                                rest = next;
                            } else {
                                break;
                            }
                        }
                    }
                    state.write_offset += n as u64;
                    Poll::Ready(Ok(n))
                }
                other => other,
            };
            state.write_record = Some(record);
            return outcome;
        }
        match result {
            Poll::Ready(Ok(0)) => {
                state.write_cipher.try_seek(state.write_offset)?;
                Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
            }
            Poll::Ready(Ok(n)) => {
                state.write_offset += n as u64;
                if n != count {
                    state.write_cipher.try_seek(state.write_offset)?;
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(error)) => {
                state.write_cipher.try_seek(state.write_offset)?;
                Poll::Ready(Err(error))
            }
            Poll::Pending => {
                state.write_cipher.try_seek(state.write_offset)?;
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
