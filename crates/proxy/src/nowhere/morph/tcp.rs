use std::fmt;
use std::io;
use std::io::IoSlice;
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

const CORE_VECTORED_RECORDS: usize = 4;

pub struct MorphTcpStream<S> {
    inner: S,
    morph: Option<TcpMorph>,
}

struct TcpMorph {
    read_cipher: TcpCipher,
    write: WriteMorph,
    read_record: Option<RecordState>,
    read_offset: u64,
}

struct MorphReadHalf {
    inner: BoxRead,
    cipher: TcpCipher,
    record: Option<RecordState>,
    offset: u64,
}

struct MorphWriteHalf {
    inner: BoxWrite,
    write: WriteMorph,
}

struct WriteMorph {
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

    fn advance_written(&mut self, mut written: &[u8]) {
        while !written.is_empty() {
            let (span, _) = self.span(written.len());
            let Some((part, rest)) = written.split_at_checked(span) else {
                break;
            };
            if self.advance(part).is_err() {
                break;
            }
            written = rest;
        }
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
        let write = WriteMorph {
            cipher: TcpCipher::new(keys.cipher, write_key, &nonce)?,
            record: core.then(RecordState::default),
            offset: 0,
            buffer: Vec::new(),
        };
        Ok(TcpMorph {
            read_cipher: TcpCipher::new(keys.cipher, read_key, &nonce)?,
            write,
            read_record: core.then(RecordState::default),
            read_offset: 0,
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
            write,
            read_record,
            read_offset,
        } = morph;
        let (read, inner_write) = Box::new(inner).into_split();
        (
            Box::new(MorphReadHalf {
                inner: read,
                cipher: read_cipher,
                record: read_record,
                offset: read_offset,
            }),
            Box::new(MorphWriteHalf {
                inner: inner_write,
                write,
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

fn poll_write<W: AsyncWrite + Unpin>(
    inner: &mut W,
    cx: &mut Context<'_>,
    input: &[u8],
    state: &mut WriteMorph,
) -> Poll<io::Result<usize>> {
    if input.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let remaining = state.cipher.limit().saturating_sub(state.offset);
    if remaining == 0 {
        return Poll::Ready(Err(state.cipher.exhausted()));
    }
    let count = usize::try_from(remaining.min(input.len() as u64))
        .map_err(|_| io::Error::other("Morph write size"))?;
    if state.buffer.len() < count {
        state.buffer.resize(count, 0);
    }
    let Some(output) = state.buffer.get_mut(..count) else {
        return Poll::Ready(Err(io::Error::other("Morph write buffer")));
    };
    let Some(plain) = input.get(..count) else {
        return Poll::Ready(Err(io::Error::other("Morph write input")));
    };
    let mut next_record = state.record;
    if let Some(record) = &mut next_record {
        output.copy_from_slice(plain);
        record.apply(&mut state.cipher, state.offset, output, false)?;
    } else {
        state.cipher.try_apply_keystream_b2b(plain, output)?;
    }
    match Pin::new(inner).poll_write(cx, output) {
        Poll::Ready(Ok(0)) => {
            state.cipher.try_seek(state.offset)?;
            Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
        }
        Poll::Ready(Ok(n)) => {
            if n > count {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Morph write exceeded input",
                )));
            }
            if n == count {
                state.record = next_record;
            } else {
                if let (Some(record), Some(written)) = (state.record.as_mut(), plain.get(..n)) {
                    record.advance_written(written);
                }
                state.cipher.try_seek(state.offset + n as u64)?;
            }
            state.offset += n as u64;
            Poll::Ready(Ok(n))
        }
        Poll::Ready(Err(error)) => {
            state.cipher.try_seek(state.offset)?;
            Poll::Ready(Err(error))
        }
        Poll::Pending => {
            state.cipher.try_seek(state.offset)?;
            Poll::Pending
        }
    }
}

fn is_write_vectored<W: AsyncWrite>(inner: &W, state: &WriteMorph) -> bool {
    inner.is_write_vectored() && state.record.is_some()
}

fn poll_write_vectored<W: AsyncWrite + Unpin>(
    inner: &mut W,
    cx: &mut Context<'_>,
    inputs: &[IoSlice<'_>],
    state: &mut WriteMorph,
) -> Poll<io::Result<usize>> {
    let mut inputs = inputs.iter().filter(|input| !input.is_empty());
    let Some(first) = inputs.next() else {
        return Poll::Ready(Ok(0));
    };
    let Some(record) = state.record.as_ref() else {
        return poll_write(inner, cx, first, state);
    };
    if record.header_len != 0 || record.payload_left != 0 || !inner.is_write_vectored() {
        return poll_write(inner, cx, first, state);
    }
    let remaining = state.cipher.limit().saturating_sub(state.offset);
    let mut records = [&[][..]; CORE_VECTORED_RECORDS];
    let mut total = 0;
    let mut count = 0;
    for input in std::iter::once(first).chain(inputs).take(records.len()) {
        if input.len() < 5 || input.len() as u64 > remaining.saturating_sub(total as u64) {
            break;
        }
        let mut candidate = RecordState::default();
        let Some(header) = input.get(..5) else {
            break;
        };
        if candidate.advance(header).is_err()
            || !candidate.skip_payload
            || candidate.payload_left != input.len() - 5
        {
            break;
        }
        let Some(slot) = records.get_mut(count) else {
            break;
        };
        *slot = input;
        count += 1;
        total += input.len();
    }
    if count < 2 {
        return poll_write(inner, cx, first, state);
    }
    let Some(records) = records.get(..count) else {
        return Poll::Ready(Err(io::Error::other("Morph write records")));
    };
    let mut headers = [[0u8; 5]; CORE_VECTORED_RECORDS];
    let mut output = [IoSlice::new(&[]); CORE_VECTORED_RECORDS * 2];
    let mut offset = state.offset;
    for (index, (header, input)) in headers.iter_mut().zip(records).enumerate() {
        state.cipher.try_seek(offset)?;
        let Some(plain_header) = input.get(..5) else {
            return Poll::Ready(Err(io::Error::other("Morph TLS record header")));
        };
        state.cipher.try_apply_keystream_b2b(plain_header, header)?;
        let Some(payload) = input.get(5..) else {
            return Poll::Ready(Err(io::Error::other("Morph TLS record payload")));
        };
        if let Some(header_slot) = output.get_mut(index * 2) {
            *header_slot = IoSlice::new(header);
        } else {
            return Poll::Ready(Err(io::Error::other("Morph write vector")));
        }
        if let Some(payload_slot) = output.get_mut(index * 2 + 1) {
            *payload_slot = IoSlice::new(payload);
        } else {
            return Poll::Ready(Err(io::Error::other("Morph write vector")));
        }
        offset += input.len() as u64;
    }
    let Some(vectors) = output.get(..count * 2) else {
        return Poll::Ready(Err(io::Error::other("Morph write vectors")));
    };
    match Pin::new(inner).poll_write_vectored(cx, vectors) {
        Poll::Ready(Ok(0)) => {
            state.cipher.try_seek(state.offset)?;
            Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
        }
        Poll::Ready(Ok(n)) if n > total => Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Morph vectored write exceeded input",
        ))),
        Poll::Ready(Ok(n)) => {
            if n != total {
                let mut left = n;
                if let Some(record) = state.record.as_mut() {
                    for input in records {
                        let take = left.min(input.len());
                        if let Some(written) = input.get(..take) {
                            record.advance_written(written);
                        }
                        left -= take;
                        if left == 0 {
                            break;
                        }
                    }
                }
                state.cipher.try_seek(state.offset + n as u64)?;
            }
            state.offset += n as u64;
            Poll::Ready(Ok(n))
        }
        Poll::Ready(Err(error)) => {
            state.cipher.try_seek(state.offset)?;
            Poll::Ready(Err(error))
        }
        Poll::Pending => {
            state.cipher.try_seek(state.offset)?;
            Poll::Pending
        }
    }
}

impl AsyncWrite for MorphWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_write(&mut this.inner, cx, input, &mut this.write)
    }

    fn is_write_vectored(&self) -> bool {
        is_write_vectored(&self.inner, &self.write)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        inputs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_write_vectored(&mut this.inner, cx, inputs, &mut this.write)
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
        let this = self.as_mut().get_mut();
        match this.morph.as_mut() {
            Some(state) => poll_write(&mut this.inner, cx, input, &mut state.write),
            None => Pin::new(&mut this.inner).poll_write(cx, input),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match &self.morph {
            Some(state) => is_write_vectored(&self.inner, &state.write),
            None => self.inner.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        inputs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match this.morph.as_mut() {
            Some(state) => poll_write_vectored(&mut this.inner, cx, inputs, &mut state.write),
            None => Pin::new(&mut this.inner).poll_write_vectored(cx, inputs),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "tcp_tests.rs"]
mod tests;
