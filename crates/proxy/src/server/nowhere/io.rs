use std::io;
use std::sync::Arc;
use std::time::Duration;

use concord_common::serve::InboundCx;
use concord_common::{BoxRead, BoxWrite, FlowMeta, InboundInfo, Network, Stream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

pub(super) const TCP_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct Io {
    pub(super) reader: BoxRead,
    pub(super) writer: BoxWrite,
    _permit: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
}

impl Io {
    pub(super) fn new<R, W>(reader: R, writer: W) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        Self {
            reader: Box::new(reader),
            writer: Box::new(writer),
            _permit: None,
        }
    }

    pub(super) fn with_permit(mut self, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        self._permit = Some(Arc::new(permit));
        self
    }
}

pub(super) struct NowhereStream {
    reader: BoxRead,
    writer: BoxWrite,
    _permit: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
    _connection: Option<quinn::Connection>,
}

impl NowhereStream {
    fn new(io: Io, connection: Option<quinn::Connection>) -> Self {
        Self {
            reader: io.reader,
            writer: io.writer,
            _permit: io._permit,
            _connection: connection,
        }
    }
}

struct NowhereReadHalf {
    inner: BoxRead,
    _permit: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
    _connection: Option<quinn::Connection>,
}

struct NowhereWriteHalf {
    inner: BoxWrite,
    _permit: Option<Arc<tokio::sync::OwnedSemaphorePermit>>,
    _connection: Option<quinn::Connection>,
}

impl AsyncRead for NowhereStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for NowhereStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

impl Stream for NowhereStream {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let Self {
            reader,
            writer,
            _permit,
            _connection,
        } = *self;
        (
            Box::new(NowhereReadHalf {
                inner: reader,
                _permit: _permit.clone(),
                _connection: _connection.clone(),
            }),
            Box::new(NowhereWriteHalf {
                inner: writer,
                _permit,
                _connection,
            }),
        )
    }
}

impl AsyncRead for NowhereReadHalf {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for NowhereWriteHalf {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn copy_direction<R, W>(reader: &mut R, writer: &mut W) -> io::Result<()>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buf = vec![0; 32 * 1024];
    let mut dirty = false;
    loop {
        let read = reader.read(&mut buf);
        tokio::pin!(read);
        let n = if dirty {
            tokio::select! {
                biased;
                result = &mut read => Some(result?),
                result = writer.flush() => {
                    result?;
                    None
                }
            }
        } else {
            Some(read.await?)
        };
        let Some(n) = n else {
            dirty = false;
            continue;
        };
        if n == 0 {
            writer.shutdown().await?;
            return Ok(());
        }
        let Some(chunk) = buf.get(..n) else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        writer.write_all(chunk).await?;
        dirty = true;
    }
}

pub(super) async fn relay(
    mut client_read: BoxRead,
    mut client_write: BoxWrite,
    mut target_read: BoxRead,
    mut target_write: BoxWrite,
    cancel: CancellationToken,
) -> io::Result<()> {
    let upload = copy_direction(&mut client_read, &mut target_write);
    let download = copy_direction(&mut target_read, &mut client_write);
    tokio::pin!(upload, download);
    let moving = async {
        tokio::select! {
            biased;
            result = &mut upload => {
                result?;
                tokio::time::timeout(TCP_HALF_CLOSE_TIMEOUT, &mut download).await?
            }
            result = &mut download => {
                result?;
                tokio::time::timeout(TCP_HALF_CLOSE_TIMEOUT, &mut upload).await?
            }
        }
        .map(|_| ())
    };
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok(()),
        result = moving => result,
    }
}

pub(super) async fn direct_tcp(
    inbound: InboundInfo,
    src: std::net::SocketAddr,
    dst: concord_common::Address,
    io: Io,
    connection: Option<quinn::Connection>,
    cx: Arc<InboundCx>,
) -> io::Result<()> {
    cx.handler.handle_tcp(
        FlowMeta {
            dscp: 0,
            network: Network::Tcp,
            inbound,
            src,
            dst,
        },
        Box::new(NowhereStream::new(io, connection)),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use tokio::io::AsyncReadExt;
    use tokio_util::sync::CancellationToken;

    use super::*;

    #[tokio::test]
    async fn nowhere_stream_owned_split_transfers_io_and_holds_the_permit() {
        let (client_read, mut server_write) = tokio::io::duplex(64);
        let (mut server_read, client_write) = tokio::io::duplex(64);
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let io = Io::new(client_read, client_write).with_permit(permit);
        let (mut read, mut write) = Box::new(NowhereStream::new(io, None)).into_split();

        write.write_all(b"upload").await.unwrap();
        let mut uploaded = [0; 6];
        server_read.read_exact(&mut uploaded).await.unwrap();
        assert_eq!(&uploaded, b"upload");
        server_write.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        read.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        drop(read);
        assert_eq!(semaphore.available_permits(), 0);
        drop(write);
        assert_eq!(semaphore.available_permits(), 1);
    }

    struct CountingWriter {
        inner: tokio::io::DuplexStream,
        flushes: Arc<AtomicUsize>,
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            self.flushes.fetch_add(1, Ordering::Relaxed);
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn relay_flushes_buffered_output_when_the_next_read_blocks() {
        let (near, mut peer) = tokio::io::duplex(64);
        let flushes = Arc::new(AtomicUsize::new(0));
        let writer = CountingWriter {
            inner: near,
            flushes: flushes.clone(),
        };
        let (_pending_write, pending_read) = tokio::io::duplex(64);
        let input = (&b"payload"[..]).chain(pending_read);
        let cancel = CancellationToken::new();
        let stopped = cancel.clone();
        let (target_read, target_write) = tokio::io::duplex(64);
        let moving = relay(
            Box::new(input),
            Box::new(tokio::io::duplex(64).0),
            Box::new(target_read),
            Box::new(writer),
            cancel,
        );
        tokio::pin!(moving);
        tokio::select! {
            result = &mut moving => panic!("relay stopped early: {result:?}"),
            () = tokio::time::sleep(Duration::from_secs(1)) => stopped.cancel(),
        }
        moving.await.unwrap();
        assert_eq!(flushes.load(Ordering::Relaxed), 1);
        let mut received = [0; 7];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"payload");
        drop(target_write);
    }

    #[tokio::test(start_paused = true)]
    async fn relay_bounds_the_direction_left_open_after_eof() {
        let (client_write, _client_read) = tokio::io::duplex(64);
        let (target_read, _target_write) = tokio::io::duplex(64);
        let started = tokio::time::Instant::now();
        let error = relay(
            Box::new(&b""[..]),
            Box::new(client_write),
            Box::new(target_read),
            Box::new(tokio::io::duplex(64).0),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed(), TCP_HALF_CLOSE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn relay_delivers_the_final_half_close_reply_before_timing_out() {
        let (client_read, _client_peer) = tokio::io::duplex(64);
        let (mut client_peer, client_write) = tokio::io::duplex(64);
        let (_target_read, target_write) = tokio::io::duplex(64);
        let moving = relay(
            Box::new(client_read),
            Box::new(client_write),
            Box::new(&b"reply"[..]),
            Box::new(target_write),
            CancellationToken::new(),
        );
        let error = moving.await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let mut received = [0; 5];
        client_peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received[..5], b"reply");
        assert_eq!(client_peer.read(&mut received).await.unwrap(), 0);
    }
}
