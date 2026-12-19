use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};

use concord_common::{BoxRead, BoxWrite, Tasks, UdpReply};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::quic_hub::{BudgetedDatagram, QuicHub};
use crate::dgram::StreamOutbox;
use crate::nowhere::protocol::encode_udp_packet_header;

pub(super) struct TlsInput {
    reader: BoxRead,
    header: [u8; 2],
    header_read: usize,
}

impl TlsInput {
    pub(super) fn new(reader: BoxRead) -> Self {
        Self {
            reader,
            header: [0; 2],
            header_read: 0,
        }
    }

    pub(super) async fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        while self.header_read < self.header.len() {
            let Some(tail) = self.header.get_mut(self.header_read..) else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            let n = self.reader.read(tail).await?;
            if n == 0 {
                return if self.header_read == 0 {
                    Ok(None)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
            self.header_read += n;
        }
        let len = usize::from(u16::from_be_bytes(self.header));
        let mut payload = vec![0u8; len];
        self.reader.read_exact(&mut payload).await?;
        self.header_read = 0;
        Ok(Some(payload))
    }
}

pub(super) struct TlsOutput {
    outbox: StreamOutbox<()>,
}

impl TlsOutput {
    pub(super) fn new(writer: BoxWrite, tasks: &Tasks) -> Self {
        Self {
            outbox: StreamOutbox::new(writer, (), tasks),
        }
    }
}

impl UdpReply for TlsOutput {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        _from: &concord_common::Address,
    ) -> Poll<io::Result<()>> {
        let Ok(header) = encode_udp_packet_header(payload.len()) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram too long",
            )));
        };
        self.outbox.poll_enqueue(cx, None, |(), frames| {
            frames.extend_from_slice(&header);
            frames.extend_from_slice(payload);
            Ok(())
        })
    }
}

pub(super) struct QuicOutput {
    hub: Arc<QuicHub>,
    id: u32,
    packet_id: AtomicU32,
}

impl QuicOutput {
    pub(super) fn new(hub: Arc<QuicHub>, id: u32, _morph: bool) -> Self {
        Self {
            hub,
            id,
            packet_id: AtomicU32::new(1),
        }
    }

    pub(super) fn send(&self, payload: &[u8]) -> io::Result<()> {
        for attempt in 0..2 {
            let Some(limit) = self.hub.connection.max_datagram_size() else {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "QUIC datagrams unsupported",
                ));
            };
            let frames = self.frames(payload, limit)?;
            let mut too_large = false;
            for frame in frames {
                if self.send_frame(frame)? {
                    too_large = true;
                    break;
                }
            }
            if !too_large {
                return Ok(());
            }
            if attempt == 1 {
                return Ok(());
            }
        }
        Ok(())
    }

    fn frames(&self, payload: &[u8], limit: usize) -> io::Result<Vec<Vec<u8>>> {
        let header =
            crate::nowhere::datagram::encode_udp_data_header(self.id).map_err(io::Error::other)?;
        if payload.len().saturating_add(header.len()) <= limit {
            let mut frame = Vec::with_capacity(header.len() + payload.len());
            frame.extend_from_slice(&header);
            frame.extend_from_slice(payload);
            return Ok(vec![frame]);
        }
        let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let fragments =
            crate::nowhere::datagram::encode_udp_fragments(self.id, packet_id, payload, limit)
                .map_err(io::Error::other)?;
        fragments
            .map(|fragment| fragment.map_err(io::Error::other))
            .collect()
    }

    fn send_frame(&self, frame: Vec<u8>) -> io::Result<bool> {
        match self.hub.connection.send_datagram(frame.into()) {
            Ok(()) => Ok(false),
            Err(quinn::SendDatagramError::TooLarge) => Ok(true),
            Err(error) => Err(io::Error::other(error)),
        }
    }
}

impl UdpReply for QuicOutput {
    fn poll_write_back(
        &self,
        _cx: &mut Context<'_>,
        payload: &[u8],
        _from: &concord_common::Address,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(self.send(payload))
    }
}

pub(super) async fn send_tls(writer: &mut BoxWrite, payload: &[u8]) -> io::Result<()> {
    let header = encode_udp_packet_header(payload.len()).map_err(io::Error::other)?;
    writer.write_all(&header).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

pub(super) async fn recv_quic(
    datagrams: &mut tokio::sync::mpsc::Receiver<BudgetedDatagram>,
) -> Option<Vec<u8>> {
    datagrams
        .recv()
        .await
        .map(|packet| packet.payload().to_vec())
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn concurrent_sends_under_backpressure_deliver_each_payload_once() {
        let tracked = crate::testing::Tracked::new();
        let (writer, mut peer) = tokio::io::duplex(64);
        let output = Arc::new(TlsOutput::new(Box::new(writer), &tracked.tasks));
        let from = concord_common::Address::new("unused", 0);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            output.poll_write_back(&mut cx, &[b's'; 128], &from),
            Poll::Ready(Ok(()))
        ));
        tokio::task::yield_now().await;
        let filler = [b'x'; 1024];
        let mut filled = 0;
        loop {
            match output.poll_write_back(&mut cx, &filler, &from) {
                Poll::Ready(Ok(())) => filled += 1,
                Poll::Pending => break,
                Poll::Ready(Err(error)) => panic!("fill failed: {error}"),
            }
            assert!(filled < 1000, "the outbox never filled");
        }
        let first_output = output.clone();
        let first_from = from.clone();
        let first = tokio::spawn(async move {
            std::future::poll_fn(|cx| first_output.poll_write_back(cx, b"A", &first_from))
                .await
                .unwrap()
        });
        let second_output = output.clone();
        let second_from = from;
        let second = tokio::spawn(async move {
            std::future::poll_fn(|cx| second_output.poll_write_back(cx, b"B", &second_from))
                .await
                .unwrap()
        });
        tokio::task::yield_now().await;
        assert!(!first.is_finished() && !second.is_finished());

        let mut wire = Vec::new();
        let sent = async {
            first.await.unwrap();
            second.await.unwrap();
            drop(output);
        };
        let read = peer.read_to_end(&mut wire);
        let (_, read) =
            tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(sent, read) })
                .await
                .expect("concurrent sends did not complete and close");
        read.unwrap();
        let mut frames = Vec::new();
        let mut rest = wire.as_slice();
        while !rest.is_empty() {
            assert!(rest.len() >= 2, "partial frame header");
            let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
            assert!(rest.len() >= 2 + len, "partial frame payload");
            frames.push(&rest[2..2 + len]);
            rest = &rest[2 + len..];
        }
        assert_eq!(frames.len(), filled + 3);
        assert_eq!(frames.iter().filter(|frame| **frame == b"A").count(), 1);
        assert_eq!(frames.iter().filter(|frame| **frame == b"B").count(), 1);
        assert_eq!(tracked.running(), 0);
    }
}
