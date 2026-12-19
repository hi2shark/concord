use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll, Wake, Waker, ready};

use bytes::Bytes;
use concord_common::{
    Address, BoxRead, PacketBuf, PacketSession, Tasks, waiters::Ticket, waiters::Waiters,
};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use super::datagram::{
    UDP_HEADER_LEN, UDP_PACKET_MAX, encode_udp_close, encode_udp_data_header, encode_udp_fragments,
};
use super::protocol::decode_target;
use super::quic_conn::{BudgetedDatagram, Live, UdpRoute};
use super::{TlsFlow, address_of, append_socket_packet, target_of};
use concord_config::proxy::NowhereUdpMode;

use crate::dgram::StreamOutbox;

const UOT_HEADER: usize = 2;

struct UotRead {
    reader: BoxRead,
    header: [u8; UOT_HEADER],
    header_read: usize,
    payload: Vec<u8>,
    payload_read: usize,
}

impl UotRead {
    fn new(reader: BoxRead) -> Self {
        UotRead {
            reader,
            header: [0; UOT_HEADER],
            header_read: 0,
            payload: Vec::new(),
            payload_read: 0,
        }
    }

    fn poll_packet(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Vec<u8>>>> {
        while self.header_read < UOT_HEADER {
            let mut read =
                ReadBuf::new(self.header.get_mut(self.header_read..).unwrap_or_default());
            ready!(Pin::new(&mut self.reader).poll_read(cx, &mut read))?;
            let got = read.filled().len();
            if got == 0 {
                return Poll::Ready(if self.header_read == 0 {
                    Ok(None)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            self.header_read += got;
        }
        if self.payload_read == 0 && self.payload.is_empty() {
            let length = usize::from(u16::from_be_bytes(self.header));
            self.payload.resize(length, 0);
        }
        let length = self.payload.len();
        while self.payload_read < length {
            let mut read = ReadBuf::new(
                self.payload
                    .get_mut(self.payload_read..)
                    .unwrap_or_default(),
            );
            ready!(Pin::new(&mut self.reader).poll_read(cx, &mut read))?;
            let got = read.filled().len();
            if got == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.payload_read += got;
        }
        let packet = std::mem::take(&mut self.payload);
        self.header_read = 0;
        self.payload_read = 0;
        Poll::Ready(Ok(Some(packet)))
    }
}

pub(crate) struct TlsUdp {
    mode: NowhereUdpMode,
    target: Address,
    read: Mutex<UotRead>,
    outbox: StreamOutbox<()>,
    read_waiters: Arc<Waiters>,
    read_waker: Waker,
    closed: AtomicBool,
}

struct SessionWake(Arc<Waiters>);

impl Wake for SessionWake {
    fn wake(self: Arc<Self>) {
        self.0.wake_all();
    }
}

fn session_waker(waiters: &Arc<Waiters>) -> Waker {
    Waker::from(Arc::new(SessionWake(waiters.clone())))
}

pub(crate) fn tls(
    flow: TlsFlow,
    mode: NowhereUdpMode,
    target: &Address,
    tasks: &Tasks,
) -> io::Result<Arc<dyn PacketSession>> {
    let read_waiters = Arc::new(Waiters::default());
    Ok(Arc::new(TlsUdp {
        mode,
        target: target.clone(),
        read: Mutex::new(UotRead::new(flow.read)),
        outbox: StreamOutbox::new(flow.write, (), tasks),
        read_waker: session_waker(&read_waiters),
        read_waiters,
        closed: AtomicBool::new(false),
    }))
}

impl TlsUdp {
    fn frame(&self, pkt: &PacketBuf, dst: &Address) -> io::Result<Vec<u8>> {
        if pkt.len() > UDP_PACKET_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram too large",
            ));
        }
        let mut frame = Vec::new();
        match self.mode {
            NowhereUdpMode::Socket => {
                append_socket_packet(&mut frame, &target_of(dst)?, pkt.as_slice())?
            }
            NowhereUdpMode::Target => frame.extend_from_slice(pkt.as_slice()),
        }
        Ok(frame)
    }
}

impl PacketSession for TlsUdp {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut concord_common::waiters::Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let Ok(frame) = self.frame(pkt, dst) else {
            return Poll::Ready(Ok(()));
        };
        let length = u16::try_from(frame.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "datagram too large"))?;
        self.outbox.poll_enqueue(cx, ticket, |(), frames| {
            frames.extend_from_slice(&length.to_be_bytes());
            frames.extend_from_slice(&frame);
            Ok(())
        })
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let mut local_ticket = Ticket::default();
        self.read_waiters
            .register(Some(&mut local_ticket), cx.waker());
        if self.closed.load(Ordering::Acquire) {
            self.read_waiters.wake_all();
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let Ok(mut read) = self.read.try_lock() else {
            self.read_waiters.register(None, cx.waker());
            if self.closed.load(Ordering::Acquire) {
                cx.waker().wake_by_ref();
            }
            return Poll::Pending;
        };
        let mut inner = Context::from_waker(&self.read_waker);
        loop {
            match read.poll_packet(&mut inner) {
                Poll::Ready(Ok(Some(packet))) => {
                    let from = match self.mode {
                        NowhereUdpMode::Target => self.target.clone(),
                        NowhereUdpMode::Socket => {
                            let Ok((target, used)) = decode_target(&packet) else {
                                continue;
                            };
                            let Some(payload) = packet.get(used..) else {
                                continue;
                            };
                            buf.clear();
                            buf.extend_from_slice(payload);
                            drop(read);
                            self.read_waiters.wake_all();
                            return Poll::Ready(Ok(address_of(&target)));
                        }
                    };
                    buf.clear();
                    buf.extend_from_slice(&packet);
                    drop(read);
                    self.read_waiters.wake_all();
                    return Poll::Ready(Ok(from));
                }
                Poll::Ready(Ok(None)) => {
                    drop(read);
                    self.close();
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                Poll::Ready(Err(error)) => {
                    drop(read);
                    self.read_waiters.wake_all();
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    drop(read);
                    self.read_waiters.register(None, cx.waker());
                    if self.closed.load(Ordering::Acquire) {
                        cx.waker().wake_by_ref();
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    fn headroom(&self) -> usize {
        0
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.read_waiters.wake_all();
        self.outbox.close();
    }
}

pub(crate) struct QuicUdp {
    live: Arc<Live>,
    route: Arc<UdpRoute>,
    incoming: Mutex<mpsc::Receiver<BudgetedDatagram>>,
    control: QuicUdpControl,
    mode: NowhereUdpMode,
    target: Address,
    closed: AtomicBool,
    packet_id: AtomicU32,
}

pub(crate) struct QuicUdpControl {
    cancel: CancellationToken,
    waiters: Arc<Waiters>,
}

impl QuicUdpControl {
    pub(crate) fn cancellation(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    fn waiters(&self) -> &Waiters {
        &self.waiters
    }
}

impl Drop for QuicUdpControl {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[cfg(feature = "server")]
pub(crate) fn monitor_quic_udp(
    tasks: &Tasks,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
) -> QuicUdpControl {
    monitor_quic_udp_with_close(tasks, send, recv, || {})
}

pub(crate) fn monitor_quic_udp_with_close<F>(
    tasks: &Tasks,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    on_close: F,
) -> QuicUdpControl
where
    F: Fn() + Send + Sync + 'static,
{
    let cancel = CancellationToken::new();
    let waiters = Arc::new(Waiters::default());
    let control = QuicUdpControl {
        cancel: cancel.clone(),
        waiters: waiters.clone(),
    };
    let owner = tasks.clone();
    tasks.spawn_to_end(async move {
        let mut byte = [0u8; 1];
        tokio::select! {
            _ = cancel.cancelled() => {}
            _ = owner.stopped() => {}
            _ = recv.read(&mut byte) => {}
            _ = send.stopped() => {}
        }
        cancel.cancel();
        on_close();
        waiters.wake_all();
        let _ = send.finish();
        let _ = recv.stop(0u32.into());
    });
    control
}

impl QuicUdp {
    pub(crate) fn new(
        live: Arc<Live>,
        route: UdpRoute,
        incoming: mpsc::Receiver<BudgetedDatagram>,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        mode: NowhereUdpMode,
        target: &Address,
    ) -> io::Result<Self> {
        let route = Arc::new(route);
        let closing_route = route.clone();
        let control = monitor_quic_udp_with_close(&live.shared.quic.tasks, send, recv, move || {
            closing_route.close()
        });
        Ok(QuicUdp {
            live,
            route,
            incoming: Mutex::new(incoming),
            control,
            mode,
            target: target.clone(),
            closed: AtomicBool::new(false),
            packet_id: AtomicU32::new(1),
        })
    }
}

impl PacketSession for QuicUdp {
    fn poll_send_with(
        &self,
        _cx: &mut Context<'_>,
        _ticket: Option<&mut concord_common::waiters::Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if self.control.is_cancelled() {
            self.close();
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if pkt.len() > UDP_PACKET_MAX {
            return Poll::Ready(Ok(()));
        }
        let mut body = Vec::new();
        match self.mode {
            NowhereUdpMode::Socket => {
                if append_socket_packet(&mut body, &target_of(dst)?, pkt.as_slice()).is_err() {
                    return Poll::Ready(Ok(()));
                }
            }
            NowhereUdpMode::Target => body.extend_from_slice(pkt.as_slice()),
        }
        for _ in 0..2 {
            let Some(limit) = self.live.shared.quic.conn.max_datagram_size() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "nowhere portal does not support QUIC datagrams",
                )));
            };
            let sent = if body.len().saturating_add(UDP_HEADER_LEN) <= limit {
                let mut frame = Vec::with_capacity(body.len() + UDP_HEADER_LEN);
                frame.extend_from_slice(
                    &encode_udp_data_header(self.route.id())
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?,
                );
                frame.extend_from_slice(&body);
                self.send_frame(frame)
            } else {
                let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed).max(1);
                let Ok(fragments) = encode_udp_fragments(self.route.id(), packet_id, &body, limit)
                else {
                    return Poll::Ready(Ok(()));
                };
                let mut retry = false;
                for fragment in fragments {
                    let Ok(frame) = fragment else {
                        return Poll::Ready(Ok(()));
                    };
                    match self.send_frame(frame) {
                        Ok(()) => {}
                        Err(quinn::SendDatagramError::TooLarge) => {
                            retry = true;
                            break;
                        }
                        Err(err) => return Poll::Ready(Err(io::Error::other(err))),
                    }
                }
                if retry {
                    continue;
                }
                return Poll::Ready(Ok(()));
            };
            match sent {
                Ok(()) => return Poll::Ready(Ok(())),
                Err(quinn::SendDatagramError::TooLarge) => continue,
                Err(err) => return Poll::Ready(Err(io::Error::other(err))),
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if self.control.is_cancelled() {
            self.close();
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let Ok(mut incoming) = self.incoming.try_lock() else {
            self.control.waiters().register(None, cx.waker());
            if self.control.is_cancelled() {
                cx.waker().wake_by_ref();
            }
            return Poll::Pending;
        };
        loop {
            match Pin::new(&mut *incoming).poll_recv(cx) {
                Poll::Ready(Some(packet)) => {
                    let packet = packet.payload;
                    let from = match self.mode {
                        NowhereUdpMode::Target => self.target.clone(),
                        NowhereUdpMode::Socket => {
                            let Ok((target, used)) = decode_target(&packet) else {
                                continue;
                            };
                            let Some(payload) = packet.get(used..) else {
                                continue;
                            };
                            buf.clear();
                            buf.extend_from_slice(payload);
                            return Poll::Ready(Ok(address_of(&target)));
                        }
                    };
                    buf.clear();
                    buf.extend_from_slice(&packet);
                    return Poll::Ready(Ok(from));
                }
                Poll::Ready(None) => {
                    self.close();
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                Poll::Pending => {
                    self.control.waiters().register(None, cx.waker());
                    if self.control.is_cancelled() {
                        cx.waker().wake_by_ref();
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    fn close(&self) {
        self.control.cancellation().cancel();
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.route.close();
        if let Ok(frame) = encode_udp_close(self.route.id()) {
            let _ = self
                .live
                .shared
                .quic
                .conn
                .send_datagram(Bytes::copy_from_slice(&frame));
        }
        self.control.waiters().wake_all();
    }
}

impl QuicUdp {
    fn send_frame(&self, frame: Vec<u8>) -> Result<(), quinn::SendDatagramError> {
        self.live.shared.quic.conn.send_datagram(Bytes::from(frame))
    }
}

impl Drop for QuicUdp {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        clippy::expect_used,
        clippy::unwrap_used,
        reason = "the regression test uses an in-memory duplex stream"
    )]

    use std::sync::Arc;
    use std::task::Context;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    use super::*;

    struct NotifyWake(Arc<Notify>);

    impl Wake for NotifyWake {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    #[tokio::test]
    async fn tls_udp_readiness_wakes_a_replacement_poller() {
        let (near, far) = tokio::io::duplex(64);
        let (_near_read, mut near_write) = tokio::io::split(near);
        let (far_read, far_write) = tokio::io::split(far);
        let target = Address::new("origin.test", 53);
        let session = tls(
            TlsFlow {
                read: Box::new(far_read),
                write: Box::new(far_write),
            },
            NowhereUdpMode::Target,
            &target,
            &crate::testing::test_tasks(),
        )
        .unwrap();

        let mut first_buf = PacketBuf::take();
        let mut first = Box::pin(std::future::poll_fn(|cx| {
            session.poll_recv(cx, &mut first_buf)
        }));
        let mut first_cx = Context::from_waker(Waker::noop());
        assert!(first.as_mut().poll(&mut first_cx).is_pending());
        drop(first);

        let notify = Arc::new(Notify::new());
        let waker = Waker::from(Arc::new(NotifyWake(notify.clone())));
        let mut second_cx = Context::from_waker(&waker);
        let mut second_buf = PacketBuf::take();
        let mut second = Box::pin(std::future::poll_fn(|cx| {
            session.poll_recv(cx, &mut second_buf)
        }));
        assert!(second.as_mut().poll(&mut second_cx).is_pending());

        near_write.write_all(&[0, 3, 1, 2, 3]).await.unwrap();
        near_write.flush().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), notify.notified())
            .await
            .expect("shared read readiness did not wake the replacement poller");
        let from = tokio::time::timeout(Duration::from_secs(1), second)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, target);
        assert_eq!(second_buf.as_slice(), &[1, 2, 3]);
    }

    #[tokio::test]
    async fn concurrent_sends_under_backpressure_deliver_each_payload_once() {
        let (near, mut peer) = tokio::io::duplex(64);
        let (near_read, near_write) = tokio::io::split(near);
        let target = Address::new("origin.test", 53);
        let session = tls(
            TlsFlow {
                read: Box::new(near_read),
                write: Box::new(near_write),
            },
            NowhereUdpMode::Target,
            &target,
            &crate::testing::test_tasks(),
        )
        .unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut seed = PacketBuf::from_slice(&[b's'; 128]);
        assert!(matches!(
            session.poll_send_with(&mut cx, None, &mut seed, &target),
            Poll::Ready(Ok(()))
        ));
        tokio::task::yield_now().await;
        let mut filler = PacketBuf::from_slice(&[b'x'; 1024]);
        let mut filled = 0;
        loop {
            match session.poll_send_with(&mut cx, None, &mut filler, &target) {
                Poll::Ready(Ok(())) => filled += 1,
                Poll::Pending => break,
                Poll::Ready(Err(error)) => panic!("fill failed: {error}"),
            }
            assert!(filled < 1000, "the outbox never filled");
        }
        let first_session = session.clone();
        let first_target = target.clone();
        let first = tokio::spawn(async move {
            let mut packet = PacketBuf::from_slice(b"A");
            std::future::poll_fn(|cx| {
                first_session.poll_send_with(cx, None, &mut packet, &first_target)
            })
            .await
            .unwrap()
        });
        let second_session = session.clone();
        let second_target = target.clone();
        let second = tokio::spawn(async move {
            let mut packet = PacketBuf::from_slice(b"B");
            std::future::poll_fn(|cx| {
                second_session.poll_send_with(cx, None, &mut packet, &second_target)
            })
            .await
            .unwrap()
        });
        tokio::task::yield_now().await;
        assert!(!first.is_finished() && !second.is_finished());

        let mut wire = Vec::new();
        let sent = async {
            first.await.unwrap();
            second.await.unwrap();
            drop(session);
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
    }

    #[tokio::test]
    async fn a_dropped_send_withdraws_its_waiter() {
        let (near, far) = tokio::io::duplex(64);
        let (near_read, near_write) = tokio::io::split(near);
        let target = Address::new("origin.test", 53);
        let session = tls(
            TlsFlow {
                read: Box::new(near_read),
                write: Box::new(near_write),
            },
            NowhereUdpMode::Target,
            &target,
            &crate::testing::test_tasks(),
        )
        .unwrap();
        crate::testing::assert_a_dropped_send_withdraws(&*session, &target);
        drop(far);
    }
}
