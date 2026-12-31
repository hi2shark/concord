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
use super::protocol::{
    ProtocolError, TargetRef, address_of_ref, decode_target_ref, encode_target_ref_into,
};
use super::quic_conn::{BudgetedDatagram, Live, UdpRoute};
use crate::nowhere::ember::TlsFlow;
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
        while self.header_read < self.header.len() {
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

fn append_target(out: &mut Vec<u8>, target: TargetRef<'_>) -> io::Result<usize> {
    let offset = out.len();
    let len = target.encoded_len()?;
    out.resize(offset + len, 0);
    let result = encode_target_ref_into(
        target,
        out.get_mut(offset..).ok_or(ProtocolError::InvalidTarget)?,
    );
    match result {
        Ok(len) => Ok(len),
        Err(error) => {
            out.truncate(offset);
            Err(error.into())
        }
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
        let target = match self.mode {
            NowhereUdpMode::Socket => match TargetRef::try_from(dst) {
                Ok(target) => Some(target),
                Err(_) => return Poll::Ready(Ok(())),
            },
            NowhereUdpMode::Target => None,
        };
        let Ok(target_len) = target.map(|target| target.encoded_len()).transpose() else {
            return Poll::Ready(Ok(()));
        };
        let Some(body_len) = pkt.len().checked_add(target_len.unwrap_or(0)) else {
            return Poll::Ready(Ok(()));
        };
        if body_len > UDP_PACKET_MAX {
            return Poll::Ready(Ok(()));
        }
        let Ok(length) = u16::try_from(body_len) else {
            return Poll::Ready(Ok(()));
        };
        let header = length.to_be_bytes();
        self.outbox.poll_enqueue(cx, ticket, |(), frames| {
            let start = frames.len();
            frames.extend_from_slice(&header);
            if let Some(target) = target
                && let Err(error) = append_target(frames, target)
            {
                frames.truncate(start);
                return Err(error);
            }
            frames.extend_from_slice(pkt.as_slice());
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
                            let Ok((target, used)) = decode_target_ref(&packet) else {
                                continue;
                            };
                            let Some(payload) = packet.get(used..) else {
                                continue;
                            };
                            buf.clear();
                            buf.extend_from_slice(payload);
                            drop(read);
                            self.read_waiters.wake_all();
                            return Poll::Ready(Ok(address_of_ref(target)));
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
        let target = match self.mode {
            NowhereUdpMode::Socket => match TargetRef::try_from(dst) {
                Ok(target) => Some(target),
                Err(_) => return Poll::Ready(Ok(())),
            },
            NowhereUdpMode::Target => None,
        };
        let Ok(target_len) = target.map(|target| target.encoded_len()).transpose() else {
            return Poll::Ready(Ok(()));
        };
        let Some(body_len) = pkt.len().checked_add(target_len.unwrap_or(0)) else {
            return Poll::Ready(Ok(()));
        };
        if body_len > UDP_PACKET_MAX {
            return Poll::Ready(Ok(()));
        }
        for _ in 0..2 {
            let Some(limit) = self.live.shared.quic.conn.max_datagram_size() else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "nowhere portal does not support QUIC datagrams",
                )));
            };
            let sent = if body_len.saturating_add(UDP_HEADER_LEN) <= limit {
                match self.unfragmented_frame(target, pkt) {
                    Ok(frame) => self.send_frame(frame),
                    Err(error) => return Poll::Ready(Err(error)),
                }
            } else {
                let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed).max(1);
                let Ok(body) = self.fragment_body(target, pkt, body_len) else {
                    return Poll::Ready(Ok(()));
                };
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
                            let Ok((target, used)) = decode_target_ref(&packet) else {
                                continue;
                            };
                            let Some(payload) = packet.get(used..) else {
                                continue;
                            };
                            buf.clear();
                            buf.extend_from_slice(payload);
                            return Poll::Ready(Ok(address_of_ref(target)));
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
    fn unfragmented_frame(
        &self,
        target: Option<TargetRef<'_>>,
        pkt: &PacketBuf,
    ) -> io::Result<Vec<u8>> {
        let target_len = target
            .map(|target| target.encoded_len())
            .transpose()?
            .unwrap_or(0);
        let mut frame = Vec::with_capacity(UDP_HEADER_LEN + target_len + pkt.len());
        frame.extend_from_slice(&encode_udp_data_header(self.route.id())?);
        if let Some(target) = target {
            append_target(&mut frame, target)?;
        }
        frame.extend_from_slice(pkt.as_slice());
        Ok(frame)
    }

    fn fragment_body(
        &self,
        target: Option<TargetRef<'_>>,
        pkt: &PacketBuf,
        body_len: usize,
    ) -> io::Result<Vec<u8>> {
        let mut body = Vec::with_capacity(body_len);
        if let Some(target) = target {
            append_target(&mut body, target)?;
        }
        body.extend_from_slice(pkt.as_slice());
        Ok(body)
    }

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
    use tokio::time::timeout;

    use super::*;

    struct NotifyWake(Arc<Notify>);

    impl Wake for NotifyWake {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    #[tokio::test]
    async fn tls_udp_drops_bad_datagrams_and_keeps_the_session_usable() {
        for (mode, bad_dst, bad_len) in [
            (
                NowhereUdpMode::Socket,
                Address::new(&"x".repeat(254), 53),
                1,
            ),
            (
                NowhereUdpMode::Socket,
                Address::new("origin.test", 53),
                UDP_PACKET_MAX,
            ),
        ] {
            let (near, mut peer) = tokio::io::duplex(1024);
            let (near_read, near_write) = tokio::io::split(near);
            let target = Address::new("origin.test", 53);
            let session = tls(
                TlsFlow {
                    read: Box::new(near_read),
                    write: Box::new(near_write),
                },
                mode,
                &target,
                &crate::testing::test_tasks(),
            )
            .unwrap();
            let mut cx = Context::from_waker(Waker::noop());
            let mut bad = PacketBuf::from_slice(&vec![b'x'; bad_len]);
            assert!(matches!(
                session.poll_send_with(&mut cx, None, &mut bad, &bad_dst),
                Poll::Ready(Ok(()))
            ));

            let mut good = PacketBuf::from_slice(b"ok");
            timeout(
                Duration::from_secs(1),
                std::future::poll_fn(|cx| session.poll_send_with(cx, None, &mut good, &target)),
            )
            .await
            .unwrap()
            .unwrap();
            let mut header = [0; 2];
            timeout(Duration::from_secs(1), peer.read_exact(&mut header))
                .await
                .unwrap()
                .unwrap();
            let body_len = usize::from(u16::from_be_bytes(header));
            let mut body = vec![0; body_len];
            timeout(Duration::from_secs(1), peer.read_exact(&mut body))
                .await
                .unwrap()
                .unwrap();
            assert!(
                body.ends_with(b"ok"),
                "body len {} prefix {:?}",
                body.len(),
                body.get(..body.len().min(32))
            );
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
