#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "the tests talk to a loopback endpoint directly"
)]

use std::time::Duration;

use concord_common::Initiator;
use concord_config::proxy::ProxyKind;

use super::protocol::{FlowKind, read_target};
use super::*;
use crate::testing::{Tracked, quic_server, settled};

fn nowhere_at(port: u16, tracked: &Tracked) -> Nowhere {
    let opts = NowhereOpts {
        server: "127.0.0.1".to_string(),
        port,
        password: "0123456789abcdef0123456789abcdef".to_string(),
        morph: false,
        skip_cert_verify: true,
        ..NowhereOpts::default()
    };
    let def = ProxyDef {
        name: "nowhere".to_string(),
        common: Default::default(),
        kind: ProxyKind::Nowhere(Box::new(opts.clone())),
        smux: None,
        ignored: Vec::new(),
    };
    let mut shared = build_shared(&def, &opts, &tracked.ctx()).unwrap();
    shared.timeout = Duration::from_millis(250);
    let shared = Arc::new(shared);
    let stop = CancellationToken::new();
    Nowhere {
        info: shared
            .egress
            .info(OutboundKind::Nowhere, &opts.server, port, true),
        shared,
        quic: tokio::sync::Mutex::new(Weak::new()),
        ember: None,
        stop,
    }
}

#[tokio::test]
async fn a_blocked_reused_flow_setup_does_not_hold_the_cached_connection_lock() {
    let (server, port) = quic_server(b"nw3", |socket| socket);
    let (entered, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    let peer_entered = entered.clone();
    let peer_release = release.clone();
    let peer = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let mut held = None;
        for index in 0..3 {
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            if index == 0 {
                let mut auth = [0; protocol::AUTH_FRAME_LEN];
                recv.read_exact(&mut auth).await.unwrap();
                assert!(auth.iter().any(|byte| *byte != 0));
            }
            let mut kind = [0];
            recv.read_exact(&mut kind).await.unwrap();
            assert_eq!(kind[0], FlowKind::Tcp as u8);
            let target = read_target(&mut recv).await.unwrap();
            assert_eq!(target, Target::domain("example.com", 443).unwrap());
            if index == 1 {
                peer_entered.notify_one();
                let peer_release = peer_release.clone();
                held = Some(tokio::spawn(async move {
                    peer_release.notified().await;
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    send.write_all(&[SetupResult::Ready as u8]).await.unwrap();
                    send.finish().unwrap();
                }));
                continue;
            }
            send.write_all(&[SetupResult::Ready as u8]).await.unwrap();
            send.finish().unwrap();
        }
        if let Some(held) = held {
            held.await.unwrap();
        }
    });

    let tracked = Tracked::new();
    let nowhere = nowhere_at(port, &tracked);
    let env = crate::testing::test_env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let target = target_of(&Address::new("example.com", 443)).unwrap();

    let prime = nowhere
        .open_quic(&cx, FlowRequest::Tcp(&target))
        .await
        .unwrap();
    let (blocked, concurrent) = {
        let blocked_setup = nowhere.open_quic(&cx, FlowRequest::Tcp(&target));
        tokio::pin!(blocked_setup);
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                _ = &mut blocked_setup => {
                    panic!("the blocked flow completed before its setup was released")
                }
                _ = entered.notified() => {}
            }
        })
        .await
        .unwrap();
        let concurrent = tokio::time::timeout(
            Duration::from_secs(2),
            nowhere.open_quic(&cx, FlowRequest::Tcp(&target)),
        )
        .await
        .expect("the concurrent flow waited for the cached connection mutex");
        release.notify_one();
        let blocked = blocked_setup.as_mut().await;
        (blocked, concurrent)
    };
    let concurrent = concurrent.unwrap();
    let blocked = blocked.unwrap();
    assert!(Arc::ptr_eq(&prime.live, &blocked.live));
    assert!(Arc::ptr_eq(&prime.live, &concurrent.live));
    drop(prime);
    drop(blocked);
    drop(concurrent);
    settled(peer).await;
    drop(nowhere);
    tracked.stop();
    assert!(tracked.ended_within(Duration::from_secs(5)).await);
}

#[tokio::test]
async fn a_setup_failure_after_the_request_does_not_retry() {
    let (server, port) = quic_server(b"nw3", |socket| socket);
    let peer = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        for first in [true, false] {
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            if first {
                let mut auth = [0; protocol::AUTH_FRAME_LEN];
                recv.read_exact(&mut auth).await.unwrap();
            }
            let mut kind = [0];
            recv.read_exact(&mut kind).await.unwrap();
            assert_eq!(kind[0], FlowKind::Tcp as u8);
            assert_eq!(
                read_target(&mut recv).await.unwrap(),
                Target::domain("example.com", 443).unwrap()
            );
            if first {
                send.write_all(&[SetupResult::Ready as u8]).await.unwrap();
                send.finish().unwrap();
            }
        }
        conn.close(0u32.into(), b"stale");
        tokio::time::timeout(Duration::from_millis(500), server.accept())
            .await
            .expect_err("the client retried after sending the flow request");
    });

    let tracked = Tracked::new();
    let nowhere = nowhere_at(port, &tracked);
    let env = crate::testing::test_env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let target = target_of(&Address::new("example.com", 443)).unwrap();
    let prime = nowhere
        .open_quic(&cx, FlowRequest::Tcp(&target))
        .await
        .unwrap();
    let error = match nowhere.open_quic(&cx, FlowRequest::Tcp(&target)).await {
        Ok(_) => panic!("the flow unexpectedly succeeded after the peer closed setup"),
        Err(error) => error,
    };
    assert_ne!(error.kind(), io::ErrorKind::TimedOut);
    drop(prime);
    settled(peer).await;
    drop(nowhere);
    tracked.stop();
    assert!(tracked.ended_within(Duration::from_secs(5)).await);
}

#[tokio::test]
async fn a_pending_first_flow_does_not_block_reuse_through_the_outbound() {
    let (server, port) = quic_server(b"nw3", |socket| socket);
    let (finish_tx, finish_rx) = tokio::sync::oneshot::channel();
    let (first_release_tx, first_release_rx) = tokio::sync::oneshot::channel();
    let (entered, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    let peer_entered = entered.clone();
    let peer_release = release.clone();
    let peer = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let (mut first_send, mut first_recv) = conn.accept_bi().await.unwrap();
        let mut auth = [0; protocol::AUTH_FRAME_LEN];
        first_recv.read_exact(&mut auth).await.unwrap();
        let mut kind = [0];
        first_recv.read_exact(&mut kind).await.unwrap();
        assert_eq!(kind[0], FlowKind::Tcp as u8);
        assert_eq!(
            read_target(&mut first_recv).await.unwrap(),
            Target::domain("example.com", 443).unwrap()
        );
        peer_entered.notify_one();
        peer_release.notified().await;
        let (mut second_send, mut second_recv) = conn.accept_bi().await.unwrap();
        let mut kind = [0];
        second_recv.read_exact(&mut kind).await.unwrap();
        assert_eq!(kind[0], FlowKind::Tcp as u8);
        assert_eq!(
            read_target(&mut second_recv).await.unwrap(),
            Target::domain("example.com", 443).unwrap()
        );
        second_send
            .write_all(&[SetupResult::Ready as u8])
            .await
            .unwrap();
        second_send.finish().unwrap();
        first_release_rx.await.unwrap();
        first_send
            .write_all(&[SetupResult::Ready as u8])
            .await
            .unwrap();
        first_send.finish().unwrap();
        finish_rx.await.unwrap();
    });

    let tracked = Tracked::new();
    let nowhere = Arc::new(nowhere_at(port, &tracked));
    let env = crate::testing::test_env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let target = target_of(&Address::new("example.com", 443)).unwrap();
    let first_nowhere = nowhere.clone();
    let first_target = target.clone();
    let first = tokio::spawn(async move {
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        first_nowhere
            .open_quic(&cx, FlowRequest::Tcp(&first_target))
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .unwrap();
    release.notify_one();
    let second = tokio::time::timeout(
        Duration::from_secs(2),
        nowhere.open_quic(&cx, FlowRequest::Tcp(&target)),
    )
    .await
    .expect("the second flow waited for the first setup result")
    .unwrap();
    first_release_tx.send(()).unwrap();
    let first = settled(first).await.unwrap();
    assert!(Arc::ptr_eq(&first.live, &second.live));
    finish_tx.send(()).unwrap();
    drop(first);
    drop(second);
    settled(peer).await;
    drop(nowhere);
    tracked.stop();
    assert!(tracked.ended_within(Duration::from_secs(5)).await);
}
