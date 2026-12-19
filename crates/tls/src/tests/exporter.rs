use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use concord_common::{BoxStream, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

use super::support::{Ca, Leaf, key_pem_of, pem_of};
use crate::server::{Certs, ClientAuth, ServerOptions, TlsServer};
use crate::{TlsConn, TlsConnector, TlsOptions, TrustStore};

fn server(leaf: &Leaf, alpn: &[u8]) -> TlsServer {
    let certs = Certs::new(
        pem_of(leaf.leaf_der()).as_bytes(),
        key_pem_of(&leaf.key_der).as_bytes(),
    )
    .unwrap();
    TlsServer::tls13_only(&ServerOptions {
        certs: Arc::new(certs),
        client_auth: ClientAuth::None,
        client_ca_pem: None,
        alpn: vec![alpn.to_vec()],
    })
    .unwrap()
}

fn options(leaf: &Leaf, alpn: &str) -> TlsOptions {
    let fingerprint = hex::encode(digest(&SHA256, leaf.leaf_der().as_ref()).as_ref());
    TlsOptions {
        server_name: Some("node.test".into()),
        alpn: vec![alpn.into()],
        fingerprint: Some(fingerprint),
        leaf_pin_only: true,
        ..TlsOptions::default()
    }
}

fn pair() -> (BoxStream, BoxStream) {
    let (client, server) = duplex(1 << 20);
    (Box::new(client), Box::new(server))
}

#[tokio::test]
async fn exporters_match_and_the_record_connection_still_splits() {
    let ca = Ca::new();
    let leaf = ca.leaf(&["node.test"]);
    let server = server(&leaf, b"nw3");
    let connector =
        TlsConnector::tls13_only(options(&leaf, "nw3"), TrustStore::new(b"", Vec::new())).unwrap();
    let (client_io, server_io) = pair();
    let (client, server) = tokio::join!(
        connector.connect_with_exporter(client_io, "node.test"),
        server.accept_with_exporter(server_io)
    );
    let (client, client_exporter) = client.unwrap();
    let (server, server_exporter) = server.unwrap();
    assert_eq!(client_exporter, server_exporter);
    assert_eq!(client_exporter.len(), 32);
    assert!(client.is_tls13());
    assert!(server.is_tls13());
    assert_eq!(client.negotiated_alpn(), Some(&b"nw3"[..]));
    assert_eq!(server.negotiated_alpn(), Some(&b"nw3"[..]));
    assert!(matches!(client, TlsConn::Record(_)));
    assert!(matches!(server, TlsConn::Record(_)));

    let (mut client_read, mut client_write) = Box::new(client).into_split();
    let (mut server_read, mut server_write) = Box::new(server).into_split();
    let mut request = [0; 7];
    let mut response = [0; 8];
    let (sent, received, replied, returned) = tokio::join!(
        client_write.write_all(b"request"),
        server_read.read_exact(&mut request),
        server_write.write_all(b"response"),
        client_read.read_exact(&mut response)
    );
    sent.unwrap();
    received.unwrap();
    replied.unwrap();
    returned.unwrap();
    assert_eq!(&request, b"request");
    assert_eq!(&response, b"response");
}

#[tokio::test]
async fn tls13_only_rejects_a_tls12_client() {
    let ca = Ca::new();
    let leaf = ca.leaf(&["node.test"]);
    let server = server(&leaf, b"nw3");
    let connector = TlsConnector::tls12_only(
        TlsOptions {
            server_name: Some("node.test".into()),
            alpn: vec!["nw3".into()],
            skip_cert_verify: true,
            ..TlsOptions::default()
        },
        TrustStore::new(b"", Vec::new()),
    )
    .unwrap();
    let (client_io, server_io) = pair();
    let (client, server) = tokio::join!(
        connector.connect(client_io, "node.test"),
        server.accept_with_exporter(server_io)
    );
    assert!(client.is_err());
    assert!(server.is_err());
}

#[tokio::test]
async fn the_exporter_requires_negotiated_nw3_alpn() {
    let ca = Ca::new();
    let leaf = ca.leaf(&["node.test"]);
    let server = server(&leaf, b"nw3");
    let connector =
        TlsConnector::tls13_only(options(&leaf, "h2"), TrustStore::new(b"", Vec::new())).unwrap();
    let (client_io, server_io) = pair();
    let (client, server) = tokio::join!(
        connector.connect_with_exporter(client_io, "node.test"),
        server.accept_with_exporter(server_io)
    );
    assert!(client.is_err());
    assert!(server.is_err());
}

#[test]
fn tls13_only_disables_server_tickets() {
    let ca = Ca::new();
    let leaf = ca.leaf(&["node.test"]);
    let certs = Certs::new(
        pem_of(leaf.leaf_der()).as_bytes(),
        key_pem_of(&leaf.key_der).as_bytes(),
    )
    .unwrap();
    let config = TlsServer::quic_tls13_only(&ServerOptions {
        certs: Arc::new(certs),
        client_auth: ClientAuth::None,
        client_ca_pem: None,
        alpn: vec![b"nw3".to_vec()],
    })
    .unwrap();
    assert_eq!(config.send_tls13_tickets, 0);
    assert_eq!(config.max_tls13_tickets, 0);
}
