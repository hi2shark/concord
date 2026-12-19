use serde_json::{Value, json};

use super::{error, one, skipped};
use crate::listener::{Binds, ListenerKind, NowherePortalNet, NowhereServer};
use crate::proxy::{NowhereMorphCipher, NowhereMorphGrade, NowhereNet, NowhereUdpMode};

const KEY: &str = "0123456789abcdef0123456789abcdef";

fn portal(extra: Value) -> Value {
    let mut value = json!({"name":"portal", "type":"nowhere", "port":"7000-7001",
        "password":KEY});
    value
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    value
}

#[test]
fn portal_defaults_and_binds() {
    let def = one(portal(json!({})));
    assert_eq!(def.binds.addrs().len(), 2);
    let ListenerKind::Nowhere(server) = def.kind else {
        panic!("not a portal");
    };
    assert_eq!(server.net, NowherePortalNet::Tcp);
    assert!(server.morph && !server.egress);
    assert_eq!(server.cipher, NowhereMorphCipher::Aes);
    assert_eq!(server.grade, NowhereMorphGrade::Core);
    assert_eq!(server.udp_mode, NowhereUdpMode::Socket);
    assert!(server.certificate.is_empty() && server.private_key.is_empty());
}

#[test]
fn portal_reads_both_carriers_and_wire_options() {
    let def = one(portal(json!({"net":"both", "egress":true, "morph":false,
        "cipher":"chacha", "grade":"full", "udp-mode":"target",
        "congestion-controller":"bbr", "cwnd":8, "certificate":"cert", "private-key":"key",
        "alpn":["nw3"], "rule":"sub", "proxy":"exit"})));
    assert_eq!(def.binds.addrs().len(), 2);
    assert_eq!(def.rule.as_deref(), Some("sub"));
    assert_eq!(def.proxy.as_deref(), Some("exit"));
    let ListenerKind::Nowhere(server) = def.kind else {
        panic!("not a portal");
    };
    assert_eq!(server.net, NowherePortalNet::Both);
    assert!(server.egress && !server.morph);
    assert_eq!(server.cipher, NowhereMorphCipher::Chacha);
    assert_eq!(server.grade, NowhereMorphGrade::Full);
    assert_eq!(server.udp_mode, NowhereUdpMode::Target);
    assert_eq!(server.cwnd, 8);
    assert_eq!(
        (server.certificate.as_str(), server.private_key.as_str()),
        ("cert", "key")
    );
}

#[test]
fn portal_nw2_options_skip_the_listener() {
    for extra in [
        json!({"alpn":["nw2"]}),
        json!({"next":{"server":"next.example", "port":443}}),
        json!({"ech-key":"key"}),
        json!({"client-auth-type":"require-any"}),
        json!({"client-auth-cert":"ca"}),
        json!({"up":"udp"}),
        json!({"down":"tcp"}),
        json!({"mux":1}),
        json!({"pool":1}),
        json!({"prewarm-on-start":true}),
        json!({"max-concurrent-dials":1}),
        json!({"warm-backoff-initial":1}),
        json!({"warm-backoff-max":1}),
        json!({"dial4":"auto"}),
        json!({"dial6":"auto"}),
        json!({"fingerprint":"chrome"}),
        json!({"client-fingerprint":"chrome"}),
        json!({"ech-opts":{"enable":true}}),
        json!({"smux":{"enabled":true}}),
    ] {
        let message = skipped(portal(extra));
        assert!(message.contains("Nowhere 2") || message.contains("smux"));
    }
}

#[test]
fn portal_illegal_nw3_fields_refuse_the_profile() {
    for extra in [
        json!({"password":"invalid"}),
        json!({"net":"quic"}),
        json!({"cipher":"AES"}),
        json!({"grade":"FULL"}),
        json!({"udp-mode":"flow"}),
        json!({"alpn":["h2"]}),
        json!({"certificate":"cert"}),
        json!({"private-key":"key"}),
        json!({"congestion-controller":"vegas"}),
    ] {
        assert!(error(json!([portal(extra)])).contains("listener 0"));
    }
}

fn egress(extra: Value) -> Value {
    let mut value = json!({"name":"exit", "type":"nowhere-egress",
        "server":"portal.example", "server-port":443, "password":KEY});
    value
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    value
}

#[test]
fn egress_never_binds_and_defaults_to_quic() {
    let def = one(egress(json!({})));
    assert_eq!(def.binds, Binds::None);
    assert!(def.binds.addrs().is_empty());
    let ListenerKind::NowhereEgress(server) = def.kind else {
        panic!("not an egress");
    };
    assert_eq!(server.net, NowhereNet::Udp);
    assert_eq!(server.port, 443);
    assert!(server.morph);
    assert_eq!(server.cipher, NowhereMorphCipher::Aes);
    assert_eq!(server.grade, NowhereMorphGrade::Core);
    assert_eq!(server.udp_mode, NowhereUdpMode::Socket);
}

#[test]
fn egress_reads_client_options() {
    let def = one(egress(
        json!({"net":"tcp", "morph":false, "cipher":"chacha",
        "grade":"full", "udp-mode":"target", "sni":"portal.example",
        "pin":"ab".repeat(32), "skip-cert-verify":true, "congestion-controller":"reno",
        "cwnd":4, "routing-mark":123}),
    ));
    let ListenerKind::NowhereEgress(server) = def.kind else {
        panic!("not an egress");
    };
    assert_eq!(server.net, NowhereNet::Tcp);
    assert!(!server.morph);
    assert_eq!(server.cipher, NowhereMorphCipher::Chacha);
    assert_eq!(server.grade, NowhereMorphGrade::Full);
    assert_eq!(server.udp_mode, NowhereUdpMode::Target);
    assert_eq!(server.sni, "portal.example");
    assert_eq!(server.pin, "ab".repeat(32));
    assert!(server.skip_cert_verify);
    assert_eq!(server.congestion_controller, "reno");
    assert_eq!(server.cwnd, 4);
    assert_eq!(def.routing_mark, 123);
}

#[test]
fn egress_sni_none_is_the_omitted_value() {
    let def = one(egress(json!({"sni":"none"})));
    let ListenerKind::NowhereEgress(server) = def.kind else {
        panic!("not an egress");
    };
    assert!(server.sni.is_empty());
}

#[test]
fn egress_refuses_binding_or_invalid_nw3_options() {
    for extra in [
        json!({"net":"both"}),
        json!({"server-port":0}),
        json!({"pin":"AB".repeat(32)}),
        json!({"password":"invalid"}),
    ] {
        assert!(error(json!([egress(extra)])).contains("listener 0"));
    }
    assert!(skipped(egress(json!({"listen":"0.0.0.0"}))).contains("not used"));
    assert!(skipped(egress(json!({"port":443}))).contains("not used"));
}

#[test]
fn egress_skips_nw2_and_unsupported_options() {
    for key in [
        "up",
        "down",
        "mux",
        "pool",
        "prewarm-on-start",
        "max-concurrent-dials",
        "warm-backoff-initial",
        "warm-backoff-max",
        "dial4",
        "dial6",
        "fingerprint",
        "client-fingerprint",
        "ech-opts",
        "next",
        "ech-key",
        "client-auth-type",
        "client-auth-cert",
    ] {
        let message = skipped(egress(json!({key: "unsupported"})));
        assert!(message.contains("Nowhere 2"), "{key}: {message}");
    }
    assert!(skipped(egress(json!({"smux":{"enabled":true}}))).contains("smux"));
    for key in ["certificate", "private-key"] {
        assert!(skipped(egress(json!({key: "unused"}))).contains("not used"));
    }
}

#[test]
fn portal_type_is_registered() {
    assert!(crate::listener::LISTENER_TYPES.contains(&"nowhere"));
    assert!(crate::listener::LISTENER_TYPES.contains(&"nowhere-egress"));
    let _: NowhereServer = Default::default();
}
