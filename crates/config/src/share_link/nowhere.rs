use std::collections::{BTreeMap, HashMap};

use serde_json::{Value, json};

use super::decode::{insert_text, into_map, text, truthy};
use super::encode::Fields;
use super::urlx::{Link, bracketed, unique_name};
use crate::Map;

const NW2_KEYS: &[&str] = &["up", "down", "mux", "pool", "ech", "fp"];
const NW3_KEYS: &[&str] = &["net", "cipher", "grade", "udp"];
const QUERY_KEYS: &[&str] = &[
    "net", "morph", "grade", "cipher", "udp", "sni", "pin", "insecure", "alpn",
];

pub(super) fn decode_nowhere(line: &str, names: &mut HashMap<String, u32>, out: &mut Vec<Map>) {
    let Some(link) = Link::parse(line) else {
        return;
    };
    if link.host.is_empty() || link.password.is_some() || link.user.is_none() {
        return;
    }
    let raw_query = raw_query(line);
    let nw2 = has_key(raw_query, NW2_KEYS);
    let nw3 = has_key(raw_query, NW3_KEYS);
    let alpns = link.all("alpn");
    if !alpns.is_empty()
        && (alpns.len() != 1
            || !alpns
                .first()
                .is_some_and(|alpn| matches!(*alpn, "nw2" | "nw3")))
    {
        return;
    }
    let alpn = alpns.first().copied().unwrap_or_default();
    if (nw2 || alpn == "nw2") && (nw3 || alpn == "nw3") {
        return;
    }
    if nw2 || alpn == "nw2" {
        return;
    }
    let Some(query) = parse_query(raw_query) else {
        return;
    };
    let key = link.username();
    if key.len() != 32
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return;
    }
    let Some(mut map) = nw3_map(&link, key, &query, alpn == "nw3", names) else {
        return;
    };
    if !apply_options(&mut map, &query) {
        return;
    }
    out.push(map);
}

fn nw3_map(
    link: &Link,
    key: &str,
    query: &BTreeMap<String, String>,
    alpn: bool,
    names: &mut HashMap<String, u32>,
) -> Option<Map> {
    let net = match query.get("net").map(String::as_str) {
        None => "tcp",
        Some("tcp") => "tcp",
        Some("udp") => "udp",
        Some(_) => return None,
    };
    let port = if link.port.is_empty() {
        "443".to_string()
    } else {
        link.port.clone()
    };
    let mut map = into_map(json!({
        "name": unique_name(names, &link.fragment),
        "type": "nowhere",
        "server": link.host,
        "port": port,
        "password": key,
        "udp": true,
        "net": net,
    }));
    if alpn {
        map.insert("alpn".into(), json!(["nw3"]));
    }
    Some(map)
}

fn apply_options(map: &mut Map, query: &BTreeMap<String, String>) -> bool {
    if let Some(morph) = query.get("morph") {
        match morph.as_str() {
            "0" => map.insert("morph".into(), Value::Bool(false)),
            "1" => map.insert("morph".into(), Value::Bool(true)),
            _ => return false,
        };
    }
    if let Some(grade) = query.get("grade") {
        match grade.as_str() {
            "core" | "full" => map.insert("grade".into(), text(grade)),
            _ => return false,
        };
    }
    if let Some(cipher) = query.get("cipher") {
        match cipher.as_str() {
            "aes" | "chacha" => map.insert("cipher".into(), text(cipher)),
            _ => return false,
        };
    }
    if let Some(udp) = query.get("udp") {
        match udp.as_str() {
            "socket" | "target" => map.insert("udp-mode".into(), text(udp)),
            _ => return false,
        };
    }
    insert_text(
        map,
        "sni",
        query
            .get("sni")
            .filter(|sni| *sni != "none")
            .map(String::as_str)
            .unwrap_or_default(),
    );
    if let Some(pin) = query
        .get("pin")
        .filter(|pin| !pin.is_empty() && *pin != "none")
    {
        if pin.len() != 64
            || !pin
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return false;
        }
        map.insert("pin".into(), text(pin));
    }
    if truthy(
        query
            .get("insecure")
            .map(String::as_str)
            .unwrap_or_default(),
    ) {
        map.insert("skip-cert-verify".into(), Value::Bool(true));
    }
    true
}

fn raw_query(line: &str) -> &str {
    let line = line.split_once('#').map_or(line, |(before, _)| before);
    line.split_once('?').map_or("", |(_, query)| query)
}

fn has_key(query: &str, keys: &[&str]) -> bool {
    query.split('&').any(|pair| {
        let (key, _) = pair.split_once('=').unwrap_or((pair, ""));
        keys.contains(&key)
    })
}

fn parse_query(query: &str) -> Option<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, raw) = pair.split_once('=').unwrap_or((pair, ""));
        if !QUERY_KEYS.contains(&key) || values.contains_key(key) {
            continue;
        }
        values.insert(key.to_string(), decode_component(raw)?);
    }
    Some(values)
}

fn decode_component(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let hex = bytes.get(at + 1..at + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let text = std::str::from_utf8(hex).ok()?;
            decoded.push(u8::from_str_radix(text, 16).ok()?);
            at += 3;
        } else {
            decoded.push(byte);
            at += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

pub(super) fn encode_nowhere(f: Fields<'_>) -> String {
    for key in NW2_KEYS {
        if !f.str(key).is_empty() {
            return String::new();
        }
    }
    let password = f.str("password");
    if password.len() != 32
        || !password
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return String::new();
    }
    let net = match f.str("net").as_str() {
        "" | "tcp" => "tcp",
        "udp" => "udp",
        _ => return String::new(),
    };
    let morph = f.0.and_then(|map| map.get("morph")).is_none_or(|value| {
        matches!(value, Value::Bool(true))
            || value
                .as_str()
                .is_some_and(|text| matches!(text, "1" | "true" | "t"))
    });
    let mut query = BTreeMap::new();
    query.insert("net".to_string(), net.to_string());
    query.insert("morph".to_string(), u8::from(morph).to_string());
    if morph {
        let cipher = match f.str("cipher").as_str() {
            "" | "aes" => "aes",
            "chacha" => "chacha",
            _ => return String::new(),
        };
        let grade = match f.str("grade").as_str() {
            "" | "core" => "core",
            "full" => "full",
            _ => return String::new(),
        };
        query.insert("cipher".to_string(), cipher.to_string());
        query.insert("grade".to_string(), grade.to_string());
    }
    match f.str("udp-mode").as_str() {
        "" | "socket" => {}
        "target" => {
            query.insert("udp".to_string(), "target".to_string());
        }
        _ => return String::new(),
    };
    for (key, query_key) in [("sni", "sni"), ("pin", "pin")] {
        let value = f.str(key);
        if !value.is_empty() && value != "none" {
            if key == "pin"
                && (value.len() != 64
                    || !value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
            {
                return String::new();
            }
            query.insert(query_key.to_string(), value);
        }
    }
    if f.flag("skip-cert-verify") {
        query.insert("insecure".to_string(), "1".to_string());
    }
    let query = query
        .iter()
        .map(|(key, value)| {
            format!(
                "{key}={}",
                super::urlx::escape(value, super::urlx::EscapeMode::Query)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    let host = bracketed(&f.str("server"));
    format!(
        "nowhere://{}@{host}:{port}?{query}{fragment}",
        super::urlx::user_text(&password, None),
        port = f.str("port"),
        fragment = fragment(&f.str("name")),
    )
}

fn fragment(name: &str) -> String {
    if name.is_empty() {
        String::new()
    } else {
        format!(
            "#{}",
            super::urlx::escape(name, super::urlx::EscapeMode::Fragment)
        )
    }
}
