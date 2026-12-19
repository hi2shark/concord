use super::*;

const NW2_OPTIONS: &[&str] = &[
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
    "certificate",
    "private-key",
];

pub(super) fn parse(f: &mut Fields<'_>) -> R<NowhereOpts> {
    if f.has("smux") {
        return quarantine("option 'smux' is not supported on nowhere");
    }
    let alpn = f.strings("alpn")?;
    if alpn.as_slice() == ["nw2"] {
        return quarantine("alpn selects the Nowhere 2 stack; omit alpn or set it to nw3");
    }
    if !alpn.is_empty() && alpn.as_slice() != ["nw3"] {
        return Err(ConfigError::new("alpn must be nw3 or nw2").into());
    }
    for key in NW2_OPTIONS {
        if f.has(key) {
            return quarantine(format!(
                "option '{key}' is a Nowhere 2 option and is not supported"
            ));
        }
    }
    let (server, port) = server_port(f)?;
    if port == 0 {
        return Err(ConfigError::new("nowhere port must be between 1 and 65535").into());
    }
    let password = f.req_string("password")?;
    validate_key(&password)?;
    let net = match f.string("net")?.as_str() {
        "" | "tcp" => NowhereNet::Tcp,
        "udp" => NowhereNet::Udp,
        _ => return Err(ConfigError::new("net must be tcp or udp").into()),
    };
    let cipher = match f.string("cipher")?.as_str() {
        "" | "aes" => NowhereMorphCipher::Aes,
        "chacha" => NowhereMorphCipher::Chacha,
        _ => return Err(ConfigError::new("cipher must be aes or chacha").into()),
    };
    let grade = match f.string("grade")?.as_str() {
        "" | "core" => NowhereMorphGrade::Core,
        "full" => NowhereMorphGrade::Full,
        _ => return Err(ConfigError::new("grade must be core or full").into()),
    };
    let udp_mode = match f.string("udp-mode")?.as_str() {
        "" | "socket" => NowhereUdpMode::Socket,
        "target" => NowhereUdpMode::Target,
        _ => return Err(ConfigError::new("udp-mode must be socket or target").into()),
    };
    let congestion_controller = f.string("congestion-controller")?;
    if !matches!(
        congestion_controller.as_str(),
        "" | "bbr" | "cubic" | "reno"
    ) {
        return Err(
            ConfigError::new("'congestion-controller': unknown congestion controller").into(),
        );
    }
    let pin = validate_pin(&f.string("pin")?)?;
    let sni = f.string("sni")?;
    let sni = if sni == "none" { String::new() } else { sni };
    Ok(NowhereOpts {
        server,
        port,
        password,
        net,
        morph: f.opt_bool("morph")?.unwrap_or(true),
        cipher,
        grade,
        udp_mode,
        sni,
        pin,
        skip_cert_verify: f.boolean("skip-cert-verify")?,
        congestion_controller,
        cwnd: f.u32("cwnd")?,
    })
}

pub(crate) fn validate_key(password: &str) -> Result<()> {
    if password.len() != 32
        || !password
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ConfigError::new(
            "password must be exactly 32 lowercase hexadecimal characters",
        ));
    }
    Ok(())
}

pub(crate) fn validate_pin(pin: &str) -> Result<String> {
    if matches!(pin, "" | "none") {
        return Ok(String::new());
    }
    if pin.len() != 64
        || !pin
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ConfigError::new(
            "pin must be exactly 64 lowercase hexadecimal characters",
        ));
    }
    Ok(pin.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use serde_json::{Value, json};

    use super::*;
    use crate::proxy::{Capabilities, ProxyParse};

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    fn parse(value: Value) -> std::result::Result<ProxyParse, ConfigError> {
        parse_proxy(value.as_object().unwrap(), &Capabilities::full())
    }

    fn opts(value: Value) -> NowhereOpts {
        let Ok(ProxyParse::Ok(def)) = parse(value) else {
            panic!("nowhere was not parsed");
        };
        let ProxyKind::Nowhere(opts) = def.kind else {
            panic!("wrong proxy kind");
        };
        *opts
    }

    fn base() -> Value {
        json!({"name":"nw", "type":"nowhere", "server":"portal.example", "port":443,
            "password":KEY})
    }

    #[test]
    fn defaults_match_nw3() {
        let opts = opts(base());
        assert_eq!(opts.net, NowhereNet::Tcp);
        assert!(opts.morph);
        assert_eq!(opts.cipher, NowhereMorphCipher::Aes);
        assert_eq!(opts.grade, NowhereMorphGrade::Core);
        assert_eq!(opts.udp_mode, NowhereUdpMode::Socket);
        assert_eq!(opts.cwnd, 0);
        assert!(opts.pin.is_empty());
    }

    #[test]
    fn reads_every_nw3_option() {
        let mut value = base();
        value["net"] = json!("udp");
        value["morph"] = json!(false);
        value["cipher"] = json!("chacha");
        value["grade"] = json!("full");
        value["udp-mode"] = json!("target");
        value["sni"] = json!("portal.example");
        value["pin"] = json!("ab".repeat(32));
        value["skip-cert-verify"] = json!(true);
        value["congestion-controller"] = json!("cubic");
        value["cwnd"] = json!(16);
        value["alpn"] = json!(["nw3"]);
        value["tfo"] = json!(true);
        let opts = opts(value);
        assert_eq!(opts.net, NowhereNet::Udp);
        assert!(!opts.morph);
        assert_eq!(opts.cipher, NowhereMorphCipher::Chacha);
        assert_eq!(opts.grade, NowhereMorphGrade::Full);
        assert_eq!(opts.udp_mode, NowhereUdpMode::Target);
        assert_eq!(opts.pin, "ab".repeat(32));
        assert!(opts.skip_cert_verify);
        assert_eq!(opts.congestion_controller, "cubic");
        assert_eq!(opts.cwnd, 16);
    }

    #[test]
    fn nw2_options_quarantine_the_node() {
        for key in NW2_OPTIONS {
            let mut value = base();
            value[key] = json!("nw2");
            assert!(
                matches!(parse(value), Ok(ProxyParse::Quarantined { .. })),
                "{key}"
            );
        }
        let mut value = base();
        value["alpn"] = json!(["nw2"]);
        assert!(matches!(parse(value), Ok(ProxyParse::Quarantined { .. })));
        let mut value = base();
        value["smux"] = json!({"enabled":true});
        assert!(matches!(parse(value), Ok(ProxyParse::Quarantined { .. })));
    }

    #[test]
    fn illegal_nw3_fields_are_config_errors() {
        for (key, value) in [
            ("password", json!("ABC0123456789abcdef0123456789abcdef")),
            ("password", json!("01")),
            ("net", json!("both")),
            ("cipher", json!("AES")),
            ("grade", json!("FULL")),
            ("udp-mode", json!("flow")),
            ("pin", json!("AB".repeat(32))),
            ("congestion-controller", json!("vegas")),
            ("port", json!(0)),
        ] {
            let mut node = base();
            node[key] = value;
            assert!(parse(node).is_err(), "{key}");
        }
        for alpn in [json!(["h2"]), json!(["nw3", "h2"]), json!([""])] {
            let mut node = base();
            node["alpn"] = alpn.clone();
            assert!(parse(node).is_err(), "{alpn}");
        }
    }

    #[test]
    fn pin_none_is_the_omitted_value() {
        let mut value = base();
        value["pin"] = json!("none");
        assert!(opts(value).pin.is_empty());
    }

    #[test]
    fn sni_none_is_the_omitted_value() {
        let mut value = base();
        value["sni"] = json!("none");
        assert!(opts(value).sni.is_empty());
    }

    #[test]
    fn tier_zero_capabilities_quarantine_nowhere() {
        let Ok(ProxyParse::Quarantined { .. }) =
            parse_proxy(base().as_object().unwrap(), &Capabilities::tier0())
        else {
            panic!("tier0 accepted nowhere");
        };
    }
}
