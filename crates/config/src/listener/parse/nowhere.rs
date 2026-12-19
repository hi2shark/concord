use super::*;
use crate::proxy::{NowhereMorphCipher, NowhereMorphGrade, NowhereNet, NowhereUdpMode};

const NW2_LISTENER_OPTIONS: &[&str] = &[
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
];

pub(super) fn portal(f: &mut Fields<'_>) -> R<ListenerKind> {
    let alpn = f.strings("alpn")?;
    if alpn.as_slice() == ["nw2"] {
        return skip("alpn selects the Nowhere 2 stack; omit alpn or set it to nw3");
    }
    if !alpn.is_empty() && alpn.as_slice() != ["nw3"] {
        return Err(ConfigError::new("alpn must be nw3 or nw2").into());
    }
    reject_nw2_options(f)?;
    let password = f.req_string("password")?;
    crate::proxy::validate_nowhere_key(&password)?;
    let certificate = f.string("certificate")?;
    let private_key = f.string("private-key")?;
    if certificate.is_empty() != private_key.is_empty() {
        return Err(ConfigError::new("certificate and private-key must be set together").into());
    }
    let net = match f.string("net")?.as_str() {
        "" | "tcp" => NowherePortalNet::Tcp,
        "udp" => NowherePortalNet::Udp,
        "both" => NowherePortalNet::Both,
        _ => return Err(ConfigError::new("net must be tcp, udp or both").into()),
    };
    let (cipher, grade, udp_mode, congestion_controller, morph, cwnd) = wire_options(f)?;
    Ok(ListenerKind::Nowhere(NowhereServer {
        password,
        certificate,
        private_key,
        net,
        egress: f.boolean("egress")?,
        morph,
        cipher,
        grade,
        udp_mode,
        congestion_controller,
        cwnd,
    }))
}

pub(super) fn egress(f: &mut Fields<'_>) -> R<(ListenerKind, Binds)> {
    reject_nw2_options(f)?;
    for key in ["listen", "port", "certificate", "private-key", "alpn"] {
        if f.has(key) {
            return skip(format!("option '{key}' is not used by nowhere-egress"));
        }
    }
    let server = f.req_string("server")?;
    if server.is_empty() {
        return Err(ConfigError::new("nowhere-egress requires server").into());
    }
    let port = f.req_u16("server-port")?;
    if port == 0 {
        return Err(ConfigError::new("nowhere-egress requires a nonzero server-port").into());
    }
    let password = f.req_string("password")?;
    crate::proxy::validate_nowhere_key(&password)?;
    let net = match f.string("net")?.as_str() {
        "" | "udp" => NowhereNet::Udp,
        "tcp" => NowhereNet::Tcp,
        _ => return Err(ConfigError::new("net must be tcp or udp").into()),
    };
    let pin = crate::proxy::validate_nowhere_pin(&f.string("pin")?)?;
    let sni = f.string("sni")?;
    let sni = if sni == "none" { String::new() } else { sni };
    let (cipher, grade, udp_mode, congestion_controller, morph, cwnd) = wire_options(f)?;
    Ok((
        ListenerKind::NowhereEgress(NowhereEgressServer {
            server,
            port,
            password,
            net,
            sni,
            pin,
            skip_cert_verify: f.boolean("skip-cert-verify")?,
            morph,
            cipher,
            grade,
            udp_mode,
            congestion_controller,
            cwnd,
        }),
        Binds::None,
    ))
}

fn reject_nw2_options(f: &mut Fields<'_>) -> R<()> {
    if f.has("smux") {
        return skip("option 'smux' is not supported on nowhere");
    }
    for key in NW2_LISTENER_OPTIONS {
        if f.has(key) {
            return skip(format!(
                "option '{key}' is a Nowhere 2 option and is not supported"
            ));
        }
    }
    Ok(())
}

fn wire_options(
    f: &mut Fields<'_>,
) -> R<(
    NowhereMorphCipher,
    NowhereMorphGrade,
    NowhereUdpMode,
    String,
    bool,
    u32,
)> {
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
    Ok((
        cipher,
        grade,
        udp_mode,
        congestion_controller,
        f.opt_bool("morph")?.unwrap_or(true),
        f.u32("cwnd")?,
    ))
}
