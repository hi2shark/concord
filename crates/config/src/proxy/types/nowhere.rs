#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NowhereNet {
    #[default]
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NowhereMorphCipher {
    #[default]
    Aes,
    Chacha,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NowhereMorphGrade {
    #[default]
    Core,
    Full,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NowhereUdpMode {
    #[default]
    Socket,
    Target,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NowhereOpts {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub net: NowhereNet,
    pub morph: bool,
    pub cipher: NowhereMorphCipher,
    pub grade: NowhereMorphGrade,
    pub udp_mode: NowhereUdpMode,
    pub sni: String,
    pub pin: String,
    pub skip_cert_verify: bool,
    pub congestion_controller: String,
    pub cwnd: u32,
}

impl Default for NowhereOpts {
    fn default() -> Self {
        Self {
            server: String::new(),
            port: 0,
            password: String::new(),
            net: NowhereNet::default(),
            morph: true,
            cipher: NowhereMorphCipher::default(),
            grade: NowhereMorphGrade::default(),
            udp_mode: NowhereUdpMode::default(),
            sni: String::new(),
            pin: String::new(),
            skip_cert_verify: false,
            congestion_controller: String::new(),
            cwnd: 0,
        }
    }
}
