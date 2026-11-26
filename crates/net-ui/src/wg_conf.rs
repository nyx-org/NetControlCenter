//! Parser for pasted WireGuard `.conf` files.

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WgConf {
    pub private_key: String,
    pub address: String,
    pub mtu: Option<u16>,
    pub dns: String,
    pub peer_public_key: String,
    pub preshared_key: String,
    pub endpoint: String,
    pub allowed_ips: String,
    pub keepalive: Option<u16>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Interface,
    Peer,
}

/// Parse a WireGuard configuration. Only the first `[Peer]` is used.
pub fn parse(text: &str) -> Result<WgConf, String> {
    let mut c = WgConf::default();
    let mut sec = Section::None;
    let mut peers = 0;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            sec = match line.to_ascii_lowercase().as_str() {
                "[interface]" => Section::Interface,
                "[peer]" => {
                    peers += 1;
                    Section::Peer
                }
                other => return Err(format!("line {}: unknown section {other}", i + 1)),
            };
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("line {}: expected key = value", i + 1));
        };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_owned());
        match (sec, k.as_str()) {
            (Section::Interface, "privatekey") => c.private_key = v,
            (Section::Interface, "address") => c.address = v,
            (Section::Interface, "dns") => c.dns = v,
            (Section::Interface, "mtu") => c.mtu = Some(v.parse().map_err(|_| format!("line {}: bad MTU", i + 1))?),
            (Section::Peer, _) if peers > 1 => {}
            (Section::Peer, "publickey") => c.peer_public_key = v,
            (Section::Peer, "presharedkey") => c.preshared_key = v,
            (Section::Peer, "endpoint") => c.endpoint = v,
            (Section::Peer, "allowedips") => c.allowed_ips = v,
            (Section::Peer, "persistentkeepalive") => {
                c.keepalive = Some(v.parse().map_err(|_| format!("line {}: bad PersistentKeepalive", i + 1))?)
            }
            _ => {}
        }
    }
    if c.private_key.is_empty() {
        return Err("missing [Interface] PrivateKey".into());
    }
    if c.peer_public_key.is_empty() {
        return Err("missing [Peer] PublicKey".into());
    }
    if c.endpoint.is_empty() {
        return Err("missing [Peer] Endpoint".into());
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "[Interface]\nPrivateKey = AAAA # secret\nAddress = 10.8.0.2/32\nDNS = 1.1.1.1\nMTU = 1380\n\n[Peer]\nPublicKey = BBBB\nPresharedKey = CCCC\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n[Peer]\nPublicKey = IGNORED\nEndpoint = other:1\n";

    #[test]
    fn parses_full_conf() {
        let c = parse(SAMPLE).unwrap();
        assert_eq!(c.private_key, "AAAA");
        assert_eq!(c.address, "10.8.0.2/32");
        assert_eq!(c.mtu, Some(1380));
        assert_eq!(c.peer_public_key, "BBBB");
        assert_eq!(c.preshared_key, "CCCC");
        assert_eq!(c.endpoint, "vpn.example.com:51820");
        assert_eq!(c.allowed_ips, "0.0.0.0/0, ::/0");
        assert_eq!(c.keepalive, Some(25));
    }

    #[test]
    fn reports_errors() {
        assert!(parse("[Interface]\nAddress=1.1.1.1/32").is_err());
        assert!(parse("garbage").is_err());
        assert!(parse("[Foo]\n").is_err());
        assert!(parse("[Interface]\nPrivateKey=a\nMTU=x").is_err());
    }
}
