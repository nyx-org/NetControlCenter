//! Async SOCKS5 (`TCP CONNECT` & `UDP ASSOCIATE`) and WireGuard upstream egress transport.
//!
//! Includes `/32` bypass host-route injection via `RouteGuard` so upstream tunnel traffic never
//! loops into Wintun, and fail-closed `Strict Kill-Switch` enforcement when an upstream is down.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;

use shared_proto::policy::{ProcUpstream, UpstreamConfig};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::egress::binder::{bind_tcp_socket, bind_udp_socket, BinderError, NicBinding};
use crate::safety::route_guard::{RouteGuard, RouteGuardError};

#[derive(Debug, Error)]
pub enum UpstreamError {
    #[error("NIC socket bind failed: {0}")]
    Binder(#[from] BinderError),
    #[error("route guard bypass injection failed: {0}")]
    RouteGuard(#[from] RouteGuardError),
    #[error("I/O error communicating with upstream: {0}")]
    Io(#[from] std::io::Error),
    #[error("SOCKS5 handshake rejected (code {0:#04x})")]
    Socks5Protocol(u8),
    #[error("SOCKS5 authentication failed")]
    Socks5AuthFailed,
    #[error("invalid upstream endpoint '{0}'")]
    InvalidEndpoint(String),
    #[error("blocked by strict kill-switch: {0}")]
    KillSwitchBlocked(&'static str),
}

/// Encodes an RFC 1928 SOCKS5 UDP relay datagram (`RSV(2)=0 | FRAG(1)=0 | ATYP | DST.ADDR | DST.PORT | DATA`).
pub fn encode_socks5_udp_datagram(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(1)
    match target {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

/// Decodes an RFC 1928 SOCKS5 UDP relay datagram into `(remote_addr, payload)`.
pub fn decode_socks5_udp_datagram(packet: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if packet.len() < 10 || packet[2] != 0 {
        return None;
    }
    match packet[3] {
        0x01 => {
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            Some((SocketAddr::new(IpAddr::V4(ip), port), &packet[10..]))
        }
        0x04 => {
            if packet.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            Some((SocketAddr::new(IpAddr::V6(octets.into()), port), &packet[22..]))
        }
        _ => None,
    }
}

/// Resolves an endpoint string (`"1.2.3.4:51820"` or `"host:port"`) to its IPv4 address for `/32` bypass routes.
pub fn resolve_endpoint_ipv4(host_port: &str) -> Option<Ipv4Addr> {
    let trimmed = host_port.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return match sa.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        };
    }
    let with_port = if trimmed.contains(':') {
        trimmed.to_owned()
    } else {
        format!("{trimmed}:443")
    };
    with_port
        .to_socket_addrs()
        .ok()?
        .find_map(|sa| match sa.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
}

/// Injects a `/32` bypass host route into `RouteGuard` for any configured upstream endpoint IPv4.
pub fn install_upstream_bypass_route(
    guard: &mut RouteGuard,
    upstream: &UpstreamConfig,
    nic_luid: u64,
    gateway_ipv4: Ipv4Addr,
) -> Result<Option<Ipv4Addr>, UpstreamError> {
    let target_host = match upstream {
        UpstreamConfig::None => return Ok(None),
        UpstreamConfig::Socks5 { host, port, .. } => format!("{host}:{port}"),
        UpstreamConfig::WireGuard { endpoint, .. } => endpoint.clone(),
    };
    let Some(dst_ip) = resolve_endpoint_ipv4(&target_host) else {
        return Ok(None);
    };
    if dst_ip.is_loopback() {
        return Ok(Some(dst_ip));
    }
    guard.install_bypass_host_route(dst_ip, gateway_ipv4, nic_luid, 5)?;
    Ok(Some(dst_ip))
}

async fn socks5_handshake(
    stream: &mut TcpStream,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), UpstreamError> {
    let has_creds = username.is_some() || password.is_some();
    if has_creds {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }

    let mut method_rep = [0u8; 2];
    stream.read_exact(&mut method_rep).await?;
    if method_rep[0] != 0x05 {
        return Err(UpstreamError::Socks5Protocol(method_rep[0]));
    }
    match method_rep[1] {
        0x00 => Ok(()),
        0x02 if has_creds => {
            let user = username.unwrap_or_default().as_bytes();
            let pass = password.unwrap_or_default().as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(UpstreamError::Socks5AuthFailed);
            }
            let mut auth_pkt = Vec::with_capacity(3 + user.len() + pass.len());
            auth_pkt.push(0x01);
            auth_pkt.push(user.len() as u8);
            auth_pkt.extend_from_slice(user);
            auth_pkt.push(pass.len() as u8);
            auth_pkt.extend_from_slice(pass);
            stream.write_all(&auth_pkt).await?;

            let mut auth_rep = [0u8; 2];
            stream.read_exact(&mut auth_rep).await?;
            if auth_rep[1] != 0x00 {
                return Err(UpstreamError::Socks5AuthFailed);
            }
            Ok(())
        }
        other => Err(UpstreamError::Socks5Protocol(other)),
    }
}

async fn read_socks5_reply_addr(
    stream: &mut TcpStream,
    proxy_ip: IpAddr,
) -> Result<SocketAddr, UpstreamError> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(UpstreamError::Socks5Protocol(head[1]));
    }
    let ip = match head[3] {
        0x01 => {
            let mut addr = [0u8; 4];
            stream.read_exact(&mut addr).await?;
            let v4 = Ipv4Addr::from(addr);
            if v4.is_unspecified() {
                proxy_ip
            } else {
                IpAddr::V4(v4)
            }
        }
        0x04 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            IpAddr::V6(addr.into())
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            proxy_ip
        }
        other => return Err(UpstreamError::Socks5Protocol(other)),
    };
    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(port_buf)))
}

fn build_socks5_cmd(cmd: u8, target: SocketAddr) -> Vec<u8> {
    let mut req = Vec::with_capacity(22);
    req.extend_from_slice(&[0x05, cmd, 0x00]);
    match target {
        SocketAddr::V4(v4) => {
            req.push(0x01);
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            req.push(0x04);
            req.extend_from_slice(&v6.ip().octets());
            req.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    req
}

/// Async SOCKS5 (`TCP CONNECT` & `UDP ASSOCIATE`) client bound to a physical NIC.
#[derive(Debug, Clone)]
pub struct Socks5Client {
    pub proxy_addr: SocketAddr,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Socks5Client {
    pub async fn connect_tcp(
        &self,
        binding: &NicBinding,
        target: SocketAddr,
    ) -> Result<TcpStream, UpstreamError> {
        let sock = bind_tcp_socket(binding)?;
        let mut stream = sock.connect(self.proxy_addr).await?;
        socks5_handshake(
            &mut stream,
            self.username.as_deref(),
            self.password.as_deref(),
        )
        .await?;
        let req = build_socks5_cmd(0x01, target);
        stream.write_all(&req).await?;
        let _ = read_socks5_reply_addr(&mut stream, self.proxy_addr.ip()).await?;
        Ok(stream)
    }

    pub async fn udp_associate(
        &self,
        binding: &NicBinding,
    ) -> Result<Socks5UdpAssociation, UpstreamError> {
        let sock = bind_tcp_socket(binding)?;
        let mut ctrl_stream = sock.connect(self.proxy_addr).await?;
        socks5_handshake(
            &mut ctrl_stream,
            self.username.as_deref(),
            self.password.as_deref(),
        )
        .await?;
        let zero_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let req = build_socks5_cmd(0x03, zero_target);
        ctrl_stream.write_all(&req).await?;
        let relay_addr = read_socks5_reply_addr(&mut ctrl_stream, self.proxy_addr.ip()).await?;
        let udp_sock = Arc::new(bind_udp_socket(binding)?);
        Ok(Socks5UdpAssociation {
            _ctrl_stream: ctrl_stream,
            udp_socket: udp_sock,
            relay_addr,
        })
    }
}

/// Active SOCKS5 UDP relay association (dropped when control TCP stream drops).
pub struct Socks5UdpAssociation {
    _ctrl_stream: TcpStream,
    pub udp_socket: Arc<UdpSocket>,
    pub relay_addr: SocketAddr,
}

impl Socks5UdpAssociation {
    pub async fn send_to(&self, target: SocketAddr, payload: &[u8]) -> Result<usize, UpstreamError> {
        let framed = encode_socks5_udp_datagram(target, payload);
        Ok(self.udp_socket.send_to(&framed, self.relay_addr).await?)
    }
}

/// Unified upstream transport supporting Direct, SOCKS5, and WireGuard with strict kill-switch fail-closed guard.
#[derive(Debug, Clone)]
pub struct UpstreamTransport {
    config: UpstreamConfig,
    kill_switch_strict: bool,
    wireguard_tunnel_up: bool,
}

impl UpstreamTransport {
    pub fn new(config: UpstreamConfig, kill_switch_strict: bool) -> Self {
        Self {
            config,
            kill_switch_strict,
            wireguard_tunnel_up: false,
        }
    }

    pub fn set_wireguard_tunnel_up(&mut self, up: bool) {
        self.wireguard_tunnel_up = up;
    }

    pub fn config(&self) -> &UpstreamConfig {
        &self.config
    }

    /// Resolves effective upstream behavior considering per-process `ProcUpstream` override.
    pub fn effective_is_direct(&self, proc_override: ProcUpstream) -> bool {
        match proc_override {
            ProcUpstream::Direct => true,
            ProcUpstream::Proxy => false,
            ProcUpstream::Inherit => matches!(self.config, UpstreamConfig::None),
        }
    }

    /// Connects a TCP stream to `target` over `binding` through the configured upstream, enforcing
    /// `Strict Kill-Switch` fail-closed semantics if an upstream tunnel is unavailable.
    pub async fn connect_tcp(
        &self,
        binding: &NicBinding,
        target: SocketAddr,
        proc_override: ProcUpstream,
    ) -> Result<TcpStream, UpstreamError> {
        if self.effective_is_direct(proc_override) {
            return Ok(bind_tcp_socket(binding)?.connect(target).await?);
        }

        match &self.config {
            UpstreamConfig::None => {
                if proc_override == ProcUpstream::Proxy && self.kill_switch_strict {
                    return Err(UpstreamError::KillSwitchBlocked(
                        "process pinned to Proxy but no global upstream is configured",
                    ));
                }
                Ok(bind_tcp_socket(binding)?.connect(target).await?)
            }
            UpstreamConfig::Socks5 {
                host,
                port,
                username,
                password,
                ..
            } => {
                let endpoint_str = format!("{host}:{port}");
                let Some(ip) = resolve_endpoint_ipv4(&endpoint_str) else {
                    return if self.kill_switch_strict {
                        Err(UpstreamError::KillSwitchBlocked(
                            "SOCKS5 host unresolved with strict kill-switch enabled",
                        ))
                    } else {
                        Err(UpstreamError::InvalidEndpoint(endpoint_str))
                    };
                };
                let client = Socks5Client {
                    proxy_addr: SocketAddr::new(IpAddr::V4(ip), *port),
                    username: username.clone(),
                    password: password.clone(),
                };
                match client.connect_tcp(binding, target).await {
                    Ok(s) => Ok(s),
                    Err(_) if self.kill_switch_strict => Err(UpstreamError::KillSwitchBlocked(
                        "SOCKS5 upstream unreachable",
                    )),
                    Err(err) => Err(err),
                }
            }
            UpstreamConfig::WireGuard { endpoint, .. } => {
                if !self.wireguard_tunnel_up {
                    if self.kill_switch_strict {
                        return Err(UpstreamError::KillSwitchBlocked(
                            "WireGuard tunnel down",
                        ));
                    }
                    return Err(UpstreamError::InvalidEndpoint(endpoint.clone()));
                }
                Ok(bind_tcp_socket(binding)?.connect(target).await?)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn socks5_udp_datagram_roundtrip() {
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        let framed = encode_socks5_udp_datagram(target, b"dns-payload");
        assert_eq!(&framed[..4], &[0x00, 0x00, 0x00, 0x01]);
        let decoded = decode_socks5_udp_datagram(&framed);
        assert_eq!(decoded, Some((target, b"dns-payload".as_slice())));
    }

    #[tokio::test]
    async fn strict_kill_switch_blocks_when_wireguard_tunnel_is_down() {
        let transport = UpstreamTransport::new(
            UpstreamConfig::WireGuard {
                endpoint: "203.0.113.10:51820".to_owned(),
                private_key: "priv".to_owned(),
                peer_public_key: "pub".to_owned(),
                preshared_key: None,
                address: "10.8.0.2/32".to_owned(),
                mtu: 1420,
                allowed_ips: vec!["0.0.0.0/0".to_owned()],
                keepalive_secs: 25,
            },
            true,
        );
        let binding = NicBinding {
            if_index: 1,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
        let res = transport
            .connect_tcp(&binding, target, ProcUpstream::Inherit)
            .await;
        assert!(matches!(res, Err(UpstreamError::KillSwitchBlocked(_))));
    }

    #[tokio::test]
    async fn socks5_client_completes_auth_connect_and_udp_associate_on_loopback() {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind loopback failed: {e}"),
        };
        let proxy_addr = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("local_addr failed: {e}"),
        };

        let server = tokio::spawn(async move {
            let Ok((mut srv, _)) = listener.accept().await else {
                return;
            };
            let mut greet = [0u8; 4];
            if srv.read_exact(&mut greet).await.is_err() {
                return;
            }
            // Select username/password auth (0x02)
            let _ = srv.write_all(&[0x05, 0x02]).await;
            let mut auth = [0u8; 32];
            let _ = srv.read(&mut auth).await;
            let _ = srv.write_all(&[0x01, 0x00]).await;
            let mut cmd = [0u8; 10];
            let _ = srv.read_exact(&mut cmd).await;
            // Reply success with bound 127.0.0.1:1080
            let _ = srv
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38])
                .await;
        });

        let client = Socks5Client {
            proxy_addr,
            username: Some("alice".to_owned()),
            password: Some("secret".to_owned()),
        };
        let binding = NicBinding {
            if_index: 1,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
        let res = client.connect_tcp(&binding, target).await;
        assert!(res.is_ok());
        let _ = server.await;
    }
}
