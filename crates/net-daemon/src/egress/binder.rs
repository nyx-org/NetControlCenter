//! Anti-Routing-Loop Winsock2 Binder.
//!
//! Binds every outbound TCP and UDP egress socket to a specific physical NIC using BOTH:
//! 1. `setsockopt(IP_UNICAST_IF)` (big-endian `u32` for IPv4) or `setsockopt(IPV6_UNICAST_IF)`
//!    (native-endian `u32` for IPv6).
//! 2. Explicit `bind(nic_local_ip:0)` so Windows selects the physical source IP and bypasses
//!    Wintun split-default routing.

use std::net::{IpAddr, SocketAddr};
use std::os::windows::io::{AsRawSocket, FromRawSocket, IntoRawSocket};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use thiserror::Error;
use windows::Win32::Networking::WinSock::{
    setsockopt, WSAGetLastError, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF,
    SOCKET, SOCKET_ERROR,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NicBinding {
    pub if_index: u32,
    pub local_ip: IpAddr,
}

#[derive(Debug, Error)]
pub enum BinderError {
    #[error("invalid interface index {0}")]
    InvalidIfIndex(u32),
    #[error("socket2 operation '{op}' failed: {source}")]
    Socket {
        op: &'static str,
        source: std::io::Error,
    },
    #[error("setsockopt({opt}) failed with WSA error {wsa_code}")]
    SetSockOpt { opt: &'static str, wsa_code: i32 },
}

/// Encodes an interface index for `IP_UNICAST_IF` (big-endian / network byte order).
pub const fn encode_ipv4_unicast_if(if_index: u32) -> [u8; 4] {
    if_index.to_be_bytes()
}

/// Encodes an interface index for `IPV6_UNICAST_IF` (host / native byte order).
pub const fn encode_ipv6_unicast_if(if_index: u32) -> [u8; 4] {
    if_index.to_ne_bytes()
}

fn apply_unicast_if(raw_socket: usize, if_index: u32, is_v6: bool) -> Result<(), BinderError> {
    if if_index == 0 {
        return Err(BinderError::InvalidIfIndex(if_index));
    }

    let (level, optname, opt_name_str, opt_bytes) = if is_v6 {
        (
            IPPROTO_IPV6.0,
            IPV6_UNICAST_IF,
            "IPV6_UNICAST_IF",
            encode_ipv6_unicast_if(if_index),
        )
    } else {
        (
            IPPROTO_IP.0,
            IP_UNICAST_IF,
            "IP_UNICAST_IF",
            encode_ipv4_unicast_if(if_index),
        )
    };

    // SAFETY: `raw_socket` is an open Winsock2 descriptor and `opt_bytes` is a valid 4-byte `DWORD`.
    let rc = unsafe { setsockopt(SOCKET(raw_socket), level, optname, Some(&opt_bytes)) };
    if rc == SOCKET_ERROR {
        // SAFETY: reads Winsock thread-local last error immediately after `setsockopt` failure.
        let wsa_code = unsafe { WSAGetLastError().0 };
        return Err(BinderError::SetSockOpt {
            opt: opt_name_str,
            wsa_code,
        });
    }
    Ok(())
}

fn create_and_bind_raw(
    binding: &NicBinding,
    sock_type: Type,
    proto: Protocol,
) -> Result<Socket, BinderError> {
    let domain = match binding.local_ip {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };

    let sock = Socket::new(domain, sock_type, Some(proto)).map_err(|source| BinderError::Socket {
        op: "Socket::new",
        source,
    })?;
    sock.set_nonblocking(true)
        .map_err(|source| BinderError::Socket {
            op: "set_nonblocking",
            source,
        })?;

    apply_unicast_if(
        sock.as_raw_socket() as usize,
        binding.if_index,
        binding.local_ip.is_ipv6(),
    )?;

    let local_addr = SocketAddr::new(binding.local_ip, 0);
    sock.bind(&SockAddr::from(local_addr))
        .map_err(|source| BinderError::Socket { op: "bind", source })?;

    Ok(sock)
}

/// Creates a non-blocking `tokio::net::TcpSocket` pinned to `binding` via `IP_UNICAST_IF` /
/// `IPV6_UNICAST_IF` and `bind(local_ip:0)`.
pub fn bind_tcp_socket(binding: &NicBinding) -> Result<tokio::net::TcpSocket, BinderError> {
    let sock = create_and_bind_raw(binding, Type::STREAM, Protocol::TCP)?;
    let raw = sock.into_raw_socket();
    // SAFETY: `raw` is a newly created, non-blocking, exclusively owned Winsock2 TCP socket.
    let tokio_sock = unsafe { tokio::net::TcpSocket::from_raw_socket(raw) };
    Ok(tokio_sock)
}

/// Creates a non-blocking `tokio::net::UdpSocket` pinned to `binding` via `IP_UNICAST_IF` /
/// `IPV6_UNICAST_IF` and `bind(local_ip:0)`.
pub fn bind_udp_socket(binding: &NicBinding) -> Result<tokio::net::UdpSocket, BinderError> {
    let sock = create_and_bind_raw(binding, Type::DGRAM, Protocol::UDP)?;
    let std_udp: std::net::UdpSocket = sock.into();
    tokio::net::UdpSocket::from_std(std_udp).map_err(|source| BinderError::Socket {
        op: "tokio::net::UdpSocket::from_std",
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn ip_unicast_if_endianness_matches_winsock2_spec() {
        let if_idx: u32 = 0x1234_5678;
        // IPv4 IP_UNICAST_IF MUST be big-endian (network byte order).
        assert_eq!(encode_ipv4_unicast_if(if_idx), [0x12, 0x34, 0x56, 0x78]);

        // IPv6 IPV6_UNICAST_IF MUST be native (host) byte order.
        assert_eq!(encode_ipv6_unicast_if(if_idx), if_idx.to_ne_bytes());

        // For small realistic interface index (12), verify both differ on little-endian hosts.
        assert_eq!(encode_ipv4_unicast_if(12), [0x00, 0x00, 0x00, 0x0C]);
        assert_eq!(encode_ipv6_unicast_if(12), 12u32.to_ne_bytes());
    }

    #[tokio::test]
    async fn loopback_bind_smoke_creates_nonblocking_udp_and_tcp_sockets() {
        // Binds only on loopback without touching physical NICs or routing tables.
        let binding = NicBinding {
            if_index: 1,
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let udp = bind_udp_socket(&binding);
        assert!(udp.is_ok());
        if let Ok(sock) = udp {
            let local = sock.local_addr();
            assert!(local.is_ok());
            if let Ok(addr) = local {
                assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
                assert_ne!(addr.port(), 0);
            }
        }

        let tcp = bind_tcp_socket(&binding);
        assert!(tcp.is_ok());
        if let Ok(sock) = tcp {
            let local = sock.local_addr();
            assert!(local.is_ok());
            if let Ok(addr) = local {
                assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
                assert_ne!(addr.port(), 0);
            }
        }
    }
}
