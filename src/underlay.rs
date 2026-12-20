use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use tokio::net::{TcpListener, UdpSocket};

fn bind(addr: SocketAddr, kind: Type, protocol: Protocol) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
    #[cfg(unix)]
    if kind == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

pub fn udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    UdpSocket::from_std(bind(addr, Type::DGRAM, Protocol::UDP)?.into())
}

pub fn tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = bind(addr, Type::STREAM, Protocol::TCP)?;
    socket.listen(128)?;
    TcpListener::from_std(socket.into())
}

pub fn destination(bound: SocketAddr, target: SocketAddr) -> SocketAddr {
    match target.ip() {
        IpAddr::V4(ip) if bound.is_ipv6() => {
            SocketAddrV6::new(ip.to_ipv6_mapped(), target.port(), 0, 0).into()
        }
        _ => target,
    }
}
