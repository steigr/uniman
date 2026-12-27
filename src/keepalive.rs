use crate::broker::random_bytes;
use crate::echo::{fold, sum};
use crate::log::log;
use crate::uplink::Uplink;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::num::NonZeroU32;
use std::time::Instant;

const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const ECHO_REQUEST_V4: u8 = 8;
const ECHO_REPLY_V4: u8 = 0;
const ECHO_REQUEST_V6: u8 = 128;
const ECHO_REPLY_V6: u8 = 129;
const ICMP_HEADER: usize = 8;
const TOKEN: usize = 8;

const GATEWAY_INTERVAL_MS: u64 = 10_000;
const GATEWAY_HURRIED_MS: u64 = 1_000;
const GATEWAY_TIMEOUT_MS: u64 = 1_000;
const GATEWAY_MISSES: u32 = 3;

/// The default gateway as the routing table names it.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub enum Gateway {
    /// There is no default route, so nothing outside this computer can be reached.
    Missing,
    /// The default route leads straight onto a link, or the host cannot tell.
    #[default]
    Unknown,
    At(IpAddr),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Verdict {
    /// Answered within the last probe interval.
    Reachable,
    /// Answered before, but the last probes went unanswered.
    Unreachable,
    /// Answered before, and a fresh answer is still awaited.
    Pending,
    /// Never answered, so it may simply ignore pings.
    Unknown,
}

/// Decides when to send the next probe and whether its target still answers. Times are milliseconds.
pub struct Watch {
    interval: u64,
    timeout: u64,
    limit: u32,
    sequence: u16,
    last_sent: Option<u64>,
    outstanding: Option<(u16, u64)>,
    misses: u32,
    last_reply: Option<u64>,
}

impl Watch {
    pub fn new(interval: u64, timeout: u64, limit: u32) -> Self {
        Self { interval, timeout, limit, sequence: 0, last_sent: None, outstanding: None, misses: 0, last_reply: None }
    }

    pub fn set_interval(&mut self, interval: u64) {
        self.interval = interval;
    }

    /// Forgets the misses, but remembers that the target answered once.
    pub fn restart(&mut self) {
        self.misses = 0;
        self.outstanding = None;
        self.last_sent = None;
    }

    /// The sequence number of the probe to send now, if one is due.
    pub fn poll(&mut self, now: u64) -> Option<u16> {
        if self.outstanding.take_if(|(_, sent_at)| now >= *sent_at + self.timeout).is_some() {
            self.misses += 1;
        }
        let is_due = self.outstanding.is_none() && self.last_sent.is_none_or(|sent| now >= sent + self.interval);
        if !is_due {
            return None;
        }
        self.sequence = self.sequence.wrapping_add(1);
        self.outstanding = Some((self.sequence, now));
        self.last_sent = Some(now);
        Some(self.sequence)
    }

    pub fn answer(&mut self, sequence: u16, now: u64) -> bool {
        if self.outstanding.take_if(|(outstanding, _)| *outstanding == sequence).is_none() {
            return false;
        }
        self.misses = 0;
        self.last_reply = Some(now);
        true
    }

    pub fn verdict(&self, now: u64) -> Verdict {
        match self.last_reply {
            None => Verdict::Unknown,
            Some(_) if self.misses >= self.limit => Verdict::Unreachable,
            Some(reply) if now.saturating_sub(reply) <= self.interval + self.timeout => Verdict::Reachable,
            Some(_) => Verdict::Pending,
        }
    }
}

/// An ICMP echo request; the kernel fills in the ICMPv6 checksum.
pub fn echo_request(is_ipv6: bool, identifier: u16, sequence: u16, token: &[u8]) -> Vec<u8> {
    let kind = if is_ipv6 { ECHO_REQUEST_V6 } else { ECHO_REQUEST_V4 };
    let mut message = vec![kind, 0, 0, 0];
    message.extend(identifier.to_be_bytes());
    message.extend(sequence.to_be_bytes());
    message.extend(token);
    if !is_ipv6 {
        let checksum = !fold(sum(&message));
        message[2..4].copy_from_slice(&checksum.to_be_bytes());
    }
    message
}

/// The sequence number of an echo reply that carries the token. Raw IPv4 sockets, and datagram ones on macOS,
/// deliver the IP header too; Linux replaces the identifier of datagram sockets, so only the token is compared.
pub fn echo_reply(datagram: &[u8], is_ipv6: bool, token: &[u8]) -> Option<u16> {
    let message = match datagram.first() {
        Some(first) if !is_ipv6 && first >> 4 == 4 => datagram.get(usize::from(first & 0x0f) * 4..)?,
        _ => datagram,
    };
    let kind = if is_ipv6 { ECHO_REPLY_V6 } else { ECHO_REPLY_V4 };
    let is_reply = message.len() >= ICMP_HEADER + token.len()
        && message[0] == kind
        && message[1] == 0
        && message[ICMP_HEADER..ICMP_HEADER + token.len()] == *token;
    is_reply.then(|| u16::from_be_bytes([message[6], message[7]]))
}

/// An IP packet with an ICMP echo request, to send through the tunnel.
pub fn ip_echo_request(source: IpAddr, destination: IpAddr, identifier: u16, sequence: u16, token: &[u8]) -> Vec<u8> {
    let mut message = echo_request(destination.is_ipv6(), identifier, sequence, token);
    let length = message.len() as u16;
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let mut packet = vec![0x45, 0];
            packet.extend((20 + length).to_be_bytes());
            packet.extend([0, 0, 0x40, 0, 64, ICMP, 0, 0]);
            packet.extend(source.octets());
            packet.extend(destination.octets());
            let checksum = !fold(sum(&packet));
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            packet.extend(message);
            packet
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let addresses = [source.octets(), destination.octets()].concat();
            let pseudo_header = sum(&addresses) + u32::from(length) + u32::from(ICMPV6);
            let checksum = !fold(pseudo_header + sum(&message));
            message[2..4].copy_from_slice(&checksum.to_be_bytes());
            let mut packet = vec![0x60, 0, 0, 0];
            packet.extend(length.to_be_bytes());
            packet.extend([ICMPV6, 64]);
            packet.extend(addresses);
            packet.extend(message);
            packet
        }
        _ => vec![],
    }
}

/// The sequence number of a reply from `from` to `to` that carries the identifier and the token.
#[inline]
pub fn ip_echo_reply(packet: &[u8], from: IpAddr, to: IpAddr, identifier: u16, token: &[u8]) -> Option<u16> {
    let first = *packet.first()?;
    let is_ours = match (from, to) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            first >> 4 == 4
                && *packet.get(9)? == ICMP
                && packet.get(12..16)? == from.octets()
                && packet.get(16..20)? == to.octets()
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            first >> 4 == 6
                && *packet.get(6)? == ICMPV6
                && packet.get(8..24)? == from.octets()
                && packet.get(24..40)? == to.octets()
        }
        _ => false,
    };
    if !is_ours {
        return None;
    }
    let message = packet.get(if from.is_ipv4() { usize::from(first & 0x0f) * 4 } else { 40 }..)?;
    if message.get(4..6)? != identifier.to_be_bytes() {
        return None;
    }
    echo_reply(message, from.is_ipv6(), token)
}

/// Pings the default gateway past the tunnel, through the physical interface.
pub struct GatewayWatch {
    started: Instant,
    token: [u8; TOKEN],
    is_missing: bool,
    is_hurried: bool,
    target: Option<Target>,
}

struct Target {
    address: IpAddr,
    interface: Option<NonZeroU32>,
    socket: Option<Socket>,
    watch: Watch,
}

impl Default for GatewayWatch {
    fn default() -> Self {
        Self { started: Instant::now(), token: random_bytes(), is_missing: false, is_hurried: false, target: None }
    }
}

impl GatewayWatch {
    /// Keeps what the current gateway answered, and starts over when the gateway or its interface changes.
    pub fn follow(&mut self, gateway: Gateway, uplink: Uplink) {
        self.is_missing = gateway == Gateway::Missing;
        let Gateway::At(address) = gateway else {
            self.target = None;
            return;
        };
        let interface = if address.is_ipv4() { uplink.ipv4 } else { uplink.ipv6 };
        if self.target.as_ref().is_some_and(|target| target.address == address && target.interface == interface) {
            return;
        }
        let socket = open(address, uplink)
            .inspect_err(|error| log!("cannot ping the gateway {address}: {error}"))
            .ok();
        let mut watch = Watch::new(GATEWAY_INTERVAL_MS, GATEWAY_TIMEOUT_MS, GATEWAY_MISSES);
        if self.is_hurried {
            watch.set_interval(GATEWAY_HURRIED_MS);
        }
        self.target = Some(Target { address, interface, socket, watch });
    }

    /// Pings every second instead of every ten, while a reconnect waits for the answer.
    pub fn hurry(&mut self, is_hurried: bool) {
        self.is_hurried = is_hurried;
        if let Some(target) = &mut self.target {
            target.watch.set_interval(if is_hurried { GATEWAY_HURRIED_MS } else { GATEWAY_INTERVAL_MS });
        }
    }

    pub fn address(&self) -> Option<IpAddr> {
        self.target.as_ref().map(|target| target.address)
    }

    /// Reads the replies that arrived and sends the next ping when it is due.
    pub fn tick(&mut self) {
        let now = self.now();
        let Some(target) = &mut self.target else { return };
        let Some(socket) = &target.socket else { return };
        let mut buffer = [MaybeUninit::<u8>::uninit(); 1500];
        while let Ok((length, from)) = socket.recv_from(&mut buffer) {
            let datagram = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), length) };
            let is_from_gateway = from.as_socket().is_some_and(|from| from.ip() == target.address);
            if is_from_gateway && let Some(sequence) = echo_reply(datagram, target.address.is_ipv6(), &self.token) {
                target.watch.answer(sequence, now);
            }
        }
        if let Some(sequence) = target.watch.poll(now) {
            let request = echo_request(target.address.is_ipv6(), 0, sequence, &self.token);
            let _ = socket.send_to(&request, &destination(target.address, target.interface));
        }
    }

    pub fn verdict(&self) -> Verdict {
        if self.is_missing {
            return Verdict::Unreachable;
        }
        match &self.target {
            Some(Target { socket: Some(_), watch, .. }) => watch.verdict(self.now()),
            _ => Verdict::Unknown,
        }
    }

    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
}

/// Uses a datagram socket where the system allows one and a raw socket otherwise, both pinned like the tunnel's.
fn open(address: IpAddr, uplink: Uplink) -> io::Result<Socket> {
    let (domain, protocol) =
        if address.is_ipv4() { (Domain::IPV4, Protocol::ICMPV4) } else { (Domain::IPV6, Protocol::ICMPV6) };
    let socket = Socket::new(domain, Type::DGRAM, Some(protocol)).or_else(|_| Socket::new(domain, Type::RAW, Some(protocol)))?;
    socket.set_nonblocking(true)?;
    uplink.pin(&socket, address.is_ipv4())?;
    Ok(socket)
}

fn destination(address: IpAddr, interface: Option<NonZeroU32>) -> SockAddr {
    let address = match address {
        IpAddr::V6(ip) if is_link_local(ip) => {
            SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, interface.map_or(0, NonZeroU32::get)))
        }
        ip => SocketAddr::new(ip, 0),
    };
    address.into()
}

fn is_link_local(ip: Ipv6Addr) -> bool {
    ip.segments()[0] & 0xffc0 == 0xfe80
}
