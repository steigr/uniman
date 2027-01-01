//! Pings the console's own addresses with a TTL of 1, past the tunnel, to find out whether the console is on the
//! same link as this computer. No router passes such a ping on: one that reaches a router comes back as Time
//! Exceeded instead, which shows that the address lies behind it.

use crate::broker::random_bytes;
use crate::candidates::interface_networks;
use crate::keepalive::{Gateway, Verdict, Watch, echo_reply, echo_request};
use crate::log::log;
use crate::platform::RECEIVED_TTL;
use crate::system::Cidr;
use crate::unix::interface_name;
use crate::uplink::Uplink;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::num::NonZeroU32;
use std::os::fd::AsRawFd;
use std::time::Instant;

const TIME_EXCEEDED_V4: u8 = 11;
const TIME_EXCEEDED_V6: u8 = 3;
const ECHO_REQUEST_V4: u8 = 8;
const ECHO_REQUEST_V6: u8 = 128;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const ERROR_HEADER: usize = 8;
const IPV6_HEADER: usize = 40;
const TOKEN: usize = 8;

const INTERVAL_MS: u64 = 5_000;
const HURRIED_MS: u64 = 1_000;
const TIMEOUT_MS: u64 = 1_000;
const MISSES: u32 = 3;
/// Pings sent every second to an address that has not answered yet, before slowing down: one lost ping should not
/// keep the console unknown for long, and one that never answers should not be pinged every second for ever.
const HURRIED_PINGS: u32 = 5;

/// What the pings with a TTL of 1 found out about one of the console's addresses.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Reach {
    /// Answered a ping no router could have passed on. `ttl` is what the answer arrived with, where the system
    /// tells: a console starts at 64 and the answer loses nothing on the way.
    OnLink { ttl: Option<u8> },
    /// The router `via` returned the ping because its TTL ran out, so the address is not on this link.
    Routed { via: IpAddr },
    /// Answered before, but the last pings went unanswered.
    Unreachable,
    /// Not on a network of the uplink, not answered yet, or not pingable at all.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sighting {
    pub address: IpAddr,
    pub reach: Reach,
    /// The address is also the uplink's default gateway.
    pub is_gateway: bool,
}

/// A datagram that answers one of our pings.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Answer {
    Echo { sequence: u16, ttl: Option<u8> },
    Expired { sequence: u16, router: IpAddr },
}

/// The addresses that lie on one of `networks`, the networks the uplink is attached to. Pinging any other address
/// shows nothing: the console may simply be behind a router, and a private address is in use on countless networks.
pub fn on_link(addresses: &[IpAddr], networks: &[Cidr]) -> Vec<IpAddr> {
    let mut chosen: Vec<IpAddr> = vec![];
    for address in addresses {
        if networks.iter().any(|network| network.contains(*address)) && !chosen.contains(address) {
            chosen.push(*address);
        }
    }
    chosen
}

/// Reads a datagram that `from` sent to a socket pinging `target`: an echo reply that carries `token`, or a Time
/// Exceeded that quotes our ping to `target`. Raw IPv4 sockets, and datagram ones on macOS, deliver the IP header
/// too; `ttl` is the one the system reported for the datagram, else the header's is used.
pub fn read_answer(
    datagram: &[u8],
    from: IpAddr,
    target: IpAddr,
    identifier: u16,
    token: &[u8],
    ttl: Option<u8>,
) -> Option<Answer> {
    let header = match datagram.first() {
        Some(first) if target.is_ipv4() && first >> 4 == 4 => usize::from(first & 0x0f) * 4,
        _ => 0,
    };
    let ttl = ttl.or_else(|| (header > 0).then(|| datagram.get(8).copied()).flatten());
    if from == target
        && let Some(sequence) = echo_reply(datagram, target.is_ipv6(), token)
    {
        return Some(Answer::Echo { sequence, ttl });
    }
    let message = datagram.get(header..)?;
    let expired = if target.is_ipv4() { TIME_EXCEEDED_V4 } else { TIME_EXCEEDED_V6 };
    if message.len() < ERROR_HEADER || message[0] != expired || message[1] != 0 {
        return None;
    }
    let quoted = quoted_ping(&message[ERROR_HEADER..], target)?;
    let carries_token = quoted.get(TOKEN..TOKEN * 2).is_some_and(|quoted| quoted == token);
    let is_ours = carries_token || quoted[4..6] == identifier.to_be_bytes();
    is_ours.then(|| Answer::Expired { sequence: u16::from_be_bytes([quoted[6], quoted[7]]), router: from })
}

/// The echo request to `target` that a Time Exceeded message quotes after its own header, starting at its ICMP
/// header.
fn quoted_ping(packet: &[u8], target: IpAddr) -> Option<&[u8]> {
    let first = *packet.first()?;
    let message = match target {
        IpAddr::V4(target) => {
            let is_ping = first >> 4 == 4 && *packet.get(9)? == ICMP && packet.get(16..20)? == target.octets();
            is_ping.then(|| packet.get(usize::from(first & 0x0f) * 4..))??
        }
        IpAddr::V6(target) => {
            let is_ping = first >> 4 == 6 && *packet.get(6)? == ICMPV6 && packet.get(24..40)? == target.octets();
            is_ping.then(|| packet.get(IPV6_HEADER..))??
        }
    };
    let request = if target.is_ipv4() { ECHO_REQUEST_V4 } else { ECHO_REQUEST_V6 };
    (message.len() >= TOKEN && message[0] == request).then_some(message)
}

/// Pings the console's addresses on the uplink's networks, each through a socket pinned to the uplink so a full
/// tunnel changes nothing.
pub struct ConsoleWatch {
    started: Instant,
    token: [u8; TOKEN],
    identifier: u16,
    addresses: Vec<IpAddr>,
    uplink: Option<Uplink>,
    networks: Vec<Cidr>,
    probes: Vec<Probe>,
}

struct Probe {
    address: IpAddr,
    interface: Option<NonZeroU32>,
    socket: Option<Socket>,
    watch: Watch,
    latest: Option<Answer>,
    sent: u32,
}

impl Default for ConsoleWatch {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            token: random_bytes(),
            identifier: u16::from_be_bytes(random_bytes()),
            addresses: vec![],
            uplink: None,
            networks: vec![],
            probes: vec![],
        }
    }
}

impl ConsoleWatch {
    /// Pings those of `addresses` on the networks the uplink is attached to, and starts over when any of them
    /// change: another Wi-Fi may use the same interface and even the same gateway address.
    pub fn follow(&mut self, addresses: &[IpAddr], uplink: Uplink) {
        self.follow_on(addresses, &uplink_networks(uplink), uplink);
    }

    /// Like `follow`, with the networks the uplink is attached to given instead of read from its interfaces.
    pub fn follow_on(&mut self, addresses: &[IpAddr], networks: &[Cidr], uplink: Uplink) {
        if self.addresses == addresses && self.uplink == Some(uplink) && self.networks == networks {
            return;
        }
        self.addresses = addresses.to_vec();
        self.uplink = Some(uplink);
        self.networks = networks.to_vec();
        self.probes = on_link(addresses, networks)
            .into_iter()
            .map(|address| {
                let socket = open(address, uplink)
                    .inspect_err(|error| log!("cannot ping the console on the local network: {error}"))
                    .ok();
                let interface = if address.is_ipv4() { uplink.ipv4 } else { uplink.ipv6 };
                let watch = Watch::new(HURRIED_MS, TIMEOUT_MS, MISSES);
                Probe { address, interface, socket, watch, latest: None, sent: 0 }
            })
            .collect();
    }

    /// Reads the answers that arrived and sends the pings that are due.
    pub fn tick(&mut self) {
        let now = self.now();
        for probe in &mut self.probes {
            let Some(socket) = &probe.socket else { continue };
            while let Some((datagram, from, ttl)) = receive(socket) {
                let answer = read_answer(&datagram, from, probe.address, self.identifier, &self.token, ttl);
                let sequence = match answer {
                    Some(Answer::Echo { sequence, .. } | Answer::Expired { sequence, .. }) => sequence,
                    None => continue,
                };
                if probe.watch.answer(sequence, now) {
                    probe.latest = answer;
                }
            }
            let is_hurried = probe.latest.is_none() && probe.sent < HURRIED_PINGS;
            probe.watch.set_interval(if is_hurried { HURRIED_MS } else { INTERVAL_MS });
            if let Some(sequence) = probe.watch.poll(now) {
                probe.sent += 1;
                let request = echo_request(probe.address.is_ipv6(), self.identifier, sequence, &self.token);
                let _ = socket.send_to(&request, &destination(probe.address, probe.interface));
            }
        }
    }

    /// What is known about each address passed to `follow`, in the same order.
    pub fn sightings(&self, gateway: Gateway) -> Vec<Sighting> {
        let now = self.now();
        let reach = |address: IpAddr| {
            let Some(probe) = self.probes.iter().find(|probe| probe.address == address) else { return Reach::Unknown };
            match (probe.watch.verdict(now), probe.latest) {
                (Verdict::Reachable, Some(Answer::Echo { ttl, .. })) => Reach::OnLink { ttl },
                (Verdict::Reachable, Some(Answer::Expired { router, .. })) => Reach::Routed { via: router },
                (Verdict::Unreachable, _) => Reach::Unreachable,
                _ => Reach::Unknown,
            }
        };
        self.addresses
            .iter()
            .map(|&address| Sighting { address, reach: reach(address), is_gateway: gateway == Gateway::At(address) })
            .collect()
    }

    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
}

/// Prefers a raw socket, which root may open and which also receives Time Exceeded, and falls back to a datagram
/// socket. Either sends with a TTL of 1 and reports the TTL of what it receives.
fn open(address: IpAddr, uplink: Uplink) -> io::Result<Socket> {
    let (domain, protocol) =
        if address.is_ipv4() { (Domain::IPV4, Protocol::ICMPV4) } else { (Domain::IPV6, Protocol::ICMPV6) };
    let socket = Socket::new(domain, Type::RAW, Some(protocol)).or_else(|_| Socket::new(domain, Type::DGRAM, Some(protocol)))?;
    socket.set_nonblocking(true)?;
    uplink.pin(&socket, address.is_ipv4())?;
    keep_to_link(&socket, address.is_ipv4())?;
    Ok(socket)
}

/// The networks the uplink's interfaces are attached to.
pub(crate) fn uplink_networks(uplink: Uplink) -> Vec<Cidr> {
    let interfaces = [uplink.ipv4, uplink.ipv6].into_iter().flatten().filter_map(interface_name);
    interfaces.flat_map(|name| interface_networks(&name)).collect()
}

/// Sends with a TTL of 1, so nothing `socket` sends passes a router, and has the TTL of what it receives reported.
pub(crate) fn keep_to_link(socket: &Socket, is_ipv4: bool) -> io::Result<()> {
    let on: libc::c_int = 1;
    let (level, option) = if is_ipv4 {
        socket.set_ttl_v4(1)?;
        (libc::IPPROTO_IP, libc::IP_RECVTTL)
    } else {
        socket.set_unicast_hops_v6(1)?;
        (libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT)
    };
    let length = size_of::<libc::c_int>() as libc::socklen_t;
    let result = unsafe { libc::setsockopt(socket.as_raw_fd(), level, option, (&raw const on).cast(), length) };
    if result != 0 {
        log!("cannot read the TTL of answers: {}", io::Error::last_os_error());
    }
    Ok(())
}

/// The next datagram waiting on `socket`, who sent it and the TTL or hop limit it arrived with.
pub(crate) fn receive(socket: &Socket) -> Option<(Vec<u8>, IpAddr, Option<u8>)> {
    let mut buffer = [0u8; 1500];
    let mut control = [0u64; 16];
    let mut sender: libc::sockaddr_storage = unsafe { zeroed() };
    let mut part = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_name = (&raw mut sender).cast();
    message.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    message.msg_iov = &raw mut part;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of::<[u64; 16]>() as _;
    let length = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, 0) };
    if length < 0 {
        return None;
    }
    let from = unsafe { sender_ip(&sender) }?;
    Some((buffer[..length as usize].to_vec(), from, unsafe { received_ttl(&message) }))
}

/// # Safety
/// `sender` must hold the address `recvmsg` filled in.
unsafe fn sender_ip(sender: &libc::sockaddr_storage) -> Option<IpAddr> {
    let sender: *const libc::sockaddr_storage = sender;
    unsafe {
        match i32::from((*sender).ss_family) {
            libc::AF_INET => Some(Ipv4Addr::from(u32::from_be((*sender.cast::<libc::sockaddr_in>()).sin_addr.s_addr)).into()),
            libc::AF_INET6 => Some(Ipv6Addr::from((*sender.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr).into()),
            _ => None,
        }
    }
}

/// # Safety
/// `message` must be one `recvmsg` filled in, with its control buffer still alive.
unsafe fn received_ttl(message: &libc::msghdr) -> Option<u8> {
    unsafe {
        let mut entry = libc::CMSG_FIRSTHDR(message);
        while !entry.is_null() {
            let header = &*entry;
            let is_ttl = (header.cmsg_level, header.cmsg_type) == (libc::IPPROTO_IP, RECEIVED_TTL)
                || (header.cmsg_level, header.cmsg_type) == (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT);
            if is_ttl {
                let data = libc::CMSG_DATA(entry);
                let length = header.cmsg_len as usize - (data as usize - entry as usize);
                // macOS reports the IPv4 TTL as one byte; everything else is an int.
                return if length >= size_of::<libc::c_int>() {
                    u8::try_from(data.cast::<libc::c_int>().read_unaligned()).ok()
                } else {
                    Some(*data)
                };
            }
            entry = libc::CMSG_NXTHDR(message, entry);
        }
        None
    }
}

fn destination(address: IpAddr, interface: Option<NonZeroU32>) -> SockAddr {
    let address = match address {
        IpAddr::V6(ip) if ip.is_unicast_link_local() => {
            SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, interface.map_or(0, NonZeroU32::get)))
        }
        ip => SocketAddr::new(ip, 0),
    };
    address.into()
}
