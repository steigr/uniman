//! Compares the computer's public side with the console's without asking anyone else: by IPv6 prefix, by the
//! external address the uplink's own gateway reports over NAT-PMP, and by the address STUN saw during negotiation.

use crate::facts::{ConsoleFacts, is_global_unicast};
use crate::keepalive::{Gateway, Verdict, Watch};
use crate::log::log;
use crate::onlink::{keep_to_link, receive};
use crate::system::Cidr;
use crate::uplink::Uplink;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

pub const NAT_PMP_PORT: u16 = 5351;
const NAT_PMP_VERSION: u8 = 0;
const EXTERNAL_ADDRESS: u8 = 0;
const REPLY: u8 = 128;
const SUCCESS: u16 = 0;
const REPLY_LENGTH: usize = 12;

const INTERVAL_MS: u64 = 60_000;
const HURRIED_MS: u64 = 1_000;
const TIMEOUT_MS: u64 = 1_000;
const MISSES: u32 = 3;
/// Questions asked every second to a gateway that has not answered yet, before slowing down: most gateways do not
/// speak NAT-PMP at all, since it comes with UPnP, which is off by default.
const HURRIED_QUESTIONS: u32 = 5;

/// How the computer's public side relates to the console's.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kinship {
    /// The computer has an address in one of the console's IPv6 /64 networks: it is on the console's LAN.
    SamePrefix,
    /// The computer reaches the internet from the console's public IPv4 address. That is the same NAT, not the same
    /// LAN: a guest network, carrier-grade NAT or a neighbour behind the same router look the same.
    SameNat,
    Different,
    Unknown,
}

/// What told the kinship.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Source {
    Ipv6Prefix,
    Gateway,
    Stun,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Comparison {
    pub kinship: Kinship,
    pub source: Option<Source>,
}

/// Whether one of `networks`, those the uplink is attached to, overlaps one of the console's IPv6 `prefixes`.
pub fn shares_prefix(networks: &[Cidr], prefixes: &[Cidr]) -> bool {
    networks.iter().any(|network| prefixes.iter().any(|prefix| network.overlaps(prefix)))
}

/// Compares what is known about the computer's public side with what the console said in `facts`. `networks` are
/// those the uplink is attached to, `external` the address the gateway reports and `stun` the public addresses
/// STUN saw, for as long as the network has not changed since. The strongest answer wins.
pub fn compare(networks: &[Cidr], external: Option<Ipv4Addr>, stun: &[IpAddr], facts: &ConsoleFacts) -> Comparison {
    let found = |kinship, source| Comparison { kinship, source: Some(source) };
    let global = |network: &&Cidr| matches!(network.network(), IpAddr::V6(ip) if is_global_unicast(ip));
    let global_networks: Vec<Cidr> = networks.iter().filter(global).copied().collect();
    if shares_prefix(&global_networks, &facts.ipv6_prefixes) {
        return found(Kinship::SamePrefix, Source::Ipv6Prefix);
    }
    let console: Vec<IpAddr> = facts.public_addresses.iter().filter(|ip| ip.is_ipv4()).copied().collect();
    let by = |address: IpAddr| if console.contains(&address) { Kinship::SameNat } else { Kinship::Different };
    if let Some(external) = external.filter(|_| !console.is_empty()) {
        return found(by(external.into()), Source::Gateway);
    }
    if let Some(seen) = stun.iter().find(|ip| ip.is_ipv4()).filter(|_| !console.is_empty()) {
        return found(by(*seen), Source::Stun);
    }
    if !global_networks.is_empty() && !facts.ipv6_prefixes.is_empty() {
        return found(Kinship::Different, Source::Ipv6Prefix);
    }
    Comparison { kinship: Kinship::Unknown, source: None }
}

/// The NAT-PMP question for the gateway's external address (RFC 6886, section 3.2).
pub fn external_address_request() -> [u8; 2] {
    [NAT_PMP_VERSION, EXTERNAL_ADDRESS]
}

/// The external address in a successful reply to `external_address_request`.
pub fn external_address_reply(datagram: &[u8]) -> Option<Ipv4Addr> {
    let reply = datagram.get(..REPLY_LENGTH)?;
    let is_success = reply[0] == NAT_PMP_VERSION
        && reply[1] == REPLY + EXTERNAL_ADDRESS
        && u16::from_be_bytes([reply[2], reply[3]]) == SUCCESS;
    let address = Ipv4Addr::new(reply[8], reply[9], reply[10], reply[11]);
    (is_success && !address.is_unspecified()).then_some(address)
}

/// Asks the uplink's IPv4 gateway for its external address over NAT-PMP, with a TTL of 1 and past the tunnel.
pub struct NatPmp {
    started: Instant,
    port: u16,
    target: Option<(Ipv4Addr, Uplink)>,
    socket: Option<Socket>,
    watch: Watch,
    asked: Option<u16>,
    sent: u32,
    latest: Option<Ipv4Addr>,
}

impl Default for NatPmp {
    fn default() -> Self {
        Self::on_port(NAT_PMP_PORT)
    }
}

impl NatPmp {
    /// Asks gateways on `port` instead of the NAT-PMP port.
    pub fn on_port(port: u16) -> Self {
        Self {
            started: Instant::now(),
            port,
            target: None,
            socket: None,
            watch: Watch::new(HURRIED_MS, TIMEOUT_MS, MISSES),
            asked: None,
            sent: 0,
            latest: None,
        }
    }

    /// Starts over when the gateway or the uplink changes. Only an IPv4 gateway can have an external IPv4 address.
    pub fn follow(&mut self, gateway: Gateway, uplink: Uplink) {
        let target = match gateway {
            Gateway::At(IpAddr::V4(address)) => Some((address, uplink)),
            _ => None,
        };
        if target == self.target {
            return;
        }
        *self = Self { target, ..Self::on_port(self.port) };
        self.socket = target.and_then(|(address, uplink)| {
            open(uplink).inspect_err(|error| log!("cannot ask the gateway {address} for its address: {error}")).ok()
        });
    }

    /// Reads the replies that arrived and asks again where it is due.
    pub fn tick(&mut self) {
        let now = self.now();
        let (Some((gateway, _)), Some(socket)) = (self.target, &self.socket) else { return };
        while let Some((datagram, from, _)) = receive(socket) {
            let Some(external) = external_address_reply(&datagram).filter(|_| from == IpAddr::V4(gateway)) else { continue };
            if let Some(sequence) = self.asked.take()
                && self.watch.answer(sequence, now)
            {
                self.latest = Some(external);
            }
        }
        let is_hurried = self.latest.is_none() && self.sent < HURRIED_QUESTIONS;
        self.watch.set_interval(if is_hurried { HURRIED_MS } else { INTERVAL_MS });
        if let Some(sequence) = self.watch.poll(now) {
            self.asked = Some(sequence);
            self.sent += 1;
            let _ = socket.send_to(&external_address_request(), &SockAddr::from(SocketAddr::new(gateway.into(), self.port)));
        }
    }

    /// The external address the gateway reported, while it keeps answering.
    pub fn external(&self) -> Option<Ipv4Addr> {
        self.latest.filter(|_| self.watch.verdict(self.now()) == Verdict::Reachable)
    }

    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
}

fn open(uplink: Uplink) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    uplink.pin(&socket, true)?;
    keep_to_link(&socket, true)?;
    Ok(socket)
}
