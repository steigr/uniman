//! Asks the console's DNS server, straight over the uplink and with a TTL of 1, for the name of the server's own
//! address. The console's resolver knows the names on its own network; a DNS server with the same address on
//! another network usually does not, and one behind a router never sees the question.

use crate::broker::random_bytes;
use crate::dns::{NO_ERROR, PTR, Reply, Value, parse_reply, query, reverse_name};
use crate::keepalive::{Verdict, Watch};
use crate::log::log;
use crate::onlink::{keep_to_link, on_link, receive, uplink_networks};
use crate::system::Cidr;
use crate::uplink::Uplink;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

const PORT: u16 = 53;
const INTERVAL_MS: u64 = 15_000;
const HURRIED_MS: u64 = 1_000;
const TIMEOUT_MS: u64 = 1_000;
const MISSES: u32 = 3;
/// Questions asked every second to a server that has not answered yet, before slowing down.
const HURRIED_QUESTIONS: u32 = 5;

/// What one of the console's DNS addresses answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// It named its own address `name`. `ttl` is the TTL the answer arrived with, where the system tells.
    /// `is_steady` says whether the record came with the same TTL as the one before: a resolver answering from its
    /// own records keeps it fixed, one answering from a cache counts it down. None until there were two answers.
    Match { name: String, ttl: Option<u8>, is_steady: Option<bool> },
    /// It answered, but did not know a name for its own address.
    Mismatch { ttl: Option<u8> },
    /// Answered before, but the last questions went unanswered.
    Unreachable,
    /// Not on a network of the uplink, not answered yet, or not reachable at all.
    Unknown,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DnsSighting {
    pub server: IpAddr,
    pub answer: Answer,
    /// The network the computer is on hands out this address as its DNS server.
    pub is_uplink_dns: bool,
}

/// The name a reply gives the address and the TTL of its record, if it names it.
pub fn names(reply: &Reply) -> Option<(String, u32)> {
    if reply.code != NO_ERROR {
        return None;
    }
    reply.records.iter().find_map(|record| match &record.value {
        Value::Name(name) if record.kind == PTR => Some((name.clone(), record.ttl)),
        _ => None,
    })
}

pub struct ConsoleDns {
    started: Instant,
    port: u16,
    servers: Vec<IpAddr>,
    uplink: Option<Uplink>,
    networks: Vec<Cidr>,
    probes: Vec<Probe>,
}

struct Probe {
    server: IpAddr,
    question: String,
    mask: u16,
    socket: Option<Socket>,
    watch: Watch,
    sent: u32,
    latest: Option<Latest>,
}

#[derive(Clone)]
struct Latest {
    ttl: Option<u8>,
    named: Option<(String, u32)>,
    is_steady: Option<bool>,
}

impl Default for ConsoleDns {
    fn default() -> Self {
        Self::on_port(PORT)
    }
}

impl ConsoleDns {
    /// Asks servers on `port` instead of the DNS port.
    pub fn on_port(port: u16) -> Self {
        Self { started: Instant::now(), port, servers: vec![], uplink: None, networks: vec![], probes: vec![] }
    }

    /// Asks those of `servers` on the networks the uplink is attached to, and starts over when any of them change.
    /// Says whether it started over.
    pub fn follow(&mut self, servers: &[IpAddr], uplink: Uplink) -> bool {
        self.follow_on(servers, &uplink_networks(uplink), uplink)
    }

    /// Like `follow`, with the networks the uplink is attached to given instead of read from its interfaces.
    pub fn follow_on(&mut self, servers: &[IpAddr], networks: &[Cidr], uplink: Uplink) -> bool {
        if self.servers == servers && self.uplink == Some(uplink) && self.networks == networks {
            return false;
        }
        self.servers = servers.to_vec();
        self.uplink = Some(uplink);
        self.networks = networks.to_vec();
        self.probes = on_link(servers, networks)
            .into_iter()
            .map(|server| {
                let socket = open(server, uplink)
                    .inspect_err(|error| log!("cannot ask the console's DNS on the local network: {error}"))
                    .ok();
                let question = reverse_name(server);
                let watch = Watch::new(HURRIED_MS, TIMEOUT_MS, MISSES);
                Probe { server, question, mask: u16::from_be_bytes(random_bytes()), socket, watch, sent: 0, latest: None }
            })
            .collect();
        true
    }

    /// Reads the replies that arrived and asks again where it is due.
    pub fn tick(&mut self) {
        let now = self.now();
        for probe in &mut self.probes {
            let Some(socket) = &probe.socket else { continue };
            while let Some((datagram, from, ttl)) = receive(socket) {
                let Some(id) = datagram.get(..2).map(|id| u16::from_be_bytes([id[0], id[1]])) else { continue };
                if from != probe.server {
                    continue;
                }
                let Some(reply) = parse_reply(&datagram, id, &probe.question, PTR) else { continue };
                if !probe.watch.answer(id ^ probe.mask, now) {
                    continue;
                }
                let named = names(&reply);
                let previous = probe.latest.as_ref().and_then(|latest| latest.named.as_ref()).map(|(_, ttl)| *ttl);
                let is_steady = previous.zip(named.as_ref()).map(|(previous, (_, current))| previous == *current);
                probe.latest = Some(Latest { ttl, named, is_steady });
            }
            let is_hurried = probe.latest.is_none() && probe.sent < HURRIED_QUESTIONS;
            probe.watch.set_interval(if is_hurried { HURRIED_MS } else { INTERVAL_MS });
            if let Some(sequence) = probe.watch.poll(now)
                && let Some(question) = query(sequence ^ probe.mask, &probe.question, PTR)
            {
                probe.sent += 1;
                let _ = socket.send_to(&question, &SockAddr::from(SocketAddr::new(probe.server, self.port)));
            }
        }
    }

    /// What each server passed to `follow` answered, in the same order. `uplink_dns` are the DNS servers the network
    /// the computer is on hands out.
    pub fn sightings(&self, uplink_dns: &[IpAddr]) -> Vec<DnsSighting> {
        let now = self.now();
        let answer = |server: IpAddr| {
            let Some(probe) = self.probes.iter().find(|probe| probe.server == server) else { return Answer::Unknown };
            match (probe.watch.verdict(now), &probe.latest) {
                (Verdict::Reachable, Some(Latest { ttl, named: Some((name, _)), is_steady })) => {
                    Answer::Match { name: name.clone(), ttl: *ttl, is_steady: *is_steady }
                }
                (Verdict::Reachable, Some(Latest { ttl, named: None, .. })) => Answer::Mismatch { ttl: *ttl },
                (Verdict::Unreachable, _) => Answer::Unreachable,
                _ => Answer::Unknown,
            }
        };
        self.servers
            .iter()
            .map(|&server| DnsSighting { server, answer: answer(server), is_uplink_dns: uplink_dns.contains(&server) })
            .collect()
    }

    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
}

fn open(server: IpAddr, uplink: Uplink) -> io::Result<Socket> {
    let domain = if server.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    uplink.pin(&socket, server.is_ipv4())?;
    keep_to_link(&socket, server.is_ipv4())?;
    Ok(socket)
}
