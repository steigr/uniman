use crate::adaptive::Adaptive;
use crate::client::{Host, Plan, Status, enter, keep_local_dns_outside};
use crate::broker::random_bytes;
use crate::echo::{Echo, Endpoint, SAFE_MTU, Verdict};
use crate::keepalive::{self, GatewayWatch, Watch, ip_echo_reply, ip_echo_request};
use crate::negotiation::{Link, Responder};
use crate::platform::FRAME_HEADER;
use crate::refusal::refuse_ipv6;
use crate::sockets::Sockets;
use crate::stun::is_stun;
use crate::system::Routing;
use boringtun::noise::{Tunn, TunnResult};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

const KEEPALIVE_SECONDS: u16 = 25;
const TICK_MS: u64 = 500;
const HANDSHAKE_LIMIT_MS: u64 = 10_000;
const HANDSHAKE_RETRY_MS: u64 = 2_000;
const ROAM_LIMIT_MS: u64 = 4_000;
const RECOVERY_LIMIT_MS: u64 = 30_000;
const RECENT_TRAFFIC_MS: u64 = 15_000;
/// How often the network's DNS servers are read again while connected. DHCP often hands them out a moment after the
/// network change, and a renewal can change them without one.
const DNS_CHECK_MS: u64 = 5_000;
const SILENCE_LIMIT_MS: u64 = 180_000;
const INSIDE_INTERVAL_MS: u64 = 5_000;
const INSIDE_TIMEOUT_MS: u64 = 3_000;
const INSIDE_MISSES: u32 = 6;
const PACKETS_PER_TURN: usize = 128;
const BUFFER: usize = 65_536;
const COOKIE_REPLY: u8 = 3;

pub enum Exit {
    Stopped,
    /// The computer is inside the console's network, so the tunnel is not needed.
    Suspended,
    Lost,
    NoHandshake,
    Failed(String),
}

/// What keeps watching the network across connections.
pub struct Watches<'a> {
    pub gateway: &'a mut GatewayWatch,
    pub adaptive: &'a mut Adaptive,
}

struct Search {
    deadline: u64,
    next_handshake: u64,
}

/// Pings the console's own address through the tunnel when it offers no echo service.
struct Inside {
    source: IpAddr,
    destination: IpAddr,
    identifier: u16,
    token: [u8; 8],
    watch: Watch,
}

struct Dataplane<'a> {
    tunnel: Tunn,
    sockets: Sockets,
    endpoint: SocketAddr,
    fallbacks: Vec<SocketAddr>,
    responder: Responder,
    was_nominated: bool,
    device: Option<RawFd>,
    echo: Option<Echo>,
    inside: Option<Inside>,
    gateway: &'a mut GatewayWatch,
    adaptive: &'a mut Adaptive,
    applied_mtu: usize,
    reported_bytes: (u64, u64),
    search: Option<Search>,
    last_authentic: u64,
    dns_check_due: u64,
    routing: &'a Routing,
    services: Vec<IpAddr>,
    carries_ipv6: bool,
    started: Instant,
    output: Box<[u8]>,
}

pub fn carry(
    link: Link,
    plan: &mut Plan,
    routing: &Routing,
    host: &mut dyn Host,
    watches: Watches,
    status: &Mutex<Status>,
    stop: &AtomicBool,
) -> Exit {
    enter(status, "handshaking");
    let mut queue = EventQueue(vec![]);
    for socket in link.sockets.all() {
        queue.watch(socket.as_raw_fd());
    }
    let echo_endpoint = echo_endpoint(&link, plan);
    let inside_target = inside_target(&link, plan);
    let secret = link.responder.secret.clone();
    let mut plane = Dataplane {
        tunnel: Tunn::new(link.private_key, link.console_key, None, Some(KEEPALIVE_SECONDS), 1, None),
        was_nominated: link.responder.nominated().is_some(),
        fallbacks: link.candidates.iter().map(|candidate| candidate.addr).collect(),
        sockets: link.sockets,
        endpoint: link.endpoint,
        responder: link.responder,
        device: None,
        echo: None,
        inside: None,
        gateway: watches.gateway,
        adaptive: watches.adaptive,
        applied_mtu: SAFE_MTU,
        reported_bytes: (0, 0),
        search: Some(Search { deadline: HANDSHAKE_LIMIT_MS, next_handshake: 0 }),
        last_authentic: 0,
        dns_check_due: DNS_CHECK_MS,
        routing,
        services: plan.dns.clone(),
        carries_ipv6: plan.tunnel_ipv6().is_some(),
        started: Instant::now(),
        output: vec![0; BUFFER].into(),
    };
    let mut input = vec![0; BUFFER];
    let mut next_tick = 0;
    while !stop.load(Ordering::Relaxed) {
        let now = plane.now();
        if now >= next_tick {
            next_tick = now + TICK_MS;
            if let Err(exit) = plane.tick(now, host) {
                return exit;
            }
            if plane.device.is_some() && now >= plane.dns_check_due {
                plane.dns_check_due = now + DNS_CHECK_MS;
                let local_dns = host.dns_servers();
                keep_local_dns_outside(plan, routing, &local_dns, host);
            }
            plane.report(status, plan);
        }
        for descriptor in queue.wait(next_tick - now) {
            if Some(descriptor) == plane.device {
                plane.drain_device(descriptor, &mut input);
            } else {
                plane.drain_network(descriptor, &mut input);
            }
        }
        if plane.device.is_none() && plane.search.is_none() {
            match host.attach(plan) {
                Ok(device) => {
                    queue.watch(device);
                    plane.device = Some(device);
                }
                Err(error) => return Exit::Failed(format!("cannot configure the tunnel interface: {error}")),
            }
            let overhead = if plane.endpoint.is_ipv4() { 60 } else { 80 };
            let ceiling = host.link_mtu().min(1500).saturating_sub(overhead).max(SAFE_MTU);
            host.set_mtu(SAFE_MTU);
            plane.echo = echo_endpoint.clone().map(|endpoint| Echo::new(endpoint, &secret, ceiling));
            if plane.echo.is_none() {
                plane.inside = inside_target.map(|(source, destination)| Inside {
                    source,
                    destination,
                    identifier: u16::from_ne_bytes(random_bytes()),
                    token: random_bytes(),
                    watch: Watch::new(INSIDE_INTERVAL_MS, INSIDE_TIMEOUT_MS, INSIDE_MISSES),
                });
            }
            enter(status, "connected");
            next_tick = 0;
        }
    }
    plane.report(status, plan);
    Exit::Stopped
}

fn echo_endpoint(link: &Link, plan: &Plan) -> Option<Endpoint> {
    let (console, port) = link.response.server_info.echo_service()?;
    let dedicated = plan.echo_address.map(|(ip, _)| ip);
    let assigned = plan.ipv4.map(IpAddr::V4).into_iter().chain(plan.ipv6.map(IpAddr::V6));
    let client = dedicated.into_iter().chain(assigned).find(|ip| ip.is_ipv4() == console.is_ipv4())?;
    Some(Endpoint { client, console, port })
}

/// The console's DNS address of a family the tunnel has an address for.
fn inside_target(link: &Link, plan: &Plan) -> Option<(IpAddr, IpAddr)> {
    let own = [plan.ipv4.map(IpAddr::V4), plan.tunnel_ipv6().map(IpAddr::V6)];
    link.response.dns_addrs.iter().flatten().find_map(|console| {
        let source = own.into_iter().flatten().find(|ip| ip.is_ipv4() == console.is_ipv4())?;
        Some((source, *console))
    })
}

impl Dataplane<'_> {
    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn tick(&mut self, now: u64, host: &mut dyn Host) -> Result<(), Exit> {
        let has_moved = host.network_changed();
        if has_moved {
            let uplink = host.uplink();
            self.sockets.pin(uplink);
            self.gateway.follow(host.gateway(), uplink);
            self.dns_check_due = now;
            if self.device.is_some() {
                self.begin_search(now, ROAM_LIMIT_MS);
            }
        }
        if self.adaptive.should_suspend(host, has_moved) {
            return Err(Exit::Suspended);
        }
        self.gateway.hurry(self.search.is_some());
        self.gateway.tick();
        match self.tunnel.update_timers(&mut self.output) {
            TunnResult::WriteToNetwork(packet) => self.sockets.send(packet, self.endpoint),
            TunnResult::Err(_) if self.search.is_none() => self.begin_search(now, RECOVERY_LIMIT_MS),
            _ => {}
        }
        let is_offline = self.device.is_some() && self.is_offline();
        if let Some(search) = &mut self.search {
            if is_offline {
                search.deadline = search.deadline.max(now + ROAM_LIMIT_MS);
            }
            if now >= search.deadline {
                return Err(if self.device.is_some() { Exit::Lost } else { Exit::NoHandshake });
            }
            if now >= search.next_handshake {
                search.next_handshake = now + HANDSHAKE_RETRY_MS;
                self.broadcast_handshake();
            }
            return Ok(());
        }
        if now.saturating_sub(self.last_authentic) > SILENCE_LIMIT_MS {
            self.begin_search(now, RECOVERY_LIMIT_MS);
        }
        self.check_echo(now, host);
        self.check_inside(now);
        Ok(())
    }

    /// While the gateway does not answer, the console cannot either, so the tunnel waits for it instead of giving up.
    fn is_offline(&self) -> bool {
        self.gateway.verdict() == keepalive::Verdict::Unreachable
    }

    fn check_inside(&mut self, now: u64) {
        let Some(inside) = &mut self.inside else { return };
        let request = inside.watch.poll(now).map(|sequence| {
            ip_echo_request(inside.source, inside.destination, inside.identifier, sequence, &inside.token)
        });
        let is_dead = inside.watch.verdict(now) == keepalive::Verdict::Unreachable;
        if is_dead {
            inside.watch.restart();
        }
        if let Some(request) = request {
            self.send_through_tunnel(&request);
        }
        if is_dead && now.saturating_sub(self.last_authentic) >= RECENT_TRAFFIC_MS {
            self.begin_search(now, RECOVERY_LIMIT_MS);
        }
    }

    fn check_echo(&mut self, now: u64, host: &mut dyn Host) {
        let Some(echo) = &mut self.echo else { return };
        let step = echo.poll(now);
        if let Some(request) = step.packet {
            self.send_through_tunnel(&request);
        }
        if step.verdict == Verdict::Dead {
            if now.saturating_sub(self.last_authentic) < RECENT_TRAFFIC_MS {
                self.restart_echo(now);
            } else {
                self.begin_search(now, RECOVERY_LIMIT_MS);
            }
        }
        let mtu = self.echo.as_ref().map_or(SAFE_MTU, Echo::mtu);
        if mtu != self.applied_mtu {
            host.set_mtu(mtu);
            self.applied_mtu = mtu;
        }
    }

    fn restart_echo(&mut self, now: u64) {
        if let Some(echo) = &mut self.echo {
            echo.restart(now);
        }
        if let Some(inside) = &mut self.inside {
            inside.watch.restart();
        }
    }

    fn begin_search(&mut self, now: u64, limit: u64) {
        self.search = Some(Search { deadline: now + limit, next_handshake: now });
    }

    fn broadcast_handshake(&mut self) {
        if let TunnResult::WriteToNetwork(packet) = self.tunnel.format_handshake_initiation(&mut self.output, true) {
            self.sockets.send(packet, self.endpoint);
            for fallback in self.fallbacks.iter().filter(|fallback| **fallback != self.endpoint) {
                self.sockets.send(packet, *fallback);
            }
        }
    }

    fn send_through_tunnel(&mut self, packet: &[u8]) {
        if let TunnResult::WriteToNetwork(datagram) = self.tunnel.encapsulate(packet, &mut self.output) {
            self.sockets.send(datagram, self.endpoint);
        }
    }

    fn drain_device(&mut self, device: RawFd, input: &mut [u8]) {
        for _ in 0..PACKETS_PER_TURN {
            let length = unsafe { libc::read(device, input.as_mut_ptr().cast(), input.len()) };
            if length <= FRAME_HEADER as isize {
                return;
            }
            let packet = &input[FRAME_HEADER..length as usize];
            if !self.carries_ipv6 && packet[0] >> 4 == 6 {
                refuse(device, packet);
                continue;
            }
            self.send_through_tunnel(packet);
        }
    }

    fn drain_network(&mut self, descriptor: RawFd, input: &mut [u8]) {
        for _ in 0..PACKETS_PER_TURN {
            let Some(socket) = self.sockets.all().find(|socket| socket.as_raw_fd() == descriptor) else { return };
            let Some((length, from)) = receive(socket, input) else { return };
            self.accept(&input[..length], from);
        }
    }

    #[inline]
    fn accept(&mut self, datagram: &[u8], from: SocketAddr) {
        if is_stun(datagram) {
            self.responder.handle(datagram, from, &self.sockets);
            if !self.was_nominated && let Some(nominated) = self.responder.nominated() {
                self.was_nominated = true;
                self.endpoint = nominated;
            }
            return;
        }
        let mut pending = datagram;
        loop {
            match self.tunnel.decapsulate(None, pending, &mut self.output[FRAME_HEADER..]) {
                TunnResult::WriteToNetwork([COOKIE_REPLY, rest @ ..]) => {
                    let length = rest.len() + 1;
                    self.sockets.send(&self.output[FRAME_HEADER..FRAME_HEADER + length], from);
                    return;
                }
                TunnResult::WriteToNetwork(reply) => {
                    self.sockets.send(reply, from);
                    pending = &[];
                }
                TunnResult::WriteToTunnelV4(packet, source) => {
                    let length = packet.len();
                    self.deliver(length, source.into(), libc::AF_INET);
                    break;
                }
                TunnResult::WriteToTunnelV6(packet, source) => {
                    let length = packet.len();
                    self.deliver(length, source.into(), libc::AF_INET6);
                    break;
                }
                TunnResult::Done => break,
                TunnResult::Err(_) => return,
            }
        }
        self.confirm(from);
    }

    #[inline]
    fn confirm(&mut self, from: SocketAddr) {
        self.last_authentic = self.now();
        self.endpoint = from;
        if self.search.is_some() && self.tunnel.time_since_last_handshake().is_some() {
            self.search = None;
            self.restart_echo(self.last_authentic);
        }
    }

    #[inline]
    fn deliver(&mut self, length: usize, source: IpAddr, family: i32) {
        let now = self.now();
        let frame = &mut self.output[..FRAME_HEADER + length];
        if let Some(inside) = &mut self.inside
            && let Some(sequence) = ip_echo_reply(
                &frame[FRAME_HEADER..],
                inside.destination,
                inside.source,
                inside.identifier,
                &inside.token,
            )
        {
            inside.watch.answer(sequence, now);
            return;
        }
        if let Some(echo) = &mut self.echo
            && echo.receive(&frame[FRAME_HEADER..], now)
        {
            return;
        }
        if let Some(device) = self.device
            && self.routing.allows(source, &self.services)
        {
            frame[..FRAME_HEADER].copy_from_slice(&(family as u32).to_be_bytes()[..FRAME_HEADER]);
            unsafe { libc::write(device, frame.as_ptr().cast(), frame.len()) };
        }
    }

    fn report(&mut self, status: &Mutex<Status>, plan: &Plan) {
        let (_, sent, received, _, _) = self.tunnel.stats();
        let (sent, received) = (sent as u64, received as u64);
        let (reported_sent, reported_received) = std::mem::replace(&mut self.reported_bytes, (sent, received));
        let mut status = status.lock().unwrap_or_else(PoisonError::into_inner);
        status.endpoint = Some(self.endpoint);
        status.address = plan.ipv4;
        status.ipv6_address = plan.tunnel_ipv6();
        status.mtu = self.applied_mtu;
        status.sent_bytes += sent - reported_sent;
        status.received_bytes += received - reported_received;
        if self.device.is_some() {
            status.state = match &self.search {
                None => "connected",
                Some(_) if self.is_offline() => "offline",
                Some(_) => "recovering",
            };
            status.last_error = None;
        }
    }
}

/// Without an IPv6 address the console would get the packet with this computer's own IPv6 address, so it stays here.
#[cold]
fn refuse(device: RawFd, packet: &[u8]) {
    let Some(reply) = refuse_ipv6(packet) else { return };
    let header = &(libc::AF_INET6 as u32).to_be_bytes()[..FRAME_HEADER];
    let frame = [header, &reply].concat();
    unsafe { libc::write(device, frame.as_ptr().cast(), frame.len()) };
}

fn receive(socket: &UdpSocket, buffer: &mut [u8]) -> Option<(usize, SocketAddr)> {
    socket.recv_from(buffer).ok()
}

struct EventQueue(Vec<libc::pollfd>);

impl EventQueue {
    fn watch(&mut self, descriptor: RawFd) {
        self.0.push(libc::pollfd { fd: descriptor, events: libc::POLLIN, revents: 0 });
    }

    fn wait(&mut self, milliseconds: u64) -> impl Iterator<Item = RawFd> {
        unsafe { libc::poll(self.0.as_mut_ptr(), self.0.len() as libc::nfds_t, milliseconds as i32) };
        self.0.iter().filter(|entry| entry.revents != 0).map(|entry| entry.fd)
    }
}
