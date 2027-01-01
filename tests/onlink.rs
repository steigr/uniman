use socket2::{Domain, Protocol, Socket, Type};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use uniman::keepalive::{Gateway, echo_request};
use uniman::onlink::{Answer, ConsoleWatch, Reach, on_link, read_answer};
use uniman::system::Cidr;
use uniman::uplink::Uplink;

const TOKEN: [u8; 8] = *b"uniman!!";
const IDENTIFIER: u16 = 0x4242;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn network(text: &str) -> Cidr {
    text.parse().unwrap()
}

fn ipv4_header(protocol: u8, ttl: u8, source: &str, destination: &str, payload: usize) -> Vec<u8> {
    let (IpAddr::V4(source), IpAddr::V4(destination)) = (ip(source), ip(destination)) else { unreachable!() };
    let mut header = vec![0x45, 0];
    header.extend((20 + payload as u16).to_be_bytes());
    header.extend([0, 0, 0, 0, ttl, protocol, 0, 0]);
    header.extend(source.octets());
    header.extend(destination.octets());
    header
}

fn ipv6_header(next: u8, hops: u8, source: &str, destination: &str, payload: usize) -> Vec<u8> {
    let (IpAddr::V6(source), IpAddr::V6(destination)) = (ip(source), ip(destination)) else { unreachable!() };
    let mut header = vec![0x60, 0, 0, 0];
    header.extend((payload as u16).to_be_bytes());
    header.extend([next, hops]);
    header.extend(source.octets());
    header.extend(destination.octets());
    header
}

fn reply_to(request: &[u8], kind: u8) -> Vec<u8> {
    let mut reply = request.to_vec();
    reply[0] = kind;
    reply
}

/// A Time Exceeded from `router` that quotes `quoted` bytes of the ICMP part of a ping from `me` to `target`.
fn expired_v4(router: &str, me: &str, target: &str, sequence: u16, quoted: usize) -> Vec<u8> {
    let ping = echo_request(false, IDENTIFIER, sequence, &TOKEN);
    let mut message = vec![11, 0, 0, 0, 0, 0, 0, 0];
    message.extend(ipv4_header(1, 1, me, target, ping.len()));
    message.extend(&ping[..quoted]);
    let mut datagram = ipv4_header(1, 64, router, me, message.len());
    datagram.extend(message);
    datagram
}

#[test]
fn pings_only_addresses_on_the_uplink_networks() {
    let addresses = [ip("192.168.1.1"), ip("10.0.0.1"), ip("2001:db8:1:2::1"), ip("2001:db8:9::1"), ip("192.168.1.1")];
    let networks = [network("192.168.1.0/24"), network("2001:db8:1:2::/64")];
    assert_eq!(on_link(&addresses, &networks), [ip("192.168.1.1"), ip("2001:db8:1:2::1")]);
    assert!(on_link(&addresses, &[]).is_empty());
}

#[test]
fn reads_the_ttl_of_an_echo_reply_from_the_system_or_the_header() {
    let (console, me) = ("192.168.1.1", "192.168.1.20");
    let reply = reply_to(&echo_request(false, IDENTIFIER, 7, &TOKEN), 0);
    let answer = read_answer(&reply, ip(console), ip(console), IDENTIFIER, &TOKEN, Some(64));
    assert_eq!(answer, Some(Answer::Echo { sequence: 7, ttl: Some(64) }));
    let mut with_header = ipv4_header(1, 63, console, me, reply.len());
    with_header.extend(&reply);
    let answer = read_answer(&with_header, ip(console), ip(console), IDENTIFIER, &TOKEN, None);
    assert_eq!(answer, Some(Answer::Echo { sequence: 7, ttl: Some(63) }));
    assert_eq!(read_answer(&reply, ip(console), ip(console), IDENTIFIER, &TOKEN, None), Some(Answer::Echo { sequence: 7, ttl: None }));
}

#[test]
fn ignores_replies_from_elsewhere_and_to_other_pings() {
    let reply = reply_to(&echo_request(false, IDENTIFIER, 7, &TOKEN), 0);
    let console = ip("192.168.1.1");
    assert_eq!(read_answer(&reply, ip("192.168.1.9"), console, IDENTIFIER, &TOKEN, None), None);
    assert_eq!(read_answer(&reply, console, console, IDENTIFIER, b"someone!", None), None);
    let request = echo_request(false, IDENTIFIER, 7, &TOKEN);
    assert_eq!(read_answer(&request, console, console, IDENTIFIER, &TOKEN, None), None);
}

#[test]
fn a_router_that_returns_the_ping_shows_the_console_is_behind_it() {
    let datagram = expired_v4("10.0.0.1", "10.0.0.20", "192.168.1.1", 3, 16);
    let answer = read_answer(&datagram, ip("10.0.0.1"), ip("192.168.1.1"), IDENTIFIER, &TOKEN, None);
    assert_eq!(answer, Some(Answer::Expired { sequence: 3, router: ip("10.0.0.1") }));
}

#[test]
fn a_router_that_quotes_only_the_icmp_header_is_matched_by_the_identifier() {
    let datagram = expired_v4("10.0.0.1", "10.0.0.20", "192.168.1.1", 3, 8);
    let answer = read_answer(&datagram, ip("10.0.0.1"), ip("192.168.1.1"), IDENTIFIER, &TOKEN, None);
    assert_eq!(answer, Some(Answer::Expired { sequence: 3, router: ip("10.0.0.1") }));
    assert_eq!(read_answer(&datagram, ip("10.0.0.1"), ip("192.168.1.1"), 0x1111, &TOKEN, None), None);
}

#[test]
fn a_returned_ping_to_another_address_is_not_ours() {
    let datagram = expired_v4("10.0.0.1", "10.0.0.20", "192.168.7.7", 3, 16);
    assert_eq!(read_answer(&datagram, ip("10.0.0.1"), ip("192.168.1.1"), IDENTIFIER, &TOKEN, None), None);
    let mut other_error = expired_v4("10.0.0.1", "10.0.0.20", "192.168.1.1", 3, 16);
    other_error[20] = 3;
    assert_eq!(read_answer(&other_error, ip("10.0.0.1"), ip("192.168.1.1"), IDENTIFIER, &TOKEN, None), None);
}

#[test]
fn reads_ipv6_replies_and_returned_pings() {
    let (console, me, router) = ("2001:db8:1:2::1", "2001:db8:5::20", "2001:db8:5::1");
    let ping = echo_request(true, IDENTIFIER, 9, &TOKEN);
    let reply = reply_to(&ping, 129);
    let answer = read_answer(&reply, ip(console), ip(console), IDENTIFIER, &TOKEN, Some(64));
    assert_eq!(answer, Some(Answer::Echo { sequence: 9, ttl: Some(64) }));
    let mut expired = vec![3, 0, 0, 0, 0, 0, 0, 0];
    expired.extend(ipv6_header(58, 1, me, console, ping.len()));
    expired.extend(&ping);
    let answer = read_answer(&expired, ip(router), ip(console), IDENTIFIER, &TOKEN, Some(64));
    assert_eq!(answer, Some(Answer::Expired { sequence: 9, router: ip(router) }));
    assert_eq!(read_answer(&expired, ip(router), ip("2001:db8:1:2::9"), IDENTIFIER, &TOKEN, None), None);
}

fn can_ping_without_root() -> bool {
    Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))
        .or_else(|_| Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)))
        .is_ok()
}

#[test]
fn an_address_on_the_link_answers_with_its_ttl() {
    if !can_ping_without_root() {
        eprintln!("skipped: this system does not let the tests ping");
        return;
    }
    let (local, elsewhere) = (ip("127.0.0.1"), ip("192.0.2.1"));
    let mut watch = ConsoleWatch::default();
    watch.follow_on(&[local, elsewhere], &[network("127.0.0.0/8")], Uplink::default());
    let deadline = Instant::now() + Duration::from_secs(3);
    let sightings = loop {
        watch.tick();
        let sightings = watch.sightings(Gateway::At(local));
        if matches!(sightings[0].reach, Reach::OnLink { .. }) || Instant::now() > deadline {
            break sightings;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(sightings[0].reach, Reach::OnLink { ttl: Some(64) });
    assert!(sightings[0].is_gateway);
    assert_eq!((sightings[1].address, sightings[1].reach, sightings[1].is_gateway), (elsewhere, Reach::Unknown, false));
}

#[test]
#[ignore = "needs a network with a default gateway that answers pings"]
fn the_default_gateway_answers_on_the_link_and_other_addresses_are_skipped() {
    use uniman::client::Host;
    let mut host = uniman::platform::SystemHost::default();
    host.uplink();
    let Gateway::At(gateway) = host.gateway() else { panic!("no default gateway") };
    let deadline = Instant::now() + Duration::from_secs(3);
    let sightings = loop {
        let sightings = host.reach(&[gateway, ip("192.0.2.1")]);
        if sightings[0].reach != Reach::Unknown || Instant::now() > deadline {
            break sightings;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    eprintln!("{sightings:?}");
    assert!(matches!(sightings[0].reach, Reach::OnLink { ttl: Some(_) }));
    assert!(sightings[0].is_gateway);
    assert_eq!(sightings[1].reach, Reach::Unknown);
}
