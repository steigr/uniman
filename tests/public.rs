use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};
use uniman::facts::ConsoleFacts;
use uniman::keepalive::Gateway;
use uniman::public::{
    Comparison, Kinship, NatPmp, Source, compare, external_address_reply, external_address_request, shares_prefix,
};
use uniman::system::Cidr;
use uniman::uplink::Uplink;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn networks(texts: &[&str]) -> Vec<Cidr> {
    texts.iter().map(|text| text.parse().unwrap()).collect()
}

fn console() -> ConsoleFacts {
    ConsoleFacts {
        lan_addresses: vec![ip("192.168.1.1"), ip("2001:db8:1:2::1")],
        ipv6_prefixes: networks(&["2001:db8:1:2::/64"]),
        dns: vec![ip("192.168.1.1")],
        public_addresses: vec![ip("203.0.113.7")],
        seen: 0,
        fingerprint: None,
    }
}

fn found(kinship: Kinship, source: Source) -> Comparison {
    Comparison { kinship, source: Some(source) }
}

const HOME: &[&str] = &["192.168.1.0/24", "2001:db8:1:2::/64", "fe80::/64", "fd00::/64"];
const AWAY: &[&str] = &["10.0.0.0/24", "2001:db8:9::/64"];

#[test]
fn an_address_in_the_console_prefix_is_its_lan() {
    assert!(shares_prefix(&networks(HOME), &console().ipv6_prefixes));
    assert!(shares_prefix(&networks(&["2001:db8:1:2::20/128"]), &console().ipv6_prefixes));
    assert!(!shares_prefix(&networks(&["2001:db8:1:3::/64"]), &console().ipv6_prefixes));
    assert!(!shares_prefix(&networks(AWAY), &console().ipv6_prefixes));
}

#[test]
fn the_ipv6_prefix_beats_everything_else() {
    let external = Some(Ipv4Addr::new(198, 51, 100, 1));
    assert_eq!(compare(&networks(HOME), external, &[], &console()), found(Kinship::SamePrefix, Source::Ipv6Prefix));
}

#[test]
fn the_gateway_tells_the_same_nat_or_another_one() {
    let home = Some(Ipv4Addr::new(203, 0, 113, 7));
    let elsewhere = Some(Ipv4Addr::new(198, 51, 100, 1));
    let ipv4_only = networks(&["192.168.1.0/24"]);
    assert_eq!(compare(&ipv4_only, home, &[ip("198.51.100.1")], &console()), found(Kinship::SameNat, Source::Gateway));
    assert_eq!(compare(&ipv4_only, elsewhere, &[ip("203.0.113.7")], &console()), found(Kinship::Different, Source::Gateway));
}

#[test]
fn stun_only_decides_when_the_gateway_does_not_answer() {
    let ipv4_only = networks(&["192.168.1.0/24"]);
    let stun = [ip("2001:db8:1:2::20"), ip("203.0.113.7")];
    assert_eq!(compare(&ipv4_only, None, &stun, &console()), found(Kinship::SameNat, Source::Stun));
    assert_eq!(compare(&ipv4_only, None, &[ip("198.51.100.1")], &console()), found(Kinship::Different, Source::Stun));
}

#[test]
fn another_global_prefix_is_different_when_nothing_else_is_known() {
    assert_eq!(compare(&networks(AWAY), None, &[], &console()), found(Kinship::Different, Source::Ipv6Prefix));
    let unique_local_only = networks(&["10.0.0.0/24", "fd00::/64"]);
    assert_eq!(compare(&unique_local_only, None, &[], &console()), Comparison { kinship: Kinship::Unknown, source: None });
}

#[test]
fn nothing_is_known_without_the_console_public_address() {
    let facts = ConsoleFacts { public_addresses: vec![], ipv6_prefixes: vec![], ..console() };
    let external = Some(Ipv4Addr::new(203, 0, 113, 7));
    let outcome = compare(&networks(AWAY), external, &[ip("203.0.113.7")], &facts);
    assert_eq!(outcome, Comparison { kinship: Kinship::Unknown, source: None });
}

fn nat_pmp_reply(result: u16, address: [u8; 4]) -> Vec<u8> {
    let mut reply = vec![0, 128];
    reply.extend(result.to_be_bytes());
    reply.extend(1_234u32.to_be_bytes());
    reply.extend(address);
    reply
}

#[test]
fn reads_the_external_address_from_a_nat_pmp_reply() {
    assert_eq!(external_address_request(), [0, 0]);
    assert_eq!(external_address_reply(&nat_pmp_reply(0, [203, 0, 113, 7])), Some(Ipv4Addr::new(203, 0, 113, 7)));
    assert_eq!(external_address_reply(&nat_pmp_reply(3, [203, 0, 113, 7])), None);
    assert_eq!(external_address_reply(&nat_pmp_reply(0, [0, 0, 0, 0])), None);
    assert_eq!(external_address_reply(&nat_pmp_reply(0, [203, 0, 113, 7])[..11]), None);
    let mut other_opcode = nat_pmp_reply(0, [203, 0, 113, 7]);
    other_opcode[1] = 129;
    assert_eq!(external_address_reply(&other_opcode), None);
    let mut pcp = nat_pmp_reply(0, [203, 0, 113, 7]);
    pcp[0] = 2;
    assert_eq!(external_address_reply(&pcp), None);
}

/// Answers NAT-PMP questions on 127.0.0.1 with `address`.
fn fake_gateway(address: [u8; 4]) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buffer = [0; 64];
        while let Ok((length, from)) = socket.recv_from(&mut buffer) {
            if buffer[..length] == [0, 0] {
                socket.send_to(&nat_pmp_reply(0, address), from).unwrap();
            }
        }
    });
    port
}

#[test]
fn asks_the_gateway_for_its_external_address() {
    let mut nat_pmp = NatPmp::on_port(fake_gateway([203, 0, 113, 7]));
    nat_pmp.follow(Gateway::At(ip("127.0.0.1")), Uplink::default());
    let deadline = Instant::now() + Duration::from_secs(3);
    while nat_pmp.external().is_none() && Instant::now() < deadline {
        nat_pmp.tick();
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(nat_pmp.external(), Some(Ipv4Addr::new(203, 0, 113, 7)));
    nat_pmp.follow(Gateway::At(ip("127.0.0.2")), Uplink::default());
    assert_eq!(nat_pmp.external(), None, "another gateway starts over");
    nat_pmp.follow(Gateway::At(ip("fe80::1")), Uplink::default());
    nat_pmp.tick();
    assert_eq!(nat_pmp.external(), None);
}

#[test]
#[ignore = "needs a gateway with NAT-PMP, and on macOS a test binary allowed on the local network"]
fn the_gateway_of_this_network_tells_its_external_address() {
    use uniman::client::Host;
    let mut host = uniman::platform::SystemHost::default();
    host.uplink();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut external = None;
    while external.is_none() && Instant::now() < deadline {
        external = host.external_address();
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(external.is_some());
}
