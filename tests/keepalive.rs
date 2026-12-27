use std::net::IpAddr;
use uniman::keepalive::{Verdict, Watch, echo_reply, echo_request, ip_echo_reply, ip_echo_request};

const TOKEN: [u8; 8] = *b"uniman!!";

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 =
        bytes.chunks(2).map(|pair| u32::from(pair[0]) << 8 | u32::from(pair.get(1).copied().unwrap_or(0))).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn a_target_that_never_answered_stays_unknown() {
    let mut watch = Watch::new(1_000, 500, 3);
    for now in (0..10_000).step_by(100) {
        watch.poll(now);
    }
    assert_eq!(watch.verdict(10_000), Verdict::Unknown);
}

#[test]
fn a_target_that_stops_answering_becomes_unreachable() {
    let mut watch = Watch::new(1_000, 500, 3);
    let sequence = watch.poll(0).unwrap();
    assert!(watch.answer(sequence, 20));
    assert_eq!(watch.verdict(20), Verdict::Reachable);
    assert_eq!(watch.poll(500), None);
    let mut now = 1_000;
    while watch.verdict(now) != Verdict::Unreachable {
        watch.poll(now);
        now += 100;
        assert!(now < 5_000, "three misses must make it unreachable");
    }
    let sequence = (0..).find_map(|step| watch.poll(now + step * 100)).unwrap();
    assert!(watch.answer(sequence, now + 1_000));
    assert_eq!(watch.verdict(now + 1_000), Verdict::Reachable);
}

#[test]
fn an_old_answer_needs_confirming_and_late_answers_do_not_count() {
    let mut watch = Watch::new(10_000, 1_000, 3);
    let first = watch.poll(0).unwrap();
    assert!(watch.answer(first, 10));
    assert_eq!(watch.verdict(30_000), Verdict::Pending);
    let second = watch.poll(30_000).unwrap();
    assert!(!watch.answer(first, 30_010));
    assert_eq!(watch.poll(31_000), None);
    assert!(!watch.answer(second, 31_100));
    watch.set_interval(1_000);
    assert!(watch.poll(31_100).is_some());
}

#[test]
fn restarting_forgets_misses_but_not_the_answer() {
    let mut watch = Watch::new(100, 100, 1);
    let sequence = watch.poll(0).unwrap();
    watch.answer(sequence, 1);
    watch.poll(100);
    watch.poll(200);
    assert_eq!(watch.verdict(200), Verdict::Unreachable);
    watch.restart();
    assert_eq!(watch.verdict(500), Verdict::Pending);
    assert!(watch.poll(500).is_some());
}

#[test]
fn builds_a_valid_ipv4_echo_request() {
    let request = echo_request(false, 0x1234, 7, &TOKEN);
    assert_eq!(request[..2], [8, 0]);
    assert_eq!(request[4..8], [0x12, 0x34, 0, 7]);
    assert_eq!(checksum(&request), 0);
}

#[test]
fn reads_replies_with_and_without_an_ip_header() {
    let mut reply = echo_request(false, 0, 9, &TOKEN);
    reply[0] = 0;
    assert_eq!(echo_reply(&reply, false, &TOKEN), Some(9));
    let mut with_header = vec![0x45, 0, 0, 36, 0, 0, 0, 0, 64, 1, 0, 0, 192, 168, 1, 1, 192, 168, 1, 2];
    with_header.extend(&reply);
    assert_eq!(echo_reply(&with_header, false, &TOKEN), Some(9));
    assert_eq!(echo_reply(&reply, false, b"someone!"), None);
    let request = echo_request(false, 0, 9, &TOKEN);
    assert_eq!(echo_reply(&request, false, &TOKEN), None);
    let mut ipv6 = echo_request(true, 0, 3, &TOKEN);
    ipv6[0] = 129;
    assert_eq!(echo_reply(&ipv6, true, &TOKEN), Some(3));
}

fn answer(request: &[u8], is_ipv6: bool) -> Vec<u8> {
    let mut reply = request.to_vec();
    let (addresses, message, kind) = if is_ipv6 { (8..40, 40, 129) } else { (12..20, 20, 0) };
    let half = (addresses.end - addresses.start) / 2;
    let (source, destination) = request[addresses.clone()].split_at(half);
    reply[addresses].copy_from_slice(&[destination, source].concat());
    reply[message] = kind;
    reply
}

#[test]
fn ipv4_ping_through_the_tunnel_round_trips() {
    let (client, console) = (ip("192.168.2.2"), ip("192.168.2.1"));
    let request = ip_echo_request(client, console, 0xbeef, 5, &TOKEN);
    assert_eq!(request.len(), 20 + 8 + TOKEN.len());
    assert_eq!(checksum(&request[..20]), 0);
    assert_eq!(checksum(&request[20..]), 0);
    let reply = answer(&request, false);
    assert_eq!(ip_echo_reply(&reply, console, client, 0xbeef, &TOKEN), Some(5));
    assert_eq!(ip_echo_reply(&reply, console, client, 0xbeee, &TOKEN), None);
    assert_eq!(ip_echo_reply(&reply, ip("192.168.2.9"), client, 0xbeef, &TOKEN), None);
    assert_eq!(ip_echo_reply(&request, client, console, 0xbeef, &TOKEN), None);
}

#[test]
fn ipv6_ping_through_the_tunnel_carries_the_pseudo_header_checksum() {
    let (client, console) = (ip("fd00::2"), ip("fd00::1"));
    let request = ip_echo_request(client, console, 1, 2, &TOKEN);
    assert_eq!(request[6], 58);
    let length = u32::from(u16::from_be_bytes([request[4], request[5]]));
    let mut pseudo = request[8..40].to_vec();
    pseudo.extend((length).to_be_bytes());
    pseudo.extend([0, 0, 0, 58]);
    pseudo.extend(&request[40..]);
    assert_eq!(checksum(&pseudo), 0);
    let reply = answer(&request, true);
    assert_eq!(ip_echo_reply(&reply, console, client, 1, &TOKEN), Some(2));
    assert_eq!(ip_echo_reply(&reply, console, ip("192.168.2.2"), 1, &TOKEN), None);
}
