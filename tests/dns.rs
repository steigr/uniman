use std::net::IpAddr;
use uniman::dns::{A, AAAA, NAME_ERROR, NO_ERROR, PTR, Record, Reply, Value, parse_reply, query, reverse_name};

/// What a UniFi gateway answered when asked for the name of its own address 192.168.178.1 with query id 0x1234.
const RECORDED: &str = "123485800001000100000000013103313738033136380331393207696e2d61646472046172706100000c0001c00c000c000100000000000705756e69666900";
const QUESTION: &str = "1.178.168.192.in-addr.arpa";

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len()).step_by(2).map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap()).collect()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// A reply to `query` with `code` and the records after it, as (owner pointer, type, ttl, data).
fn reply_to(question: &[u8], code: u8, records: &[(u16, u16, u32, Vec<u8>)]) -> Vec<u8> {
    let mut reply = question.to_vec();
    reply[2] = 0x85;
    reply[3] = 0x80 | code;
    reply[7] = records.len() as u8;
    for (owner, kind, ttl, data) in records {
        reply.extend(owner.to_be_bytes());
        reply.extend(kind.to_be_bytes());
        reply.extend([0, 1]);
        reply.extend(ttl.to_be_bytes());
        reply.extend((data.len() as u16).to_be_bytes());
        reply.extend(data);
    }
    reply
}

#[test]
fn names_the_reverse_records_of_both_families() {
    assert_eq!(reverse_name(ip("192.168.178.1")), QUESTION);
    assert_eq!(
        reverse_name(ip("2001:db8::1")),
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
    );
}

#[test]
fn asks_the_way_the_recorded_gateway_understood() {
    let asked = query(0x1234, QUESTION, PTR).unwrap();
    let recorded = bytes(RECORDED);
    assert_eq!(asked[..4], [0x12, 0x34, 0x01, 0x00]);
    assert_eq!(asked[4..12], [0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(asked[12..], recorded[12..asked.len()]);
}

#[test]
fn reads_the_recorded_answer() {
    let reply = parse_reply(&bytes(RECORDED), 0x1234, QUESTION, PTR).unwrap();
    assert_eq!(
        reply,
        Reply {
            code: NO_ERROR,
            is_authoritative: true,
            records: vec![Record { kind: PTR, ttl: 0, value: Value::Name("unifi".into()) }]
        }
    );
}

#[test]
fn ignores_replies_to_other_questions() {
    let recorded = bytes(RECORDED);
    assert_eq!(parse_reply(&recorded, 0x4321, QUESTION, PTR), None);
    assert_eq!(parse_reply(&recorded, 0x1234, "2.178.168.192.in-addr.arpa", PTR), None);
    assert_eq!(parse_reply(&recorded, 0x1234, QUESTION, A), None);
    assert_eq!(parse_reply(&query(0x1234, QUESTION, PTR).unwrap(), 0x1234, QUESTION, PTR), None);
    assert_eq!(parse_reply(&recorded[..40], 0x1234, QUESTION, PTR), None);
    assert!(parse_reply(&recorded, 0x1234, &QUESTION.to_uppercase(), PTR).is_some());
}

#[test]
fn a_name_error_has_no_records() {
    let question = query(7, QUESTION, PTR).unwrap();
    let reply = parse_reply(&reply_to(&question, NAME_ERROR, &[]), 7, QUESTION, PTR).unwrap();
    assert_eq!((reply.code, reply.records), (NAME_ERROR, vec![]));
}

#[test]
fn reads_addresses_and_skips_records_about_other_names() {
    let question = query(9, "console.home.arpa", A).unwrap();
    let records = [
        (0xc00c, A, 60, vec![192, 168, 1, 1]),
        (0xc00c, AAAA, 60, ip_bytes("2001:db8::1")),
        (0xc014, A, 60, vec![10, 0, 0, 1]),
    ];
    let reply = parse_reply(&reply_to(&question, NO_ERROR, &records), 9, "console.home.arpa", A).unwrap();
    let values: Vec<Value> = reply.records.into_iter().map(|record| record.value).collect();
    assert_eq!(values, [Value::Address(ip("192.168.1.1")), Value::Address(ip("2001:db8::1"))]);
}

fn ip_bytes(text: &str) -> Vec<u8> {
    match ip(text) {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

#[test]
fn a_name_that_points_at_itself_is_rejected() {
    let question = query(5, QUESTION, PTR).unwrap();
    let mut reply = reply_to(&question, NO_ERROR, &[(0xc00c, PTR, 0, vec![])]);
    let data = reply.len();
    reply.extend([0xc0, data as u8]);
    let length = reply.len() - data;
    reply[data - 2..data].copy_from_slice(&(length as u16).to_be_bytes());
    let parsed = parse_reply(&reply, 5, QUESTION, PTR).unwrap();
    assert_eq!(parsed.records[0].value, Value::Other);
}

#[test]
fn refuses_names_dns_cannot_carry() {
    assert!(query(1, &"a".repeat(64), A).is_none());
    assert!(query(1, "a..b", A).is_none());
    assert!(query(1, &vec!["a".repeat(63); 5].join("."), A).is_none());
    assert!(query(1, "console.home.arpa.", A).is_some());
}
