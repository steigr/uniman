//! Just enough of the DNS wire format to ask one server one question without the system's resolver, which a full
//! tunnel sends into the tunnel.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const A: u16 = 1;
pub const PTR: u16 = 12;
pub const AAAA: u16 = 28;
pub const NO_ERROR: u8 = 0;
pub const NAME_ERROR: u8 = 3;

const HEADER: usize = 12;
const INTERNET: u16 = 1;
const RECURSION_DESIRED: u16 = 0x0100;
const IS_REPLY: u16 = 0x8000;
const IS_AUTHORITATIVE: u16 = 0x0400;
const OPCODE: u16 = 0x7800;
const POINTER: u8 = 0xc0;
const LONGEST_LABEL: usize = 63;
const LONGEST_NAME: usize = 255;
const MOST_JUMPS: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    pub code: u8,
    pub is_authoritative: bool,
    /// The answers about the name that was asked for.
    pub records: Vec<Record>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub kind: u16,
    pub ttl: u32,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Name(String),
    Address(IpAddr),
    Other,
}

/// The name under which DNS keeps the names of `ip`, such as `1.1.168.192.in-addr.arpa`.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(ip) => {
            let nibbles = ip.octets().iter().rev().map(|byte| format!("{:x}.{:x}.", byte & 0x0f, byte >> 4)).collect::<String>();
            format!("{nibbles}ip6.arpa")
        }
    }
}

/// A query for the `kind` records of `name`, or None when `name` cannot be written as a DNS name.
pub fn query(id: u16, name: &str, kind: u16) -> Option<Vec<u8>> {
    let mut message = id.to_be_bytes().to_vec();
    message.extend(RECURSION_DESIRED.to_be_bytes());
    message.extend([0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > LONGEST_LABEL {
            return None;
        }
        message.push(label.len() as u8);
        message.extend(label.as_bytes());
    }
    message.push(0);
    if message.len() - HEADER > LONGEST_NAME {
        return None;
    }
    message.extend(kind.to_be_bytes());
    message.extend(INTERNET.to_be_bytes());
    Some(message)
}

/// The reply to the query `id` for the `kind` records of `name`, with the answers about `name` itself.
pub fn parse_reply(packet: &[u8], id: u16, name: &str, kind: u16) -> Option<Reply> {
    let word = |at: usize| Some(u16::from_be_bytes(packet.get(at..at + 2)?.try_into().ok()?));
    let flags = word(2)?;
    if word(0)? != id || flags & IS_REPLY == 0 || flags & OPCODE != 0 || word(4)? != 1 {
        return None;
    }
    let (question, mut offset) = read_name(packet, HEADER)?;
    if !question.eq_ignore_ascii_case(name.trim_end_matches('.')) || word(offset)? != kind || word(offset + 2)? != INTERNET {
        return None;
    }
    offset += 4;
    let mut records = vec![];
    for _ in 0..word(6)? {
        let (owner, next) = read_name(packet, offset)?;
        let (record_kind, class) = (word(next)?, word(next + 2)?);
        let ttl = u32::from_be_bytes(packet.get(next + 4..next + 8)?.try_into().ok()?);
        let length = usize::from(word(next + 8)?);
        let data = next + 10;
        let bytes = packet.get(data..data + length)?;
        offset = data + length;
        if class != INTERNET || !owner.eq_ignore_ascii_case(&question) {
            continue;
        }
        let value = match (record_kind, length) {
            (PTR, _) => read_name(packet, data).map_or(Value::Other, |(name, _)| Value::Name(name)),
            (A, 4) => Value::Address(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into()),
            (AAAA, 16) => Value::Address(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into()),
            _ => Value::Other,
        };
        records.push(Record { kind: record_kind, ttl, value });
    }
    Some(Reply { code: (flags & 0x000f) as u8, is_authoritative: flags & IS_AUTHORITATIVE != 0, records })
}

/// The name at `offset`, following compression pointers, and where what follows the name starts.
fn read_name(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = vec![];
    let mut end = None;
    let mut length = 0;
    for _ in 0..MOST_JUMPS {
        loop {
            let size = *packet.get(offset)?;
            if size & POINTER == POINTER {
                let target = usize::from(u16::from_be_bytes([size & !POINTER, *packet.get(offset + 1)?]));
                end.get_or_insert(offset + 2);
                offset = target;
                break;
            }
            if size & POINTER != 0 {
                return None;
            }
            if size == 0 {
                return Some((labels.join("."), end.unwrap_or(offset + 1)));
            }
            let label = packet.get(offset + 1..offset + 1 + usize::from(size))?;
            length += label.len() + 1;
            if length > LONGEST_NAME {
                return None;
            }
            labels.push(String::from_utf8_lossy(label).into_owned());
            offset += 1 + usize::from(size);
        }
    }
    None
}
