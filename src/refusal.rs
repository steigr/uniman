use crate::echo::{fold, sum};

const IPV6_HEADER: usize = 40;
const ICMPV6: u8 = 58;
const DESTINATION_UNREACHABLE: u8 = 1;
const ADMINISTRATIVELY_PROHIBITED: u8 = 1;
const FIRST_INFORMATIONAL_TYPE: u8 = 128;
const MINIMUM_MTU: usize = 1280;

/// Answers an IPv6 packet the tunnel cannot carry, so programs give up at once and fall back to IPv4
/// instead of sending it past the tunnel or waiting for a timeout.
pub fn refuse_ipv6(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < IPV6_HEADER || packet[0] >> 4 != 6 {
        return None;
    }
    let (source, destination) = (&packet[8..24], &packet[24..40]);
    let is_unspecified = source.iter().all(|byte| *byte == 0);
    let is_multicast = |address: &[u8]| address[0] == 0xff;
    let is_error = packet[6] == ICMPV6 && packet.get(IPV6_HEADER).is_some_and(|kind| *kind < FIRST_INFORMATIONAL_TYPE);
    if is_unspecified || is_multicast(source) || is_multicast(destination) || is_error {
        return None;
    }
    let quoted = &packet[..packet.len().min(MINIMUM_MTU - IPV6_HEADER - 8)];
    let length = (8 + quoted.len()) as u16;
    let mut reply = Vec::with_capacity(IPV6_HEADER + usize::from(length));
    reply.extend([0x60, 0, 0, 0]);
    reply.extend(length.to_be_bytes());
    reply.extend([ICMPV6, 64]);
    reply.extend(destination);
    reply.extend(source);
    reply.extend([DESTINATION_UNREACHABLE, ADMINISTRATIVELY_PROHIBITED, 0, 0, 0, 0, 0, 0]);
    reply.extend(quoted);
    let pseudo_header = sum(&reply[8..IPV6_HEADER]) + u32::from(length) + u32::from(ICMPV6);
    let checksum = !fold(pseudo_header + sum(&reply[IPV6_HEADER..]));
    reply[IPV6_HEADER + 2..IPV6_HEADER + 4].copy_from_slice(&checksum.to_be_bytes());
    Some(reply)
}
