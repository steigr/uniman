use std::net::Ipv6Addr;
use uniman::refusal::refuse_ipv6;

fn packet(source: &str, destination: &str, next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend((payload.len() as u16).to_be_bytes());
    packet.extend([next_header, 64]);
    packet.extend(source.parse::<Ipv6Addr>().unwrap().octets());
    packet.extend(destination.parse::<Ipv6Addr>().unwrap().octets());
    packet.extend(payload);
    packet
}

fn checksum_is_valid(reply: &[u8]) -> bool {
    let words = |bytes: &[u8]| -> u32 {
        bytes.chunks(2).map(|pair| u32::from(pair[0]) << 8 | u32::from(pair.get(1).copied().unwrap_or(0))).sum()
    };
    let mut total = words(&reply[8..40]) + (reply.len() as u32 - 40) + 58 + words(&reply[40..]);
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    total == 0xffff
}

#[test]
fn refuses_with_a_valid_unreachable_message_to_the_sender() {
    let syn = packet("2001:db8::2", "2606:4700::1", 6, &[0xc0, 0x01, 0, 80, 1, 2, 3, 4, 0, 0, 0, 0, 0x50, 0x02]);
    let reply = refuse_ipv6(&syn).unwrap();
    assert_eq!(reply[0] >> 4, 6);
    assert_eq!(usize::from(u16::from_be_bytes([reply[4], reply[5]])), reply.len() - 40);
    assert_eq!(reply[6], 58);
    assert_eq!(reply[8..24], syn[24..40], "comes from the unreachable destination");
    assert_eq!(reply[24..40], syn[8..24], "goes back to the sender");
    assert_eq!(reply[40..42], [1, 1], "destination unreachable, administratively prohibited");
    assert_eq!(reply[48..], syn[..]);
    assert!(checksum_is_valid(&reply));
}

#[test]
fn quotes_no_more_than_the_minimum_mtu_allows() {
    let reply = refuse_ipv6(&packet("2001:db8::2", "2606:4700::1", 17, &[7; 1400])).unwrap();
    assert_eq!(reply.len(), 1280);
    assert!(checksum_is_valid(&reply));
    let odd = refuse_ipv6(&packet("2001:db8::2", "2606:4700::1", 17, &[7; 3])).unwrap();
    assert!(checksum_is_valid(&odd));
}

#[test]
fn never_answers_errors_multicast_or_anything_else() {
    assert!(refuse_ipv6(&packet("2001:db8::2", "2606:4700::1", 58, &[1, 0, 0, 0])).is_none());
    assert!(refuse_ipv6(&packet("2001:db8::2", "2606:4700::1", 58, &[128, 0, 0, 0])).is_some(), "echo requests are refused");
    assert!(refuse_ipv6(&packet("2001:db8::2", "ff02::1", 17, &[0; 8])).is_none());
    assert!(refuse_ipv6(&packet("ff02::1", "2606:4700::1", 17, &[0; 8])).is_none());
    assert!(refuse_ipv6(&packet("::", "2606:4700::1", 17, &[0; 8])).is_none());
    assert!(refuse_ipv6(&[0x45; 40]).is_none());
    assert!(refuse_ipv6(&[0x60; 39]).is_none());
}
