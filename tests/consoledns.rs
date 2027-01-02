use std::net::{IpAddr, UdpSocket};
use std::time::{Duration, Instant};
use uniman::consoledns::{Answer, ConsoleDns, DnsSighting, names};
use uniman::dns::{NAME_ERROR, NO_ERROR, PTR, Record, Reply, Value};
use uniman::system::Cidr;
use uniman::uplink::Uplink;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn network(text: &str) -> Cidr {
    text.parse().unwrap()
}

fn reply(code: u8, records: Vec<Record>) -> Reply {
    Reply { code, is_authoritative: true, records }
}

fn ptr(ttl: u32) -> Record {
    Record { kind: PTR, ttl, value: Value::Name("unifi".into()) }
}

#[test]
fn only_a_name_for_the_address_counts() {
    assert_eq!(names(&reply(NO_ERROR, vec![ptr(0)])), Some(("unifi".into(), 0)));
    assert_eq!(names(&reply(NO_ERROR, vec![])), None);
    assert_eq!(names(&reply(NAME_ERROR, vec![ptr(0)])), None);
    assert_eq!(names(&reply(NO_ERROR, vec![Record { kind: PTR, ttl: 0, value: Value::Other }])), None);
}

/// Answers every question on 127.0.0.1 with the name `unifi`, or with a name error.
fn fake_server(knows_itself: bool) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buffer = [0; 512];
        while let Ok((length, from)) = socket.recv_from(&mut buffer) {
            let mut answer = buffer[..length].to_vec();
            answer[2] = 0x85;
            answer[3] = if knows_itself { 0x80 } else { 0x80 | NAME_ERROR };
            if knows_itself {
                answer[7] = 1;
                answer.extend([0xc0, 0x0c, 0, 12, 0, 1, 0, 0, 0, 0, 0, 7, 5]);
                answer.extend(b"unifi");
                answer.push(0);
            }
            socket.send_to(&answer, from).unwrap();
        }
    });
    port
}

fn ask_until_answered(dns: &mut ConsoleDns, uplink_dns: &[IpAddr]) -> Vec<DnsSighting> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        dns.tick();
        let sightings = dns.sightings(uplink_dns);
        if sightings[0].answer != Answer::Unknown || Instant::now() > deadline {
            return sightings;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_server_on_the_link_that_knows_its_own_name_matches() {
    let (local, elsewhere) = (ip("127.0.0.1"), ip("192.0.2.53"));
    let mut dns = ConsoleDns::on_port(fake_server(true));
    assert!(dns.follow_on(&[local, elsewhere], &[network("127.0.0.0/8")], Uplink::default()));
    assert!(!dns.follow_on(&[local, elsewhere], &[network("127.0.0.0/8")], Uplink::default()));
    let sightings = ask_until_answered(&mut dns, &[local]);
    assert_eq!(sightings[0], DnsSighting { server: local, answer: Answer::Match { name: "unifi".into(), ttl: Some(64), is_steady: None }, is_uplink_dns: true });
    assert_eq!(sightings[1], DnsSighting { server: elsewhere, answer: Answer::Unknown, is_uplink_dns: false });
}

#[test]
fn a_server_that_does_not_know_the_name_is_a_mismatch() {
    let local = ip("127.0.0.1");
    let mut dns = ConsoleDns::on_port(fake_server(false));
    dns.follow_on(&[local], &[network("127.0.0.0/8")], Uplink::default());
    let sightings = ask_until_answered(&mut dns, &[]);
    assert_eq!(sightings[0].answer, Answer::Mismatch { ttl: Some(64) });
    assert!(!sightings[0].is_uplink_dns);
}

#[test]
#[ignore = "needs a network whose gateway is its DNS server, and on macOS a test binary allowed on the local network"]
fn the_gateway_of_this_network_names_itself() {
    use uniman::client::Host;
    use uniman::keepalive::Gateway;
    let mut host = uniman::platform::SystemHost::default();
    host.uplink();
    let Gateway::At(gateway) = host.gateway() else { panic!("no default gateway") };
    let deadline = Instant::now() + Duration::from_secs(3);
    let sightings = loop {
        let sightings = host.ask_dns(&[gateway]);
        if sightings[0].answer != Answer::Unknown || Instant::now() > deadline {
            break sightings;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    eprintln!("{sightings:?}");
    assert!(matches!(sightings[0].answer, Answer::Match { ttl: Some(_), .. }));
    assert!(sightings[0].is_uplink_dns);
}
