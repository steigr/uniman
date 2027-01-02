use std::net::IpAddr;
use uniman::consoledns::{Answer, DnsSighting};
use uniman::facts::{ConsoleFacts, FactStore, Fingerprint, LIFETIME};
use uniman::onlink::{Reach, Sighting};
use uniman::presence::{Evidence, MISSES_TO_LEAVE, Place, Presence, ROUNDS_TO_ENTER, Reason, Round, weigh};
use uniman::public::{Comparison, Kinship, Source};
use uniman::session::Session;
use uniman::system::Cidr;

const CONSOLE_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const OTHER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];
const HOME: &[&str] = &["192.168.1.0/24"];
const HOME_WITH_IPV6: &[&str] = &["192.168.1.0/24", "2001:db8:1:2::/64"];
const GUEST: &[&str] = &["192.168.3.0/24"];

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

fn known() -> Fingerprint {
    Fingerprint { ttl: Some(64), name: Some("unifi".into()), mac: Some(CONSOLE_MAC) }
}

fn known_console() -> ConsoleFacts {
    ConsoleFacts { fingerprint: Some(known()), ..console() }
}

fn ping(reach: Reach) -> Sighting {
    Sighting { address: ip("192.168.1.1"), reach, is_gateway: true }
}

fn named(name: &str, ttl: u8) -> DnsSighting {
    DnsSighting {
        server: ip("192.168.1.1"),
        answer: Answer::Match { name: name.into(), ttl: Some(ttl), is_steady: Some(true) },
        is_uplink_dns: true,
    }
}

const NOTHING: Comparison = Comparison { kinship: Kinship::Unknown, source: None };

fn public(kinship: Kinship, source: Source) -> Comparison {
    Comparison { kinship, source: Some(source) }
}

struct Case {
    facts: Option<ConsoleFacts>,
    networks: &'static [&'static str],
    pings: Vec<Sighting>,
    dns: Vec<DnsSighting>,
    public: Comparison,
    neighbours: Vec<(IpAddr, [u8; 6])>,
}

impl Case {
    fn at_home(facts: ConsoleFacts) -> Self {
        Self {
            facts: Some(facts),
            networks: HOME,
            pings: vec![ping(Reach::OnLink { ttl: Some(64) })],
            dns: vec![named("unifi", 64)],
            public: NOTHING,
            neighbours: vec![(ip("192.168.1.1"), CONSOLE_MAC)],
        }
    }

    fn weigh(&self) -> Round {
        let networks = networks(self.networks);
        weigh(&Evidence {
            facts: self.facts.as_ref(),
            networks: &networks,
            pings: &self.pings,
            dns: &self.dns,
            public: self.public,
            neighbours: &self.neighbours,
        })
    }
}

fn inside(fingerprint: Fingerprint) -> Round {
    Round::Inside { fingerprint }
}

#[test]
fn nothing_is_known_before_the_first_connection() {
    assert_eq!(Case { facts: None, ..Case::at_home(console()) }.weigh(), Round::Unknown);
}

#[test]
fn the_first_time_home_needs_the_gateway_nat_or_the_ipv6_prefix() {
    let by_nat = Case { public: public(Kinship::SameNat, Source::Gateway), ..Case::at_home(console()) };
    assert_eq!(by_nat.weigh(), inside(known()));
    let by_prefix = Case {
        networks: HOME_WITH_IPV6,
        public: public(Kinship::SamePrefix, Source::Ipv6Prefix),
        neighbours: vec![],
        ..Case::at_home(console())
    };
    assert_eq!(by_prefix.weigh(), inside(Fingerprint { mac: None, ..known() }));
    assert_eq!(Case::at_home(console()).weigh(), Round::Unproven, "answers alone prove nothing the first time");
}

#[test]
fn once_known_the_console_is_recognised_by_its_hardware_address_or_its_look() {
    assert_eq!(Case::at_home(known_console()).weigh(), inside(known()));
    let without_neighbour = Case { neighbours: vec![], ..Case::at_home(known_console()) };
    assert_eq!(without_neighbour.weigh(), inside(known()));
    let without_name = Case { dns: vec![], neighbours: vec![], ..Case::at_home(known_console()) };
    assert_eq!(without_name.weigh(), Round::Unproven, "the TTL alone is too common");
}

#[test]
fn a_look_alike_private_address_is_not_the_console() {
    let look_alike = Case { dns: vec![], neighbours: vec![(ip("192.168.1.1"), OTHER_MAC)], ..Case::at_home(console()) };
    assert_eq!(look_alike.weigh(), Round::Unproven);
    let same_ttl_other_device = Case { neighbours: vec![(ip("192.168.1.1"), OTHER_MAC)], ..Case::at_home(known_console()) };
    assert_eq!(same_ttl_other_device.weigh(), Round::Outside(Reason::Impostor));
    let other_ttl = Case { pings: vec![ping(Reach::OnLink { ttl: Some(255) })], dns: vec![], neighbours: vec![], ..Case::at_home(known_console()) };
    assert_eq!(other_ttl.weigh(), Round::Outside(Reason::Impostor));
}

#[test]
fn the_same_dns_address_on_another_network_is_not_the_console() {
    let other_router = Case { dns: vec![named("fritz.box", 64)], neighbours: vec![], ..Case::at_home(console()) };
    assert_eq!(other_router.weigh(), Round::Unproven);
    let once_known = Case { facts: Some(known_console()), ..other_router };
    assert_eq!(once_known.weigh(), Round::Outside(Reason::Impostor));
}

#[test]
fn a_guest_network_behind_the_same_wan_is_outside() {
    let guest = Case {
        networks: GUEST,
        pings: vec![],
        dns: vec![],
        public: public(Kinship::SameNat, Source::Gateway),
        neighbours: vec![],
        ..Case::at_home(known_console())
    };
    assert_eq!(guest.weigh(), Round::Outside(Reason::NotOnThisNetwork));
}

#[test]
fn carrier_grade_nat_does_not_prove_anything() {
    let cgnat = Case { public: public(Kinship::SameNat, Source::Stun), dns: vec![], neighbours: vec![], ..Case::at_home(console()) };
    assert_eq!(cgnat.weigh(), Round::Unproven);
    let other_nat = Case { public: public(Kinship::Different, Source::Gateway), neighbours: vec![], ..Case::at_home(known_console()) };
    assert_eq!(other_nat.weigh(), Round::Unproven, "the look is not enough behind another NAT");
}

#[test]
fn stale_facts_know_nothing() {
    let store = FactStore::default();
    let session = Session { token: "t".into(), secret: "s".into(), adaptive: false };
    store.learn(&session, ConsoleFacts { seen: 1_000, ..known_console() });
    let stale = store.recall(&session, 1_000 + LIFETIME + 1);
    assert_eq!(Case { facts: stale, ..Case::at_home(console()) }.weigh(), Round::Unknown);
    let without_public = ConsoleFacts { public_addresses: vec![], ..console() };
    assert_eq!(Case { dns: vec![], neighbours: vec![], ..Case::at_home(without_public) }.weigh(), Round::Unproven);
}

#[test]
fn a_router_that_returns_the_ping_means_outside() {
    let routed = Case {
        pings: vec![ping(Reach::Routed { via: ip("192.168.1.254") })],
        public: public(Kinship::SameNat, Source::Gateway),
        ..Case::at_home(known_console())
    };
    assert_eq!(routed.weigh(), Round::Outside(Reason::Routed));
}

#[test]
fn waits_for_answers_but_counts_silence() {
    let pending = Case { pings: vec![ping(Reach::Unknown)], dns: vec![], ..Case::at_home(known_console()) };
    assert_eq!(pending.weigh(), Round::Pending);
    let silent = Case { pings: vec![ping(Reach::Unreachable)], ..pending };
    assert_eq!(silent.weigh(), Round::Unproven);
}

#[test]
fn the_own_ipv6_prefix_accepts_a_replaced_console() {
    let replaced = Case {
        networks: HOME_WITH_IPV6,
        dns: vec![named("udm", 64)],
        public: public(Kinship::SamePrefix, Source::Ipv6Prefix),
        neighbours: vec![(ip("192.168.1.1"), OTHER_MAC)],
        ..Case::at_home(known_console())
    };
    assert_eq!(replaced.weigh(), inside(Fingerprint { ttl: Some(64), name: Some("udm".into()), mac: Some(OTHER_MAC) }));
}

#[test]
fn a_dns_answer_without_a_name_still_shows_the_console_is_on_the_link() {
    let answer = DnsSighting { server: ip("192.168.1.1"), answer: Answer::Mismatch { ttl: Some(64) }, is_uplink_dns: true };
    let case = Case { pings: vec![], dns: vec![answer], ..Case::at_home(known_console()) };
    assert_eq!(case.weigh(), inside(known()));
}

fn rounds(presence: &mut Presence, round: &Round, count: u32) -> Place {
    (0..count).map(|_| presence.observe(round)).last().unwrap()
}

#[test]
fn enters_only_after_rounds_in_a_row() {
    let mut presence = Presence::default();
    assert_eq!(presence.place(), Place::Unknown);
    assert_eq!(rounds(&mut presence, &inside(known()), ROUNDS_TO_ENTER - 1), Place::Outside);
    assert_eq!(presence.observe(&Round::Unproven), Place::Outside);
    assert_eq!(rounds(&mut presence, &inside(known()), ROUNDS_TO_ENTER - 1), Place::Outside);
    assert_eq!(presence.observe(&inside(known())), Place::Inside);
}

#[test]
fn leaves_after_misses_or_at_once_when_clearly_outside() {
    let mut presence = Presence::default();
    rounds(&mut presence, &inside(known()), ROUNDS_TO_ENTER);
    assert_eq!(rounds(&mut presence, &Round::Unproven, MISSES_TO_LEAVE - 1), Place::Inside);
    assert_eq!(presence.observe(&inside(known())), Place::Inside);
    assert_eq!(rounds(&mut presence, &Round::Pending, MISSES_TO_LEAVE - 1), Place::Inside);
    assert_eq!(presence.observe(&Round::Unproven), Place::Outside);
    rounds(&mut presence, &inside(known()), ROUNDS_TO_ENTER);
    assert_eq!(presence.observe(&Round::Outside(Reason::Routed)), Place::Outside);
}

#[test]
fn after_a_network_change_the_first_unproven_round_leaves() {
    let mut presence = Presence::default();
    rounds(&mut presence, &inside(known()), ROUNDS_TO_ENTER);
    presence.network_changed();
    assert_eq!(presence.observe(&Round::Pending), Place::Inside, "the probes need a moment on a new network");
    assert_eq!(presence.observe(&Round::Unproven), Place::Outside);
}

#[test]
fn a_roam_that_keeps_the_console_keeps_the_place() {
    let mut presence = Presence::default();
    rounds(&mut presence, &inside(known()), ROUNDS_TO_ENTER);
    presence.network_changed();
    assert_eq!(presence.observe(&inside(known())), Place::Inside);
    assert_eq!(presence.observe(&Round::Unproven), Place::Inside, "the move was confirmed, so misses count again");
}

#[test]
fn losing_the_facts_forgets_the_place() {
    let mut presence = Presence::default();
    rounds(&mut presence, &inside(known()), ROUNDS_TO_ENTER);
    assert_eq!(presence.observe(&Round::Unknown), Place::Unknown);
}
