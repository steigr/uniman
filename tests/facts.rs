use serde_json::json;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use uniman::broker::ConnectResponse;
use uniman::facts::{ConsoleFacts, FactStore, Fingerprint, LIFETIME, PUBLIC_LIFETIME};
use uniman::session::Session;

const NOW: u64 = 1_800_000_000;

fn pairing(token: &str) -> Session {
    Session { token: token.into(), secret: "s".into(), adaptive: false }
}

fn ips(texts: &[&str]) -> Vec<IpAddr> {
    texts.iter().map(|text| text.parse().unwrap()).collect()
}

fn response(candidates: serde_json::Value, dns: serde_json::Value) -> ConnectResponse {
    serde_json::from_value(json!({
        "dns_addrs": dns,
        "server_info": {"wg_pub_key": "", "peer_desc": {"candidates": candidates}}
    }))
    .unwrap()
}

fn facts(seen: u64) -> ConsoleFacts {
    ConsoleFacts {
        lan_addresses: ips(&["192.168.1.1"]),
        ipv6_prefixes: vec![],
        dns: ips(&["192.168.1.1"]),
        public_addresses: ips(&["203.0.113.7"]),
        seen,
        fingerprint: None,
    }
}

fn file(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("uniman-facts-{name}-{}.json", std::process::id()))
}

#[test]
fn keeps_the_console_interfaces_dns_and_public_addresses() {
    let candidates = json!([
        {"type": "iface", "addr": "192.168.1.1:4500"},
        {"type": "iface", "addr": "192.168.1.1:4501"},
        {"type": "iface", "addr": "[2001:db8:1:2::1]:4500"},
        {"type": "iface", "addr": "[2001:db8:1:2::2]:4500"},
        {"type": "iface", "addr": "[fd12:3456::1]:4500"},
        {"type": "iface", "addr": "[fe80::1]:4500"},
        {"type": "iface", "addr": "127.0.0.1:4500"},
        {"type": "iface", "addr": "169.254.3.4:4500"},
        {"type": "reflex", "addr": "203.0.113.7:4500"},
        {"type": "reflex", "addr": "203.0.113.7:4600"},
        {"type": "turn", "addr": "198.51.100.9:3478"},
        {"type": "future", "addr": "?"}
    ]);
    let facts = ConsoleFacts::observe(&response(candidates, json!(["192.168.1.1", "192.168.1.1"])), NOW);
    assert_eq!(facts.lan_addresses, ips(&["192.168.1.1", "2001:db8:1:2::1", "2001:db8:1:2::2", "fd12:3456::1"]));
    assert_eq!(facts.ipv6_prefixes, ["2001:db8:1:2::/64".parse().unwrap()]);
    assert_eq!(facts.dns, ips(&["192.168.1.1"]));
    assert_eq!(facts.public_addresses, ips(&["203.0.113.7"]));
    assert_eq!(facts.seen, NOW);
}

#[test]
fn a_console_without_dns_has_none() {
    let facts = ConsoleFacts::observe(&response(json!([]), json!(null)), NOW);
    assert_eq!(facts, ConsoleFacts { seen: NOW, ..ConsoleFacts::default() });
}

#[test]
fn each_pairing_keeps_its_own_facts() {
    let store = FactStore::default();
    store.learn(&pairing("home"), facts(NOW));
    assert_eq!(store.recall(&pairing("office"), NOW), None);
    let office = ConsoleFacts { lan_addresses: ips(&["10.0.0.1"]), ..facts(NOW) };
    store.learn(&pairing("office"), office.clone());
    assert_eq!(store.recall(&pairing("home"), NOW), Some(facts(NOW)));
    assert_eq!(store.recall(&pairing("office"), NOW), Some(office));
}

#[test]
fn a_new_negotiation_replaces_what_the_console_said_before() {
    let store = FactStore::default();
    store.learn(&pairing("home"), facts(NOW));
    let moved = ConsoleFacts { lan_addresses: ips(&["192.168.5.1"]), ..facts(NOW + 60) };
    store.learn(&pairing("home"), moved.clone());
    assert_eq!(store.recall(&pairing("home"), NOW + 60), Some(moved));
}

#[test]
fn the_public_address_ages_out_first_and_everything_else_later() {
    let store = FactStore::default();
    store.learn(&pairing("home"), facts(NOW));
    assert_eq!(store.recall(&pairing("home"), NOW + PUBLIC_LIFETIME), Some(facts(NOW)));
    let aged = store.recall(&pairing("home"), NOW + PUBLIC_LIFETIME + 1).unwrap();
    assert_eq!(aged, ConsoleFacts { public_addresses: vec![], ..facts(NOW) });
    assert!(store.recall(&pairing("home"), NOW + LIFETIME).is_some());
    assert_eq!(store.recall(&pairing("home"), NOW + LIFETIME + 1), None);
}

#[test]
fn survives_a_restart_in_a_file_only_root_can_read() {
    let path = file("restart");
    let _ = std::fs::remove_file(&path);
    FactStore::open(path.clone()).learn(&pairing("home"), facts(NOW));
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(!content.contains("home"), "the file must not contain the token");
    assert_eq!(FactStore::open(path.clone()).recall(&pairing("home"), NOW), Some(facts(NOW)));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn forgets_pairings_that_were_not_used_for_too_long() {
    let path = file("forget");
    let _ = std::fs::remove_file(&path);
    let store = FactStore::open(path.clone());
    store.learn(&pairing("old"), facts(NOW));
    store.learn(&pairing("new"), facts(NOW + LIFETIME + 1));
    let reopened = FactStore::open(path.clone());
    assert_eq!(reopened.recall(&pairing("old"), NOW), None);
    assert!(reopened.recall(&pairing("new"), NOW + LIFETIME + 1).is_some());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn starts_empty_from_a_damaged_file() {
    let path = file("damaged");
    std::fs::write(&path, "{not json").unwrap();
    let store = FactStore::open(path.clone());
    assert_eq!(store.recall(&pairing("home"), NOW), None);
    store.learn(&pairing("home"), facts(NOW));
    assert_eq!(FactStore::open(path.clone()).recall(&pairing("home"), NOW), Some(facts(NOW)));
    std::fs::remove_file(path).unwrap();
}

fn fingerprint() -> Fingerprint {
    Fingerprint { ttl: Some(64), name: Some("unifi".into()), mac: Some([2, 0, 0, 0, 0, 1]) }
}

#[test]
fn a_new_negotiation_keeps_the_fingerprint() {
    let store = FactStore::default();
    store.learn(&pairing("home"), facts(NOW));
    store.confirm(&pairing("home"), fingerprint());
    store.learn(&pairing("home"), facts(NOW + 60));
    assert_eq!(store.recall(&pairing("home"), NOW + 60).unwrap().fingerprint, Some(fingerprint()));
}

#[test]
fn a_fingerprint_needs_facts_to_belong_to() {
    let store = FactStore::default();
    store.confirm(&pairing("home"), fingerprint());
    assert_eq!(store.recall(&pairing("home"), NOW), None);
}

#[test]
fn the_fingerprint_survives_a_restart_and_older_files_have_none() {
    let path = file("fingerprint");
    let _ = std::fs::remove_file(&path);
    let store = FactStore::open(path.clone());
    store.learn(&pairing("home"), facts(NOW));
    store.confirm(&pairing("home"), fingerprint());
    assert_eq!(FactStore::open(path.clone()).recall(&pairing("home"), NOW).unwrap().fingerprint, Some(fingerprint()));
    let older = std::fs::read_to_string(&path).unwrap().replace(r#","fingerprint":{"ttl":64,"name":"unifi","mac":[2,0,0,0,0,1]}"#, "");
    assert!(!older.contains("fingerprint"));
    std::fs::write(&path, older).unwrap();
    assert_eq!(FactStore::open(path.clone()).recall(&pairing("home"), NOW), Some(facts(NOW)));
    std::fs::remove_file(path).unwrap();
}
