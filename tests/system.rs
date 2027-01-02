use std::net::IpAddr;
use uniman::system::{
    Cidr, arp_mac, proc_arp_mac, Routing, interface_commands, ip_commands, is_required_interface_command, linux_default_interface_v4, linux_default_interface_v6,
    ip_route_commands, linux_default_route_links, linux_default_route_v4, linux_default_route_v6, off_link,
    physical_default_interface, physical_default_route, resolv_conf_servers, resolvectl_servers, route_changes, route_commands,
    route_delete_commands, scutil_servers,
};

fn cidr(text: &str) -> Cidr {
    text.parse().unwrap()
}

#[test]
fn parses_and_masks_cidr() {
    assert_eq!(cidr("192.168.1.77/24").to_string(), "192.168.1.0/24");
    assert_eq!(cidr("10.0.0.1").to_string(), "10.0.0.1/32");
    assert_eq!(cidr("fd00::1/64").to_string(), "fd00::/64");
    assert!("192.168.1.0/33".parse::<Cidr>().is_err());
    assert!("abc/8".parse::<Cidr>().is_err());
}

#[test]
fn cidr_contains_only_its_own_family_and_range() {
    let range = cidr("192.168.1.0/24");
    assert!(range.contains("192.168.1.255".parse().unwrap()));
    assert!(!range.contains("192.168.2.1".parse().unwrap()));
    assert!(!range.contains("::1".parse().unwrap()));
    assert!(cidr("0.0.0.0/0").contains("8.8.8.8".parse().unwrap()));
}

#[test]
fn split_routing_only_covers_requested_networks_and_services() {
    let services: Vec<IpAddr> = vec!["192.168.2.1".parse().unwrap()];
    let routing = Routing::Split(vec![cidr("192.168.1.0/24")]);
    assert_eq!(
        route_commands("utun9", &routing.networks(&services, false, &[])),
        ["-n add -inet -net 192.168.1.0/24 -interface utun9", "-n add -inet -net 192.168.2.1/32 -interface utun9"]
    );
    assert!(!routing.allows("8.8.8.8".parse().unwrap(), &services));
    assert!(routing.allows("192.168.2.1".parse().unwrap(), &services));
}

#[test]
fn full_routing_covers_everything_without_looking_like_a_default_route() {
    let networks = Routing::Full.networks(&[], true, &[]);
    for address in ["1.1.1.1", "203.0.113.5", "100.64.0.1", "192.168.1.1", "223.255.255.1", "2606:4700::1", "fd00::1"] {
        let address: IpAddr = address.parse().unwrap();
        assert_eq!(networks.iter().filter(|network| network.contains(address)).count(), 1, "{address}");
    }
    for network in &networks {
        assert!(!network.contains("0.0.0.0".parse().unwrap()), "{network}");
        assert!(!network.contains("::".parse().unwrap()), "{network}");
    }
    assert_eq!(Routing::Full.networks(&[], false, &[]), networks, "IPv6 must not leave past a tunnel without IPv6");
}

#[test]
fn configures_both_address_families() {
    assert_eq!(
        interface_commands("utun9", Some("192.168.2.2".parse().unwrap()), None, Some(("fd00::2".parse().unwrap(), 0)), 1280),
        [
            "utun9 mtu 1280 up",
            "utun9 inet 192.168.2.2 192.168.2.2 netmask 255.255.255.255",
            "utun9 inet6 fd00::2 prefixlen 120 alias"
        ]
    );
}

#[test]
fn adds_second_ipv4_address_as_alias() {
    let commands =
        interface_commands("utun9", Some("192.168.2.2".parse().unwrap()), None, Some(("10.9.0.2".parse().unwrap(), 24)), 1280);
    assert_eq!(commands[2], "utun9 inet 10.9.0.2 10.9.0.2 netmask 255.255.255.255 alias");
}

#[test]
fn configures_assigned_ipv6_address_once() {
    let ipv6 = "fd00:2::2".parse().unwrap();
    assert_eq!(
        interface_commands("utun9", None, Some(ipv6), Some((ipv6.into(), 64)), 1280),
        ["utun9 mtu 1280 up", "utun9 inet6 fd00:2::2 prefixlen 128 alias"]
    );
    assert_eq!(
        ip_commands("uniman0", None, Some(ipv6), Some(("fd00::2".parse().unwrap(), 120)), &[], 1280),
        [
            "link set dev uniman0 mtu 1280 up",
            "-6 address add fd00:2::2/128 dev uniman0 nodad",
            "-6 address add fd00::2/120 dev uniman0 nodad preferred_lft 0",
        ]
    );
}

#[test]
fn keeps_the_assigned_ipv6_address_as_source() {
    let commands = interface_commands(
        "utun9",
        None,
        Some("fd00:2::2".parse().unwrap()),
        Some(("fd00::2".parse().unwrap(), 120)),
        1280,
    );
    assert_eq!(commands[2], "utun9 inet6 fd00::2 prefixlen 120 alias pltime 0");
    let alone = interface_commands("utun9", None, None, Some(("fd00::2".parse().unwrap(), 120)), 1280);
    assert_eq!(alone[1], "utun9 inet6 fd00::2 prefixlen 120 alias");
}

#[test]
fn only_ipv6_addresses_are_optional_on_the_interface() {
    let commands = interface_commands(
        "utun9",
        Some("192.168.2.2".parse().unwrap()),
        Some("fd00:2::2".parse().unwrap()),
        Some(("fd00::2".parse().unwrap(), 120)),
        1280,
    );
    let required: Vec<bool> = commands.iter().map(|command| is_required_interface_command(command)).collect();
    assert_eq!(required, [true, true, false, false], "{commands:?}");
}

#[test]
fn finds_physical_default_interface_behind_tunnels() {
    let table = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n0/1                utun9              USc                 utun9       \ndefault            link#30            UCSg                utun4       \ndefault            10.0.0.1           UGScg                 en0       \n127                127.0.0.1          UCS                   lo0       \n";
    assert_eq!(physical_default_interface(table).as_deref(), Some("en0"));
    assert_eq!(physical_default_interface("default link#30 UCSg utun4\n"), None);
}

#[test]
fn reads_the_gateway_of_the_physical_default_route() {
    let table = "default            link#30            UCSg                utun4       \n\
        default            192.168.178.1      UGScg                 en0       \n";
    assert_eq!(physical_default_route(table), Some(("en0".into(), Some("192.168.178.1".parse().unwrap()))));
    let ipv6 = "default                                 fe80::1%en0                             UGcg                  en0       \n";
    assert_eq!(physical_default_route(ipv6), Some(("en0".into(), Some("fe80::1".parse().unwrap()))));
    let hotspot = "default            link#14            UCSg                  en5       \n";
    assert_eq!(physical_default_route(hotspot), Some(("en5".into(), None)));
}

#[test]
fn builds_linux_interface_and_route_commands() {
    let networks = [cidr("192.168.1.0/24"), cidr("2000::/3")];
    let commands = ip_commands(
        "uniman0",
        Some("192.168.2.2".parse().unwrap()),
        None,
        Some(("fd00::2".parse().unwrap(), 0)),
        &networks,
        1280,
    );
    assert_eq!(
        commands,
        [
            "link set dev uniman0 mtu 1280 up",
            "-4 address add 192.168.2.2/32 dev uniman0",
            "-6 address add fd00::2/120 dev uniman0 nodad",
            "-4 route add 192.168.1.0/24 dev uniman0",
            "-6 route add 2000::/3 dev uniman0",
        ]
    );
}

#[test]
fn finds_linux_default_interface_with_lowest_metric() {
    let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
        uniman0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n\
        wlan0\t00000000\t010011AC\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
        eth0\t00000000\t010011AC\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
        eth1\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
    assert_eq!(linux_default_interface_v4(table).as_deref(), Some("eth0"));
    assert_eq!(linux_default_interface_v4(""), None);
    assert_eq!(linux_default_route_v4(table), Some(("eth0".into(), Some("172.17.0.1".parse().unwrap()))));
    let direct = "ppp0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n";
    assert_eq!(linux_default_route_v4(direct), Some(("ppp0".into(), None)));
}

#[test]
fn reads_the_linux_ipv6_next_hop() {
    let zero = "0".repeat(32);
    let next_hop = "fe800000000000000000000000000001";
    let table = format!("{zero} 00 {zero} 00 {next_hop} 00000400 00000001 00000000 00000003 eth0\n");
    assert_eq!(linux_default_route_v6(&table), Some(("eth0".into(), Some("fe80::1".parse().unwrap()))));
}

#[test]
fn finds_linux_ipv6_default_interface_and_ignores_unreachable_routes() {
    let zero = "0".repeat(32);
    let row = |metric: &str, flags: &str, name: &str| {
        format!("{zero} 00 {zero} 00 {zero} {metric} 00000001 00000000 {flags} {name}\n")
    };
    let table = row("ffffffff", "00200200", "lo") + &row("00000400", "00000003", "eth0");
    assert_eq!(linux_default_interface_v6(&table).as_deref(), Some("eth0"));
    assert_eq!(linux_default_interface_v6(&row("ffffffff", "00200200", "lo")), None);
}

#[test]
fn private_routing_leaves_public_addresses_and_ipv6_without_a_tunnel_address_outside() {
    use uniman::system::{PRIVATE_IPV4, PRIVATE_IPV6, parsed};
    let routing = Routing::Split([parsed(&PRIVATE_IPV4), parsed(&PRIVATE_IPV6)].concat());
    let with_ipv6 = routing.networks(&[], true, &[]);
    for address in ["10.1.2.3", "172.31.255.1", "192.168.188.1", "fd37:5753::1"] {
        assert!(with_ipv6.iter().any(|network| network.contains(address.parse().unwrap())), "{address}");
    }
    for address in ["8.8.8.8", "172.32.0.1", "100.64.0.1", "2606:4700::1", "fe80::1"] {
        assert!(!with_ipv6.iter().any(|network| network.contains(address.parse().unwrap())), "{address}");
    }
    assert!(routing.networks(&[], false, &[]).iter().all(|network| !network.contains("fd00::1".parse().unwrap())));
}

fn ips(addresses: &[&str]) -> Vec<IpAddr> {
    addresses.iter().map(|address| address.parse().unwrap()).collect()
}

#[test]
fn takes_one_address_out_of_a_network() {
    let rest = cidr("10.0.0.0/8").without("10.1.0.53".parse().unwrap());
    assert_eq!(rest.len(), 24);
    let covered = |address: &str| rest.iter().filter(|network| network.contains(address.parse().unwrap())).count();
    assert_eq!(covered("10.1.0.53"), 0);
    for address in ["10.0.0.0", "10.1.0.52", "10.1.0.54", "10.255.255.255"] {
        assert_eq!(covered(address), 1, "{address}");
    }
    assert_eq!(rest.last(), Some(&cidr("10.1.0.52/32")));
    assert_eq!(cidr("192.168.0.0/16").without("10.1.0.53".parse().unwrap()), [cidr("192.168.0.0/16")]);
    let ipv6 = cidr("fd00::/8").without("fd00::53".parse().unwrap());
    assert_eq!(ipv6.len(), 120);
    assert!(!ipv6.iter().any(|network| network.contains("fd00::53".parse().unwrap())));
    assert!(ipv6.iter().any(|network| network.contains("fd12::1".parse().unwrap())));
}

#[test]
fn keeps_local_dns_outside_and_console_dns_inside() {
    use uniman::system::{PRIVATE_IPV4, parsed};
    let routing = Routing::Split(parsed(&PRIVATE_IPV4));
    let console_dns = ips(&["192.168.1.53"]);
    let networks = routing.networks(&console_dns, false, &ips(&["10.1.0.53", "8.8.8.8", "192.168.1.53"]));
    let routed = |address: &str| networks.iter().any(|network| network.contains(address.parse().unwrap()));
    assert!(!routed("10.1.0.53"), "local DNS stays outside");
    assert!(routed("10.1.0.52") && routed("172.16.0.1"));
    assert!(!routed("8.8.8.8"));
    assert!(networks.contains(&cidr("192.168.1.53/32")), "console DNS always gets its own route");
    let full = Routing::Full.networks(&[], false, &ips(&["10.1.0.53"]));
    assert_eq!(full, Routing::Full.networks(&[], false, &[]), "a full tunnel is unchanged");
}

#[test]
fn reads_dns_servers_from_systemd_resolved() {
    let output = "Global: 1.1.1.1#cloudflare-dns.com\nLink 2 (eth0): 10.1.0.53 [2001:db8::53]:53 fe80::1%eth0\n\
                  Link 3 (uniman0): 192.168.1.53\nLink 4 (wlan0):\n";
    assert_eq!(resolvectl_servers(output, "eth0"), ips(&["1.1.1.1", "10.1.0.53", "2001:db8::53"]));
    assert_eq!(resolvectl_servers(output, "wlan0"), ips(&["1.1.1.1"]));
    let resolv_conf = "# generated\nnameserver 127.0.0.53\nnameserver 10.1.0.53\noptions edns0\nsearch lan\n";
    assert_eq!(resolv_conf_servers(resolv_conf), ips(&["10.1.0.53"]));
}

#[test]
fn reads_dns_servers_from_scutil() {
    let output = "DNS configuration\n\nresolver #1\n  search domain[0] : lan\n  nameserver[0] : 10.1.0.53\n\
                  nameserver[1] : 2001:db8::53\n  if_index : 14 (en0)\n  flags    : Request A records\n\n\
                  resolver #2\n  domain   : home.arpa\n  nameserver[0] : 192.168.1.53\n  if_index : 31 (utun11)\n\n\
                  DNS configuration (for scoped queries)\n\nresolver #1\n  nameserver[0] : 10.1.0.53\n\
                  if_index : 14 (en0)\n  flags    : Scoped\n";
    assert_eq!(scutil_servers(output, "en0"), ips(&["10.1.0.53", "2001:db8::53"]));
    assert_eq!(scutil_servers(output, "en1"), ips(&[]));
}

#[test]
fn changes_only_the_routes_that_differ() {
    let old = [cidr("10.0.0.0/8"), cidr("192.168.0.0/16")];
    let mut new = cidr("10.0.0.0/8").without("10.1.0.53".parse().unwrap());
    new.push(cidr("192.168.0.0/16"));
    let (added, removed) = route_changes(&old, &new);
    assert_eq!(added.len(), 24);
    assert_eq!(removed, [cidr("10.0.0.0/8")]);
    assert_eq!(route_changes(&new, &new), (vec![], vec![]));
    assert_eq!(route_delete_commands("utun9", &removed), ["-n delete -inet -net 10.0.0.0/8 -interface utun9"]);
    assert_eq!(ip_route_commands("del", "uniman0", &[cidr("fd00::/8")]), ["-6 route del fd00::/8 dev uniman0"]);
}

#[test]
fn leaves_dns_servers_in_the_own_subnet_alone() {
    let subnets = [cidr("192.168.178.0/24"), cidr("fe80::/64")];
    assert_eq!(off_link(ips(&["192.168.178.1", "10.1.0.53", "fe80::1", "fd00::53"]), &subnets), ips(&["10.1.0.53", "fd00::53"]));
}

#[test]
fn notices_requested_ipv6_networks_without_an_ipv6_tunnel() {
    let only_ipv6 = Routing::Split(vec![cidr("fd00::/8")]);
    assert_eq!(only_ipv6.missing_ipv6(false), (1, true));
    assert_eq!(only_ipv6.missing_ipv6(true), (0, false));
    let both = Routing::Split(vec![cidr("10.0.0.0/8"), cidr("fd00::/8")]);
    assert_eq!(both.missing_ipv6(false), (1, false));
    assert_eq!(Routing::Full.missing_ipv6(false), (0, false));
}

#[test]
fn finds_the_links_that_answer_every_name_besides_the_tunnel() {
    let output = "Global: no\nLink 1 (lo): no\nLink 2 (enp1s0): yes\nLink 3 (wlp2s0): yes\nLink 4 (uniman0): yes\nLink 5 (br-(test)): yes\n";
    assert_eq!(linux_default_route_links(output, "uniman0"), ["enp1s0", "wlp2s0", "br-(test)"]);
    assert!(linux_default_route_links("", "uniman0").is_empty());
}

#[test]
fn reads_the_hardware_address_macos_lists_on_the_uplink() {
    let output = "? (192.168.1.1) at 2:0:a:b:c:1 on en0 ifscope [ethernet]\n? (192.168.1.1) at 8a:af:30:a7:1c:a9 on en11 ifscope [ethernet]\n";
    let ip = "192.168.1.1".parse().unwrap();
    assert_eq!(arp_mac(output, ip, "en11"), Some([0x8a, 0xaf, 0x30, 0xa7, 0x1c, 0xa9]));
    assert_eq!(arp_mac(output, ip, "en0"), Some([2, 0, 0x0a, 0x0b, 0x0c, 1]));
    assert_eq!(arp_mac(output, ip, "en1"), None);
    assert_eq!(arp_mac(output, "192.168.1.10".parse().unwrap(), "en11"), None);
    assert_eq!(arp_mac("? (192.168.1.1) at (incomplete) on en0 ifscope [ethernet]", ip, "en0"), None);
    assert_eq!(arp_mac("192.168.1.1 (192.168.1.1) -- no entry", ip, "en0"), None);
}

#[test]
fn reads_complete_entries_of_the_linux_neighbour_table() {
    let table = "IP address       HW type     Flags       HW address            Mask     Device\n\
        192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0\n\
        192.168.1.7      0x1         0x0         00:00:00:00:00:00     *        eth0\n\
        192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:02     *        wlan0\n";
    let ip = "192.168.1.1".parse().unwrap();
    assert_eq!(proc_arp_mac(table, ip, "eth0"), Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1]));
    assert_eq!(proc_arp_mac(table, ip, "wlan0"), Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 2]));
    assert_eq!(proc_arp_mac(table, "192.168.1.7".parse().unwrap(), "eth0"), None);
    assert_eq!(proc_arp_mac(table, ip, "eth1"), None);
}
