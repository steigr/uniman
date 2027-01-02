use crate::broker::ConnectResponse;
use crate::candidates::Kind;
use crate::log::log;
use crate::session::Session;
use crate::system::Cidr;
use crate::unix::replace_file;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, io};

/// How long what a console told us about its network stays usable without a new negotiation.
pub const LIFETIME: u64 = 30 * 86_400;
/// How long the console's public address stays usable: many connections get a new one every day or so.
pub const PUBLIC_LIFETIME: u64 = 86_400;
const LAN_PREFIX: u8 = 64;

/// What a console told us about its network during the last negotiation, so the daemon can recognise that network
/// without asking the broker first.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConsoleFacts {
    /// The addresses of the console's own interfaces, IPv4 and IPv6.
    pub lan_addresses: Vec<IpAddr>,
    /// The /64 networks of the console's global IPv6 addresses.
    pub ipv6_prefixes: Vec<Cidr>,
    /// The DNS servers the console hands to its clients, usually itself.
    pub dns: Vec<IpAddr>,
    /// The addresses the console is seen from on the internet.
    pub public_addresses: Vec<IpAddr>,
    /// When the console told us, in seconds since the Unix epoch.
    pub seen: u64,
    /// How the console looked on its own link, once the computer was found inside its network.
    #[serde(default)]
    pub fingerprint: Option<Fingerprint>,
}

/// What the console showed of itself when it answered on the link: harder to fake together than any one of them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Fingerprint {
    /// The TTL its answers arrived with, 64 for the Linux of UniFi OS.
    pub ttl: Option<u8>,
    /// The name its DNS gave its own address.
    pub name: Option<String>,
    /// The hardware address of its LAN interface.
    pub mac: Option<[u8; 6]>,
}

impl ConsoleFacts {
    pub fn observe(response: &ConnectResponse, now: u64) -> Self {
        let mut facts = Self { seen: now, ..Self::default() };
        for candidate in response.server_info.candidates() {
            let ip = candidate.addr.ip();
            let addresses = match candidate.kind {
                Kind::Iface if is_interface_address(ip) => &mut facts.lan_addresses,
                Kind::Reflex if !ip.is_unspecified() => &mut facts.public_addresses,
                _ => continue,
            };
            if !addresses.contains(&ip) {
                addresses.push(ip);
            }
        }
        for ip in &facts.lan_addresses {
            if let IpAddr::V6(ip) = ip
                && is_global_unicast(*ip)
                && let Ok(prefix) = Cidr::new((*ip).into(), LAN_PREFIX)
                && !facts.ipv6_prefixes.contains(&prefix)
            {
                facts.ipv6_prefixes.push(prefix);
            }
        }
        for ip in response.dns_addrs.iter().flatten() {
            if !facts.dns.contains(ip) {
                facts.dns.push(*ip);
            }
        }
        facts
    }

    /// These facts as far as they still hold at `now`, or None once all of them are too old.
    fn at(&self, now: u64) -> Option<Self> {
        let age = now.saturating_sub(self.seen);
        if age > LIFETIME {
            return None;
        }
        let mut facts = self.clone();
        if age > PUBLIC_LIFETIME {
            facts.public_addresses.clear();
        }
        Some(facts)
    }
}

fn is_interface_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !(ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() || ip.is_multicast()),
        IpAddr::V6(ip) => !(ip.is_loopback() || ip.is_unspecified() || ip.is_unicast_link_local() || ip.is_multicast()),
    }
}

/// Inside 2000::/3, the only range that is handed out for use on the internet.
pub fn is_global_unicast(ip: Ipv6Addr) -> bool {
    ip.segments()[0] & 0xe000 == 0x2000
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// The facts of every pairing this computer connected with, each under a digest of its token. Kept in a file only
/// readable by root when one is given, so they survive a restart of the daemon.
#[derive(Default)]
pub struct FactStore {
    file: Option<PathBuf>,
    pairings: Mutex<BTreeMap<String, ConsoleFacts>>,
}

impl FactStore {
    pub fn open(file: PathBuf) -> Self {
        let pairings = match load(&file) {
            Ok(pairings) => pairings,
            Err(error) => {
                log!("cannot read {}: {error}", file.display());
                BTreeMap::new()
            }
        };
        Self { file: Some(file), pairings: Mutex::new(pairings) }
    }

    pub fn recall(&self, session: &Session, now: u64) -> Option<ConsoleFacts> {
        self.lock().get(&key(session))?.at(now)
    }

    /// Replaces what is known about `session`'s console, forgets pairings not used for too long and saves the rest.
    /// Keeps the fingerprint learned before: a negotiation says nothing about how the console looks on its link.
    pub fn learn(&self, session: &Session, mut facts: ConsoleFacts) {
        let mut pairings = self.lock();
        let now = facts.seen;
        let key = key(session);
        if facts.fingerprint.is_none() {
            facts.fingerprint = pairings.get(&key).and_then(|known| known.fingerprint.clone());
        }
        pairings.insert(key, facts);
        pairings.retain(|_, facts| facts.at(now).is_some());
        self.save(&pairings);
    }

    /// Records how `session`'s console looked on its link, once the computer was found inside its network.
    pub fn confirm(&self, session: &Session, fingerprint: Fingerprint) {
        let mut pairings = self.lock();
        let Some(facts) = pairings.get_mut(&key(session)) else { return };
        if facts.fingerprint.as_ref() == Some(&fingerprint) {
            return;
        }
        facts.fingerprint = Some(fingerprint);
        self.save(&pairings);
    }

    fn save(&self, pairings: &BTreeMap<String, ConsoleFacts>) {
        if let Some(file) = &self.file
            && let Err(error) = save(file, pairings)
        {
            log!("cannot save {}: {error}", file.display());
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, ConsoleFacts>> {
        self.pairings.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Names a pairing without keeping its token: pairing again brings a new token, so a new name.
fn key(session: &Session) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, session.token.as_bytes());
    digest.as_ref()[..16].iter().map(|byte| format!("{byte:02x}")).collect()
}

fn load(path: &Path) -> io::Result<BTreeMap<String, ConsoleFacts>> {
    match fs::read(path) {
        Ok(content) => Ok(serde_json::from_slice(&content)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(error),
    }
}

fn save(path: &Path, pairings: &BTreeMap<String, ConsoleFacts>) -> io::Result<()> {
    replace_file(path, &serde_json::to_vec(pairings)?, 0o600)
}
