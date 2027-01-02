//! Decides from the probes whether the computer is inside the console's network. Being wrong toward "outside" only
//! costs a tunnel that was not needed; being wrong toward "inside" can leak traffic, so every doubt means outside.

use crate::consoledns::{Answer, DnsSighting};
use crate::facts::{ConsoleFacts, Fingerprint};
use crate::onlink::{Reach, Sighting, on_link};
use crate::public::{Comparison, Kinship, Source};
use crate::system::Cidr;
use std::net::IpAddr;

/// Rounds in a row that must find the computer inside before it counts as inside.
pub const ROUNDS_TO_ENTER: u32 = 3;
/// Rounds in a row without proof that make an inside computer count as outside again.
pub const MISSES_TO_LEAVE: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Place {
    Inside,
    Outside,
    /// Nothing is known about the console's network yet, as before the first connection. It behaves like outside.
    Unknown,
}

/// Everything the probes found out in one round, about the console `facts` describe.
pub struct Evidence<'a> {
    pub facts: Option<&'a ConsoleFacts>,
    /// The networks the uplink is attached to.
    pub networks: &'a [Cidr],
    /// The pings to the console's addresses.
    pub pings: &'a [Sighting],
    /// The questions to the console's DNS addresses.
    pub dns: &'a [DnsSighting],
    pub public: Comparison,
    /// The hardware addresses the neighbour table holds for the console's addresses.
    pub neighbours: &'a [(IpAddr, [u8; 6])],
}

/// Why a round found the computer outside however the other probes look.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Reason {
    /// None of the console's addresses lies on the uplink's networks.
    NotOnThisNetwork,
    /// A router returned a ping to one of the console's addresses: the address is behind it.
    Routed,
    /// What answered on the link does not look like the console did: another TTL, DNS name or hardware address.
    Impostor,
}

/// What one round says.
#[derive(Debug, Clone, PartialEq)]
pub enum Round {
    /// No facts about the console yet.
    Unknown,
    /// The console's addresses are on the link, but nothing answered yet.
    Pending,
    /// Something on the link answered, but nothing showed it is the console.
    Unproven,
    Outside(Reason),
    /// The console answered on the link and proved who it is. `fingerprint` is how it looked, to remember.
    Inside { fingerprint: Fingerprint },
}

/// One round: inside needs an answer from the console's address on the link, where no router could have passed it
/// on, and at least one thing that proves the answer came from the console and not from a look-alike. Many
/// networks use the console's private addresses, and many routers answer pings and name themselves.
pub fn weigh(evidence: &Evidence) -> Round {
    let Some(facts) = evidence.facts else { return Round::Unknown };
    let mut addresses = facts.lan_addresses.clone();
    addresses.extend(&facts.dns);
    let nearby = on_link(&addresses, evidence.networks);
    if nearby.is_empty() {
        return Round::Outside(Reason::NotOnThisNetwork);
    }
    let pings: Vec<&Sighting> = evidence.pings.iter().filter(|sighting| nearby.contains(&sighting.address)).collect();
    let dns: Vec<&DnsSighting> = evidence.dns.iter().filter(|sighting| nearby.contains(&sighting.server)).collect();
    if pings.iter().any(|sighting| matches!(sighting.reach, Reach::Routed { .. })) {
        return Round::Outside(Reason::Routed);
    }
    let answered: Vec<(IpAddr, Option<u8>)> = pings
        .iter()
        .filter_map(|sighting| match sighting.reach {
            Reach::OnLink { ttl } => Some((sighting.address, ttl)),
            _ => None,
        })
        .chain(dns.iter().filter_map(|sighting| match &sighting.answer {
            Answer::Match { ttl, .. } | Answer::Mismatch { ttl } => Some((sighting.server, *ttl)),
            _ => None,
        }))
        .collect();
    let seen = Fingerprint {
        ttl: answered.iter().find_map(|(_, ttl)| *ttl),
        name: dns.iter().find_map(|sighting| match &sighting.answer {
            Answer::Match { name, .. } => Some(name.clone()),
            _ => None,
        }),
        mac: evidence
            .neighbours
            .iter()
            .find(|(address, _)| answered.iter().any(|(answering, _)| answering == address))
            .map(|(_, mac)| *mac),
    };
    let known = facts.fingerprint.clone().unwrap_or_default();
    let is_impostor = differs(&known.ttl, &seen.ttl) || differs(&known.name, &seen.name) || differs(&known.mac, &seen.mac);
    let is_own_prefix = evidence.public.kinship == Kinship::SamePrefix;
    if is_impostor && !is_own_prefix {
        return Round::Outside(Reason::Impostor);
    }
    if answered.is_empty() {
        let has_gone_quiet = pings.iter().any(|sighting| sighting.reach == Reach::Unreachable)
            || dns.iter().any(|sighting| sighting.answer == Answer::Unreachable);
        return if has_gone_quiet { Round::Unproven } else { Round::Pending };
    }
    let is_known_device = matches(&known.mac, &seen.mac);
    let is_known_look = matches(&known.ttl, &seen.ttl)
        && matches(&known.name, &seen.name)
        && evidence.public.kinship != Kinship::Different;
    // Only the gateway's own external address counts: behind carrier-grade NAT, STUN sees the same public address
    // from countless networks, while the gateway there reports an address of the carrier's.
    let is_behind_its_nat =
        evidence.public == Comparison { kinship: Kinship::SameNat, source: Some(Source::Gateway) };
    if !(is_own_prefix || is_known_device || is_known_look || is_behind_its_nat) {
        return Round::Unproven;
    }
    let fingerprint = Fingerprint {
        ttl: seen.ttl.or(known.ttl),
        name: seen.name.or(known.name),
        mac: seen.mac.or(known.mac),
    };
    Round::Inside { fingerprint }
}

/// Both are known and they are not the same.
fn differs<T: PartialEq>(known: &Option<T>, seen: &Option<T>) -> bool {
    known.is_some() && seen.is_some() && known != seen
}

/// Both are known and they are the same.
fn matches<T: PartialEq>(known: &Option<T>, seen: &Option<T>) -> bool {
    known.is_some() && known == seen
}

/// Turns rounds into a place, slow to enter and quick to leave, so a Wi-Fi roam does not flap the tunnel and
/// leaving home does not keep it down.
#[derive(Debug, Clone)]
pub struct Presence {
    place: Place,
    streak: u32,
    misses: u32,
    has_moved: bool,
}

impl Default for Presence {
    fn default() -> Self {
        Self { place: Place::Unknown, streak: 0, misses: 0, has_moved: false }
    }
}

impl Presence {
    pub fn place(&self) -> Place {
        self.place
    }

    /// The computer may be on another network now: the next round that answers without proof leaves at once.
    pub fn network_changed(&mut self) {
        self.has_moved = true;
        self.streak = 0;
    }

    pub fn observe(&mut self, round: &Round) -> Place {
        match round {
            Round::Unknown => {
                *self = Self::default();
            }
            Round::Outside(_) => {
                *self = Self { place: Place::Outside, ..Self::default() };
            }
            Round::Inside { .. } => {
                if self.place == Place::Unknown {
                    self.place = Place::Outside;
                }
                self.streak += 1;
                self.misses = 0;
                if self.streak >= ROUNDS_TO_ENTER || self.place == Place::Inside {
                    self.place = Place::Inside;
                    self.has_moved = false;
                }
            }
            Round::Unproven | Round::Pending => {
                self.streak = 0;
                if self.place != Place::Inside {
                    self.place = Place::Outside;
                    self.has_moved = self.has_moved && *round == Round::Pending;
                    return self.place;
                }
                self.misses += 1;
                let leaves_at_once = self.has_moved && *round == Round::Unproven;
                if leaves_at_once || self.misses >= MISSES_TO_LEAVE {
                    *self = Self { place: Place::Outside, ..Self::default() };
                }
            }
        }
        self.place
    }
}
