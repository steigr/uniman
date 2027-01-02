//! Suspends the tunnel while the computer is inside the console's own network, for a pairing whose switch is on,
//! and resumes it once the computer is outside again.

use crate::broker::pause;
use crate::client::{Host, Settings, Status};
use crate::consoledns::{Answer, DnsSighting};
use crate::facts::{self, ConsoleFacts, FactStore};
use crate::log::log;
use crate::onlink::{Reach, Sighting};
use crate::presence::{Evidence, Place, Presence, Round, weigh};
use crate::public::compare;
use crate::session::Session;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How often the probes are weighed while deciding, as often as the first pings go out.
const ROUND: Duration = Duration::from_secs(1);
/// How often they are weighed while suspended, as often as the console is pinged then.
const SUSPENDED_ROUND: Duration = Duration::from_secs(5);
/// The longest the first connection waits for the probes before it connects anyway.
const DECISION_LIMIT: Duration = Duration::from_secs(8);
/// How long the probes keep running while connected after a network change, a wake or the switch turning on.
const WATCH_AFTER_CHANGE: Duration = Duration::from_secs(15);
const STEP: Duration = Duration::from_millis(100);

pub struct Adaptive {
    session: Session,
    store: Arc<FactStore>,
    switch: Arc<AtomicBool>,
    facts: Option<ConsoleFacts>,
    presence: Presence,
    last: Round,
    was_on: bool,
    watching_until: Option<Instant>,
    next_round: Instant,
}

impl Adaptive {
    pub fn new(settings: &Settings) -> Self {
        Self {
            session: settings.session.clone(),
            store: settings.facts.clone(),
            switch: settings.adaptive.clone(),
            facts: None,
            presence: Presence::default(),
            last: Round::Unknown,
            was_on: false,
            watching_until: None,
            next_round: Instant::now(),
        }
    }

    pub fn is_on(&self) -> bool {
        self.switch.load(Ordering::SeqCst)
    }

    /// Before connecting: whether the computer is inside. Waits a few rounds while the probes may still prove it,
    /// and not at all where none of the console's addresses is on the network.
    pub fn is_inside(&mut self, host: &mut dyn Host, stop: &AtomicBool) -> bool {
        if !self.is_on() {
            return false;
        }
        host.uplink();
        let deadline = Instant::now() + DECISION_LIMIT;
        loop {
            match self.round(host) {
                Place::Inside => return true,
                Place::Unknown => return false,
                Place::Outside => {}
            }
            let is_undecided = matches!(self.last, Round::Pending | Round::Inside { .. });
            if !is_undecided || Instant::now() >= deadline || !self.probe_for(ROUND, host, stop) {
                return false;
            }
        }
    }

    /// While connected, on every tick: watches for a while after a network change, a wake or the switch turning
    /// on, and says whether to suspend the tunnel. The first connection with the switch on counts as turning it
    /// on: it may have been the first one from inside the console's network, before anything was known about it.
    pub fn should_suspend(&mut self, host: &mut dyn Host, has_moved: bool) -> bool {
        let is_on = self.is_on();
        let has_turned_on = is_on && !self.was_on;
        self.was_on = is_on;
        if !is_on {
            self.watching_until = None;
            return false;
        }
        if has_moved {
            self.presence.network_changed();
        }
        if has_moved || has_turned_on {
            self.watch();
        }
        let now = Instant::now();
        match self.watching_until {
            Some(until) if now < until => {}
            _ => {
                self.watching_until = None;
                return false;
            }
        }
        if now < self.next_round {
            self.probe(host);
            return false;
        }
        self.next_round = now + ROUND;
        self.round(host) == Place::Inside
    }

    /// While suspended: returns once the computer is outside again, the switch is turned off or `stop` is set.
    pub fn stay_suspended(&mut self, host: &mut dyn Host, status: &Mutex<Status>, stop: &AtomicBool) {
        log!("inside the console's network, suspending");
        {
            let mut status = status.lock().unwrap_or_else(PoisonError::into_inner);
            let (received_bytes, sent_bytes) = (status.received_bytes, status.sent_bytes);
            *status = Status { received_bytes, sent_bytes, ..Status::idle("suspended", None) };
        }
        self.was_on = true;
        let mut next_round = Instant::now() + SUSPENDED_ROUND;
        while pause(STEP, stop) {
            if !self.is_on() {
                log!("adaptive connection turned off, resuming");
                return;
            }
            let has_moved = host.network_changed();
            if has_moved {
                host.uplink();
                self.presence.network_changed();
            }
            if !has_moved && Instant::now() < next_round {
                self.probe(host);
                continue;
            }
            next_round = Instant::now() + SUSPENDED_ROUND;
            if self.round(host) != Place::Inside {
                log!("outside the console's network again, resuming");
                return;
            }
        }
    }

    fn watch(&mut self) {
        self.watching_until = Some(Instant::now() + WATCH_AFTER_CHANGE);
        self.next_round = Instant::now();
    }

    /// Keeps the probes going for `limit`, so they read answers as they arrive. Returns early after a network
    /// change, and false once `stop` is set.
    fn probe_for(&mut self, limit: Duration, host: &mut dyn Host, stop: &AtomicBool) -> bool {
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if !pause(STEP, stop) {
                return false;
            }
            if host.network_changed() {
                host.uplink();
                self.presence.network_changed();
                return true;
            }
            self.probe(host);
        }
        true
    }

    fn probe(&mut self, host: &mut dyn Host) {
        if let Some(facts) = &self.facts {
            probe(facts, host);
        }
    }

    /// Weighs what the probes found so far and turns it into a place. Remembers how the console looked once the
    /// computer counts as inside.
    fn round(&mut self, host: &mut dyn Host) -> Place {
        self.facts = self.store.recall(&self.session, facts::now());
        let round = match &self.facts {
            None => Round::Unknown,
            Some(facts) => {
                let (pings, dns, external) = probe(facts, host);
                let networks = host.networks();
                let neighbours: Vec<(IpAddr, [u8; 6])> = answering(&pings, &dns)
                    .into_iter()
                    .filter_map(|address| Some((address, host.neighbour(address)?)))
                    .collect();
                let public = compare(&networks, external, &[], facts);
                let evidence =
                    Evidence { facts: Some(facts), networks: &networks, pings: &pings, dns: &dns, public, neighbours: &neighbours };
                weigh(&evidence)
            }
        };
        let place = self.presence.observe(&round);
        if let (Place::Inside, Round::Inside { fingerprint }) = (place, &round) {
            self.store.confirm(&self.session, fingerprint.clone());
        }
        self.last = round;
        place
    }
}

fn probe(facts: &ConsoleFacts, host: &mut dyn Host) -> (Vec<Sighting>, Vec<DnsSighting>, Option<Ipv4Addr>) {
    (host.reach(&facts.lan_addresses), host.ask_dns(&facts.dns), host.external_address())
}

/// The addresses that answered on the link, to look up in the neighbour table.
fn answering(pings: &[Sighting], dns: &[DnsSighting]) -> Vec<IpAddr> {
    let pinged = pings.iter().filter(|sighting| matches!(sighting.reach, Reach::OnLink { .. })).map(|sighting| sighting.address);
    let asked = dns
        .iter()
        .filter(|sighting| matches!(sighting.answer, Answer::Match { .. } | Answer::Mismatch { .. }))
        .map(|sighting| sighting.server);
    let mut addresses: Vec<IpAddr> = pinged.chain(asked).collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}
