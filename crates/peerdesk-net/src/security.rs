//! Who may knock on the doorbell, and how often.
//!
//! - Restricted mode: only devices on an allow-list (the ones we connected
//!   with before) reach the approval dialog; everyone else is turned away
//!   automatically.
//! - Rate limits: per peer ID (stops prompt spam) and for everyone together
//!   (stops spam with throwaway IDs).
//!
//! - Online status: who may learn that this device is on ([`Visibility`]),
//!   and how often they may ask. Counted apart from connection requests, so
//!   neither can use up the other's allowance.
//!
//! The approval dialog is always required on top of this.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

use peerdesk_proto::RejectReason;

use crate::NodeId;

const WINDOW: Duration = Duration::from_secs(60);
/// Connection requests one peer ID may make per minute.
const PER_PEER_REQUESTS: usize = 5;
/// Connection requests from everyone together per minute.
const GLOBAL_REQUESTS: usize = 30;
/// Questions about the online status one device may ask per minute. A device
/// asks once a minute, and again when its window comes back.
const PER_PEER_ASKS: usize = 6;
/// Such questions from all devices not on the user's list together per minute.
const GLOBAL_ASKS: usize = 60;

/// Who may learn that this device is online (see [`crate::presence`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Visibility {
    /// Nobody: every question goes unanswered.
    #[default]
    Nobody,
    /// The devices on the user's list.
    Devices,
    /// Whoever knows the ID.
    Everyone,
}

#[derive(Default)]
pub struct Security {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// `Some` = restricted mode: only these peers may ask.
    allowed: Option<HashSet<NodeId>>,
    /// Devices on the user's list: limited per device only, never by the
    /// shared budget that strangers use up.
    known: HashSet<NodeId>,
    requests: HashMap<NodeId, VecDeque<Instant>>,
    all_requests: VecDeque<Instant>,
    visibility: Visibility,
    /// Answered questions about the online status, by who asked.
    asks: HashMap<NodeId, VecDeque<Instant>>,
    /// Those of devices not on the list.
    all_asks: VecDeque<Instant>,
}

impl Security {
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricted mode on (`Some`, with the peers that may still ask) or off.
    pub fn set_allowed(&self, allowed: Option<HashSet<NodeId>>) {
        self.state.lock().unwrap().allowed = allowed;
    }

    /// Devices on the user's list. They are limited per device only, so a
    /// flood of requests from unknown IDs cannot lock them out.
    pub fn set_known(&self, known: HashSet<NodeId>) {
        self.state.lock().unwrap().known = known;
    }

    pub fn restricted(&self) -> bool {
        self.state.lock().unwrap().allowed.is_some()
    }

    /// Who may learn that this device is online. Nobody, until this is called.
    pub fn set_visibility(&self, visibility: Visibility) {
        self.state.lock().unwrap().visibility = visibility;
    }

    /// Whether `asker` (a proven ID) is told now that this device is online.
    /// Everybody else gets no answer at all, whatever the reason.
    pub fn may_see(&self, asker: NodeId) -> bool {
        self.may_see_at(asker, Instant::now())
    }

    fn may_see_at(&self, asker: NodeId, now: Instant) -> bool {
        let mut st = self.state.lock().unwrap();
        let known = st.known.contains(&asker);
        match st.visibility {
            Visibility::Nobody => return false,
            Visibility::Devices if !known => return false,
            Visibility::Devices | Visibility::Everyone => {}
        }
        st.asks.retain(|_, q| {
            prune(q, now);
            !q.is_empty()
        });
        prune(&mut st.all_asks, now);
        if st
            .asks
            .get(&asker)
            .is_some_and(|q| q.len() >= PER_PEER_ASKS)
        {
            return false;
        }
        // As with requests: strangers share one budget, listed devices do not.
        if !known {
            if st.all_asks.len() >= GLOBAL_ASKS {
                return false;
            }
            st.all_asks.push_back(now);
        }
        st.asks.entry(asker).or_default().push_back(now);
        true
    }

    /// Decide whether a connection request may reach the approval dialog.
    pub fn check(&self, peer: NodeId) -> Result<(), RejectReason> {
        self.check_at(peer, Instant::now())
    }

    fn check_at(&self, peer: NodeId, now: Instant) -> Result<(), RejectReason> {
        let mut st = self.state.lock().unwrap();
        if st.allowed.as_ref().is_some_and(|a| !a.contains(&peer)) {
            // Turned away without asking anyone; costs us nothing to repeat.
            return Err(RejectReason::NotAllowed);
        }

        // Forget old entries everywhere so the table cannot grow forever.
        st.requests.retain(|_, q| {
            prune(q, now);
            !q.is_empty()
        });
        prune(&mut st.all_requests, now);

        // A refused request is not recorded, so it does not use up the
        // sender's own allowance.
        if st
            .requests
            .get(&peer)
            .is_some_and(|q| q.len() >= PER_PEER_REQUESTS)
        {
            return Err(RejectReason::RateLimited);
        }
        if !st.known.contains(&peer) {
            if st.all_requests.len() >= GLOBAL_REQUESTS {
                return Err(RejectReason::RateLimited);
            }
            st.all_requests.push_back(now);
        }
        st.requests.entry(peer).or_default().push_back(now);
        Ok(())
    }
}

fn prune(q: &mut VecDeque<Instant>, now: Instant) {
    while q.front().is_some_and(|t| now.duration_since(*t) > WINDOW) {
        q.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(n: u8) -> NodeId {
        iroh::SecretKey::from_bytes(&[n; 32]).public()
    }

    #[test]
    fn open_mode_only_rate_limits() {
        let s = Security::new();
        for _ in 0..PER_PEER_REQUESTS {
            assert_eq!(s.check(peer(1)), Ok(()));
        }
        assert_eq!(s.check(peer(1)), Err(RejectReason::RateLimited));
        assert_eq!(s.check(peer(2)), Ok(()));
    }

    #[test]
    fn restricted_mode_turns_strangers_away() {
        let s = Security::new();
        s.set_allowed(Some([peer(1)].into()));
        assert!(s.restricted());
        assert_eq!(s.check(peer(1)), Ok(()));
        assert_eq!(s.check(peer(2)), Err(RejectReason::NotAllowed));
        s.set_allowed(None);
        assert_eq!(s.check(peer(2)), Ok(()));
    }

    #[test]
    fn strangers_cannot_lock_out_known_devices() {
        let s = Security::new();
        s.set_known([peer(200)].into());
        for n in 0..GLOBAL_REQUESTS as u8 {
            assert_eq!(s.check(peer(n)), Ok(()));
        }
        assert_eq!(s.check(peer(100)), Err(RejectReason::RateLimited));
        assert_eq!(s.check(peer(200)), Ok(()));
    }

    #[test]
    fn known_devices_are_limited_per_device() {
        let s = Security::new();
        s.set_known([peer(1)].into());
        for _ in 0..PER_PEER_REQUESTS {
            assert_eq!(s.check(peer(1)), Ok(()));
        }
        assert_eq!(s.check(peer(1)), Err(RejectReason::RateLimited));
        assert_eq!(s.check(peer(2)), Ok(()));
    }

    #[test]
    fn online_status_is_told_to_whom_the_user_chose() {
        let s = Security::new();
        s.set_known([peer(1)].into());
        // Nobody, until the app says otherwise.
        assert!(!s.may_see(peer(1)));
        s.set_visibility(Visibility::Devices);
        assert!(s.may_see(peer(1)));
        assert!(!s.may_see(peer(2)));
        s.set_visibility(Visibility::Everyone);
        assert!(s.may_see(peer(2)));
        s.set_visibility(Visibility::Nobody);
        assert!(!s.may_see(peer(1)));
        assert!(!s.may_see(peer(2)));
    }

    #[test]
    fn questions_are_limited_apart_from_requests() {
        let s = Security::new();
        s.set_known([peer(200)].into());
        s.set_visibility(Visibility::Everyone);
        for _ in 0..PER_PEER_ASKS {
            assert!(s.may_see(peer(1)));
        }
        assert!(!s.may_see(peer(1)));
        // Its connection requests are still its own.
        assert_eq!(s.check(peer(1)), Ok(()));
        // Strangers share one budget; a listed device is not held up by it.
        for n in 0..(GLOBAL_ASKS - PER_PEER_ASKS) as u8 {
            assert!(s.may_see(peer(n + 2)));
        }
        assert!(!s.may_see(peer(150)));
        assert!(s.may_see(peer(200)));
        // A minute later everybody may ask again, and nothing is kept.
        let later = Instant::now() + WINDOW + Duration::from_secs(1);
        assert!(s.may_see_at(peer(1), later));
        let st = s.state.lock().unwrap();
        assert_eq!(st.asks.len(), 1);
        assert_eq!(st.all_asks.len(), 1);
    }

    #[test]
    fn old_entries_are_forgotten() {
        let s = Security::new();
        let now = Instant::now();
        for n in 0..10 {
            assert_eq!(s.check_at(peer(n), now), Ok(()));
        }
        assert_eq!(s.state.lock().unwrap().requests.len(), 10);
        let later = now + WINDOW + Duration::from_secs(1);
        assert_eq!(s.check_at(peer(50), later), Ok(()));
        let st = s.state.lock().unwrap();
        assert_eq!(st.requests.len(), 1);
        assert_eq!(st.all_requests.len(), 1);
    }
}
