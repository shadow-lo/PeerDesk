//! Signed remote input, for the administrator helper (`admin.rs` in the app).
//!
//! The helper runs with rights every program of this Windows user would like
//! to have, and gets its input from PeerDesk, which runs with ordinary rights:
//! another program can put itself in PeerDesk's place, or change it. So the
//! helper takes nothing on PeerDesk's word. The viewer's device signs every
//! event with the key its ID stands for, and the helper checks it against the
//! devices an administrator allowed. PeerDesk only carries it.
//!
//! What is signed names the computer it is for and a random challenge the
//! helper made for this one connection, and the events are numbered without
//! gaps: an event cannot be made up, changed, left out, played again or used
//! on another computer. Holding events back, or showing the viewer a wrong
//! picture, stays possible.

use iroh::{SecretKey, Signature};
use peerdesk_proto::{InputEvent, SealedInput};

use crate::NodeId;

/// Keeps these signatures apart from everything else the key signs.
const CONTEXT: &[u8] = b"PeerDesk sealed input 1\0";

fn signed_bytes(host: &NodeId, challenge: &[u8; 32], seq: u64, event: &InputEvent) -> Vec<u8> {
    let mut out = Vec::with_capacity(CONTEXT.len() + 32 + 32 + 8 + 16);
    out.extend_from_slice(CONTEXT);
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(challenge);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&postcard::to_stdvec(event).expect("plain data always encodes"));
    out
}

/// Viewer: signs input for one helper.
pub struct Sealer {
    key: SecretKey,
    host: NodeId,
    challenge: [u8; 32],
    seq: u64,
}

impl Sealer {
    /// `host`: the computer being controlled, as the connection proved it.
    pub fn new(key: SecretKey, host: NodeId, challenge: [u8; 32]) -> Self {
        Self {
            key,
            host,
            challenge,
            seq: 0,
        }
    }

    pub fn seal(&mut self, event: InputEvent) -> SealedInput {
        let seq = self.seq;
        self.seq += 1;
        let bytes = signed_bytes(&self.host, &self.challenge, seq, &event);
        let signature = self.key.sign(&bytes).to_bytes();
        let (halves, _) = signature.as_chunks::<32>();
        SealedInput {
            seq,
            event,
            signature: [halves[0], halves[1]],
        }
    }
}

/// Helper: takes only what `device` signed for this computer and for this
/// very connection.
pub struct Opener {
    device: NodeId,
    host: NodeId,
    challenge: [u8; 32],
    next: u64,
}

impl Opener {
    pub fn new(device: NodeId, host: NodeId) -> anyhow::Result<Self> {
        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(|e| anyhow::anyhow!("random numbers: {e}"))?;
        Ok(Self {
            device,
            host,
            challenge,
            next: 0,
        })
    }

    pub fn challenge(&self) -> [u8; 32] {
        self.challenge
    }

    /// The event, if it is the next one and the device signed it.
    pub fn open(&mut self, sealed: &SealedInput) -> Option<InputEvent> {
        if sealed.seq != self.next {
            return None;
        }
        let bytes = signed_bytes(&self.host, &self.challenge, sealed.seq, &sealed.event);
        let signature: [u8; 64] = sealed.signature.as_flattened().try_into().ok()?;
        self.device
            .verify(&bytes, &Signature::from_bytes(&signature))
            .ok()?;
        self.next += 1;
        Some(sealed.event)
    }
}

#[cfg(test)]
mod tests {
    use peerdesk_proto::MouseButton;

    use super::*;

    fn key(n: u8) -> SecretKey {
        SecretKey::from_bytes(&[n; 32])
    }

    fn click(down: bool) -> InputEvent {
        InputEvent::MouseButton {
            button: MouseButton::Left,
            down,
        }
    }

    fn pair() -> (Sealer, Opener) {
        let host = key(1).public();
        let opener = Opener::new(key(2).public(), host).unwrap();
        (Sealer::new(key(2), host, opener.challenge()), opener)
    }

    #[test]
    fn signed_events_come_through_in_order() {
        let (mut sealer, mut opener) = pair();
        for event in [
            InputEvent::MouseMove { x: 0.25, y: 0.75 },
            click(true),
            click(false),
            InputEvent::Char('ş'),
            InputEvent::Char('😀'),
            InputEvent::ReleaseAll,
        ] {
            assert_eq!(opener.open(&sealer.seal(event)), Some(event));
        }
    }

    #[test]
    fn changed_repeated_and_skipped_events_are_refused() {
        let (mut sealer, mut opener) = pair();
        let first = sealer.seal(click(true));
        let mut changed = first.clone();
        changed.event = click(false);
        assert_eq!(opener.open(&changed), None);
        assert!(opener.open(&first).is_some());
        assert_eq!(opener.open(&first), None, "played again");
        let mut renumbered = first;
        renumbered.seq = 1;
        assert_eq!(opener.open(&renumbered), None);
        let second = sealer.seal(click(false));
        let third = sealer.seal(click(true));
        assert_eq!(opener.open(&third), None, "one left out");
        assert!(opener.open(&second).is_some() && opener.open(&third).is_some());
    }

    #[test]
    fn only_the_allowed_device_for_this_computer_and_connection() {
        let host = key(1).public();
        let mut opener = Opener::new(key(2).public(), host).unwrap();
        let challenge = opener.challenge();
        let mut try_with = |key, host, challenge| {
            opener.open(&Sealer::new(key, host, challenge).seal(click(true)))
        };
        // The shared computer's own key: any program there can have it.
        assert_eq!(try_with(key(1), host, challenge), None);
        assert_eq!(try_with(key(3), host, challenge), None);
        assert_eq!(try_with(key(2), key(4).public(), challenge), None);
        assert_eq!(try_with(key(2), host, [0; 32]), None);
        assert!(try_with(key(2), host, challenge).is_some());
        let other = Opener::new(key(2).public(), host).unwrap();
        assert_ne!(other.challenge(), challenge);
    }
}
