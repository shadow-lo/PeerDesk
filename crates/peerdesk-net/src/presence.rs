//! Online status: "are you on?", asked and answered outside any session.
//!
//! The question goes to the doorbell (the permanent ID) under an ALPN of its
//! own ([`PRESENCE_ALPN`]). A version that does not know it refuses the
//! connection while it is set up: nobody is asked anything there, and the
//! asker sees a device that does not answer.
//!
//! - **Asking** happens from an endpoint of its own, relay-only like the
//!   doorbell and with a key made up each time it is opened, so the relay
//!   servers see an ID they do not know asking, not ours. It is opened with the
//!   first question and closed after a while without one ([`IDLE`]).
//! - **Who asks** is said inside the encrypted connection: the permanent ID
//!   and its signature over the throwaway ID the question comes from and the
//!   ID it goes to ([`question`]). So the proof is of no use from another
//!   endpoint, nor towards another device.
//! - **The answer** is "online" or nothing at all. Whom it is given to is the
//!   user's choice ([`crate::security::Visibility`]); not on the list, asking
//!   too often and a proof that does not hold all look the same.
//! - **Where a device is** (its relay server) is looked up once and kept for a
//!   while ([`KNOWN_FOR`]), not looked up with every question: each lookup
//!   tells the address directory which ID this computer is interested in.
//!
//! What this cannot hide: a relay server knows which IDs are connected to it,
//! sees the IP address a question comes from, and which ID it is for.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use iroh::{
    Endpoint, EndpointAddr, RelayUrl, SecretKey, Signature,
    endpoint::{Connection, presets},
    protocol::{AcceptError, ProtocolHandler},
};
use n0_future::StreamExt;
pub use peerdesk_proto::PRESENCE_ALPN;
use tokio::sync::Mutex;

use crate::{NodeId, RelayChoice, Shared};

/// Says what a signature is for, so that it can never pass for another one.
const CONTEXT: &[u8] = b"PeerDesk presence 1\0";
/// A question: the asker's permanent ID (32 bytes) and its signature (64).
const QUESTION_LEN: usize = 32 + 64;
/// The whole answer. Anything else, or none, is "not known to be online".
const ONLINE: u8 = 1;
/// One question, from connecting to the answer.
const ASK_TIMEOUT: Duration = Duration::from_secs(8);
/// How long the asked side waits for the question once somebody connected.
const QUESTION_TIMEOUT: Duration = Duration::from_secs(5);
/// Finding out which relay server a device is on.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a relay address that was found is used before it is looked up
/// again. A device that moved to another relay server meanwhile shows as not
/// online until then.
const KNOWN_FOR: Duration = Duration::from_secs(15 * 60);
/// How long a device that could not be found is left alone.
const UNKNOWN_FOR: Duration = Duration::from_secs(5 * 60);
/// The asking endpoint is closed after this long without a question (the app
/// asks once a minute while its window is open).
const IDLE: Duration = Duration::from_secs(150);
/// Devices remembered at most, before the stale ones are dropped.
const BOOK_SIZE: usize = 256;

/// What the asker signs with its permanent key.
fn signed(via: &NodeId, target: &NodeId) -> Vec<u8> {
    [CONTEXT, via.as_bytes(), target.as_bytes()].concat()
}

/// The question of `key`'s owner to `target`, asked from the endpoint `via`.
fn question(key: &SecretKey, via: &NodeId, target: &NodeId) -> [u8; QUESTION_LEN] {
    let mut out = [0u8; QUESTION_LEN];
    out[..32].copy_from_slice(key.public().as_bytes());
    out[32..].copy_from_slice(&key.sign(&signed(via, target)).to_bytes());
    out
}

/// Who asks, if the question was made for this connection: from `via`, to `target`.
fn asker(question: &[u8; QUESTION_LEN], via: &NodeId, target: &NodeId) -> Option<NodeId> {
    let id = NodeId::from_bytes(question[..32].try_into().ok()?).ok()?;
    let signature = Signature::from_bytes(question[32..].try_into().ok()?);
    id.verify(&signed(via, target), &signature).ok()?;
    Some(id)
}

/// The asked side, on the doorbell endpoint.
#[derive(Clone)]
pub(crate) struct PresenceProtocol {
    pub(crate) shared: Arc<Shared>,
    /// The doorbell's own ID: a question must be made out to it.
    pub(crate) me: NodeId,
}

impl std::fmt::Debug for PresenceProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PresenceProtocol")
    }
}

impl ProtocolHandler for PresenceProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        if let Err(e) = self.answer(&connection).await {
            tracing::debug!("online status question: {e:#}");
        }
        Ok(())
    }
}

impl PresenceProtocol {
    async fn answer(&self, conn: &Connection) -> Result<()> {
        let (mut send, mut recv) = tokio::time::timeout(QUESTION_TIMEOUT, conn.accept_bi())
            .await
            .context("no question")??;
        let mut question = [0u8; QUESTION_LEN];
        tokio::time::timeout(QUESTION_TIMEOUT, recv.read_exact(&mut question))
            .await
            .context("no question")??;
        let allowed = asker(&question, &conn.remote_id(), &self.me)
            .is_some_and(|id| self.shared.security.may_see(id));
        if !allowed {
            // No word about why, and none that the question arrived.
            conn.close(0u32.into(), b"");
            return Ok(());
        }
        send.write_all(&[ONLINE]).await?;
        send.finish()?;
        // The asker closes when it has read the answer.
        let _ = tokio::time::timeout(Duration::from_secs(3), conn.closed()).await;
        conn.close(0u32.into(), b"");
        Ok(())
    }
}

/// A device's relay server as it was last looked up (`None`: not found).
struct Known {
    relay: Option<RelayUrl>,
    at: Instant,
}

impl Known {
    fn fresh(&self, now: Instant) -> bool {
        let keep = if self.relay.is_some() {
            KNOWN_FOR
        } else {
            UNKNOWN_FOR
        };
        now.duration_since(self.at) < keep
    }
}

/// The asking side of a node.
pub(crate) struct Asking {
    /// The permanent identity, which signs the questions.
    key: SecretKey,
    relay: RelayChoice,
    /// The endpoint the questions are asked from, while there are any.
    slot: Mutex<Option<Endpoint>>,
    used: StdMutex<Instant>,
    closed: AtomicBool,
    book: StdMutex<HashMap<NodeId, Known>>,
}

impl Asking {
    pub(crate) fn new(key: SecretKey, relay: RelayChoice) -> Self {
        Self {
            key,
            relay,
            slot: Mutex::new(None),
            used: StdMutex::new(Instant::now()),
            closed: AtomicBool::new(false),
            book: StdMutex::new(HashMap::new()),
        }
    }

    /// Whether `peer` is online and lets this device know. `door` is the
    /// doorbell endpoint, whose address directory finds the peer's relay.
    pub(crate) async fn is_online(self: &Arc<Self>, door: &Endpoint, peer: NodeId) -> bool {
        // Without a relay server of our own there is nobody to ask through,
        // and a lookup now would only say "not found" for minutes to come.
        if door.addr().relay_urls().next().is_none() {
            return false;
        }
        let Some(relay) = self.relay_of(door, peer).await else {
            return false;
        };
        let addr = EndpointAddr::new(peer).with_relay_url(relay);
        match tokio::time::timeout(ASK_TIMEOUT, self.ask(addr)).await {
            Ok(Ok(online)) => online,
            Ok(Err(e)) => {
                tracing::debug!("asking {}: {e:#}", peer.fmt_short());
                false
            }
            Err(_) => false,
        }
    }

    /// Ask the device at `addr`. `false`: it did not say that it is online.
    async fn ask(self: &Arc<Self>, addr: EndpointAddr) -> Result<bool> {
        let ep = self.endpoint().await?;
        let target = addr.id;
        let conn = ep.connect(addr, PRESENCE_ALPN).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&question(&self.key, &ep.id(), &target))
            .await?;
        send.finish()?;
        let mut answer = [0u8; 1];
        let online = recv.read_exact(&mut answer).await.is_ok() && answer[0] == ONLINE;
        conn.close(0u32.into(), b"");
        Ok(online)
    }

    /// The endpoint to ask from: the open one, or a new one under a new key.
    async fn endpoint(self: &Arc<Self>) -> Result<Endpoint> {
        *self.used.lock().unwrap() = Instant::now();
        let mut slot = self.slot.lock().await;
        if let Some(ep) = slot.as_ref() {
            return Ok(ep.clone());
        }
        if self.closed.load(Ordering::SeqCst) {
            bail!("node shut down");
        }
        // No address directory: its key is nobody's business, and the
        // addresses it asks at are handed to it.
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::generate())
            .relay_mode(self.relay.mode());
        if !matches!(self.relay, RelayChoice::Disabled) {
            // As on the doorbell: no UDP socket, so no IP address can leak.
            builder = builder.clear_ip_transports();
        }
        let ep = builder
            .bind()
            .await
            .context("failed to bind the asking endpoint")?;
        *slot = Some(ep.clone());
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(IDLE / 5).await;
                let mut slot = me.slot.lock().await;
                if slot.is_none() {
                    return;
                }
                if me.used.lock().unwrap().elapsed() >= IDLE {
                    if let Some(ep) = slot.take() {
                        ep.close().await;
                    }
                    return;
                }
            }
        });
        Ok(ep)
    }

    /// The relay server `peer` is on: as remembered, or looked up now.
    async fn relay_of(&self, door: &Endpoint, peer: NodeId) -> Option<RelayUrl> {
        let now = Instant::now();
        if let Some(known) = self.book.lock().unwrap().get(&peer)
            && known.fresh(now)
        {
            return known.relay.clone();
        }
        let relay = tokio::time::timeout(LOOKUP_TIMEOUT, lookup(door, peer))
            .await
            .ok()
            .flatten();
        let mut book = self.book.lock().unwrap();
        if book.len() >= BOOK_SIZE {
            book.retain(|_, known| known.fresh(now));
        }
        book.insert(
            peer,
            Known {
                relay: relay.clone(),
                at: now,
            },
        );
        relay
    }

    /// Stop asking for good (the node shuts down).
    pub(crate) async fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Some(ep) = self.slot.lock().await.take() {
            ep.close().await;
        }
    }
}

/// Ask the address directory for the relay server of `peer`.
async fn lookup(door: &Endpoint, peer: NodeId) -> Option<RelayUrl> {
    let found = door.address_lookup().ok()?.resolve(peer);
    let mut found = std::pin::pin!(found);
    while let Some(item) = found.next().await {
        match item {
            Ok(Ok(item)) => {
                if let Some(relay) = item.to_endpoint_addr().relay_urls().next() {
                    return Some(relay.clone());
                }
            }
            // One service failed; another may still answer.
            Ok(Err(_)) => {}
            Err(_) => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Node, NodeOptions, security::Visibility};

    /// Two nodes without any relay: (the asked one, the asking one).
    async fn pair(tag: &str) -> (Node, Node) {
        let opts = NodeOptions {
            relay: RelayChoice::Disabled,
            ..Default::default()
        };
        let dir = std::env::temp_dir().join(format!("peerdesk-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let host = Node::bind(SecretKey::generate(), &dir.join("a"), opts.clone())
            .await
            .unwrap();
        let guest = Node::bind(SecretKey::generate(), &dir.join("b"), opts)
            .await
            .unwrap();
        (host, guest)
    }

    async fn ask(guest: &Node, host: &Node) -> bool {
        let at = host.door.endpoint().addr();
        tokio::time::timeout(Duration::from_secs(20), guest.asking.ask(at))
            .await
            .expect("timed out")
            .unwrap()
    }

    #[tokio::test]
    async fn answered_as_the_user_chose() {
        let (host, guest) = pair("presence").await;
        // Nobody, until the app says otherwise.
        assert!(!ask(&guest, &host).await);
        host.security().set_visibility(Visibility::Devices);
        assert!(!ask(&guest, &host).await);
        host.security().set_known([guest.id()].into());
        assert!(ask(&guest, &host).await);
        host.security().set_known(Default::default());
        host.security().set_visibility(Visibility::Everyone);
        assert!(ask(&guest, &host).await);
        host.security().set_visibility(Visibility::Nobody);
        assert!(!ask(&guest, &host).await);
        // The questions came from an ID of their own, not the permanent one.
        let via = guest.asking.endpoint().await.unwrap().id();
        assert_ne!(via, guest.id());
        assert_ne!(via, guest.session_ep().id());
        host.close().await;
        guest.close().await;
    }

    /// Send `question` to the host from a new endpoint and say whether
    /// "online" came back.
    async fn send(host: &Node, from: &Endpoint, question: [u8; QUESTION_LEN]) -> bool {
        let sent = async {
            let conn = from
                .connect(host.door.endpoint().addr(), PRESENCE_ALPN)
                .await
                .unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&question).await.unwrap();
            send.finish().unwrap();
            let mut answer = [0u8; 1];
            recv.read_exact(&mut answer).await.is_ok() && answer[0] == ONLINE
        };
        tokio::time::timeout(Duration::from_secs(20), sent)
            .await
            .expect("timed out")
    }

    #[tokio::test]
    async fn a_question_holds_only_where_it_was_made_for() {
        let (host, guest) = pair("presence-proof").await;
        host.security().set_visibility(Visibility::Devices);
        host.security().set_known([guest.id()].into());
        let key = guest.secret_key().clone();
        let other = Endpoint::builder(presets::Minimal)
            .relay_mode(iroh::RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        // Its own, made out to the host: answered.
        assert!(send(&host, &other, question(&key, &other.id(), &host.id())).await);
        // Made for another endpoint (one that overheard it, say).
        let elsewhere = SecretKey::generate().public();
        assert!(!send(&host, &other, question(&key, &elsewhere, &host.id())).await);
        // Made out to another device (the host of that one passing it on).
        assert!(!send(&host, &other, question(&key, &other.id(), &elsewhere)).await);
        // Signed by somebody who only claims to be the listed device.
        let mut forged = question(&SecretKey::generate(), &other.id(), &host.id());
        forged[..32].copy_from_slice(guest.id().as_bytes());
        assert!(!send(&host, &other, forged).await);
        // Not a key at all, and no question.
        assert!(!send(&host, &other, [0xff; QUESTION_LEN]).await);
        other.close().await;
        host.close().await;
        guest.close().await;
    }

    #[tokio::test]
    async fn the_asking_endpoint_closes_with_the_node() {
        let (host, guest) = pair("presence-close").await;
        host.security().set_visibility(Visibility::Everyone);
        assert!(ask(&guest, &host).await);
        guest.close().await;
        assert!(guest.asking.slot.lock().await.is_none());
        let at = host.door.endpoint().addr();
        assert!(guest.asking.ask(at).await.is_err());
        host.close().await;
    }

    #[test]
    fn a_relay_address_is_kept_for_a_while() {
        let now = Instant::now();
        let found = Known {
            relay: Some("https://relay.example".parse().unwrap()),
            at: now,
        };
        assert!(found.fresh(now + KNOWN_FOR - Duration::from_secs(1)));
        assert!(!found.fresh(now + KNOWN_FOR));
        // "Not found" is asked again sooner.
        let missing = Known {
            relay: None,
            at: now,
        };
        assert!(missing.fresh(now + UNKNOWN_FOR - Duration::from_secs(1)));
        assert!(!missing.fresh(now + UNKNOWN_FOR));
    }
}
