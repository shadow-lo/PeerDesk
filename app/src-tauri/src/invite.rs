//! Invite links: `peerdesk://<ID>` opens PeerDesk, which asks whether to
//! connect to that ID. The installer tells Windows about them
//! (installer-hooks.nsh). Any web page can hold such a link, so it does nothing
//! else: connecting stays a click of the person here, and the other side is
//! asked as always.

/// Windows starts us with this and the link. Always first, so that nothing in
/// a link can pass for one of our other arguments.
pub const OPEN: &str = "--open";

const SCHEME: &str = "peerdesk:";

/// What this program was started with.
pub fn from_args(args: impl IntoIterator<Item = String>) -> Option<String> {
    let mut args = args.into_iter().skip(1);
    (args.next()? == OPEN).then(|| args.next()).flatten()
}

/// The ID in an invite link. Browsers add a `/` at the end.
pub fn id(link: &str) -> Option<String> {
    let link = link.trim();
    let rest = link
        .get(..SCHEME.len())
        .filter(|s| s.eq_ignore_ascii_case(SCHEME))
        .map(|_| &link[SCHEME.len()..])?;
    let id = rest.trim_matches('/').to_ascii_lowercase();
    let whole = id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit());
    (whole && peerdesk_net::parse_node_id(&id).is_ok()).then_some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_hold_an_id_and_nothing_else() {
        let id_ = peerdesk_net::SecretKey::from_bytes(&[7; 32])
            .public()
            .to_string();
        for link in [
            format!("peerdesk://{id_}"),
            format!("peerdesk://{id_}/"),
            format!("peerdesk:{id_}"),
            format!(" PeerDesk://{}\n", id_.to_uppercase()),
        ] {
            assert_eq!(id(&link).as_deref(), Some(id_.as_str()), "{link}");
        }
        for link in [
            String::new(),
            "peerdesk://".into(),
            "peerdesk://abc".into(),
            id_.clone(),
            format!("https://{id_}"),
            format!("peerdesk://{id_}?connect=1"),
            format!("peerdesk://{id_}\" --admin-remove"),
            format!("peerdesk://{}", "ş".repeat(32)),
            "ğğğğğğğğğğ".into(),
        ] {
            assert_eq!(id(&link), None, "{link}");
        }
    }

    #[test]
    fn only_right_behind_our_own_argument() {
        let args = |list: &[&str]| from_args(list.iter().map(|s| s.to_string()));
        let link = Some("peerdesk://x".to_string());
        assert_eq!(args(&["app.exe", OPEN, "peerdesk://x"]), link);
        assert_eq!(args(&["app.exe", "--autostart"]), None);
        assert_eq!(args(&["app.exe", "peerdesk://x"]), None);
        assert_eq!(args(&["app.exe", OPEN]), None);
        assert_eq!(args(&["app.exe"]), None);
    }
}
