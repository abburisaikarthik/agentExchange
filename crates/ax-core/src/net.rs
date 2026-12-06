//! The outbound address guard (ADR-0024, ADR-0028): webhooks and peer
//! hubs are URLs someone else chose, so every request the hub makes to one
//! goes only to public unicast addresses.
//!
//! - [`parse_target`] checks a URL's form (scheme, no user info, length)
//!   and IP-literal hosts.
//! - [`check_resolves`] checks where a name resolves when it is saved, so
//!   the owner hears about a refused target right away.
//! - [`guarded_client`] builds the client requests go through: its own
//!   resolver drops refused addresses before connecting (no DNS rebinding
//!   between check and connect), no redirects, no proxy.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use reqwest::Url;

use crate::{CoreError, Result};

/// How long a name may take to resolve when a target is saved.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest error kept from an outbound request.
pub(crate) const MAX_ERROR: usize = 500;

/// Where the hub's outbound requests (webhooks, peers) may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutboundTargets {
    /// `https://` URLs whose host resolves only to public addresses.
    #[default]
    Public,
    /// Also plain `http://`, and loopback addresses, for development and
    /// tests. Every other refused address stays refused.
    AllowLoopback,
}

impl OutboundTargets {
    const fn loopback_ok(self) -> bool {
        matches!(self, Self::AllowLoopback)
    }
}

/// Why `ip` can't receive the hub's requests, or `None` if it can: only
/// public unicast addresses can (and loopback ones with
/// [`OutboundTargets::AllowLoopback`]). IPv4 addresses inside IPv6 ones
/// (mapped, compatible, NAT64, 6to4) are judged as IPv4.
#[must_use]
pub fn refused_address(ip: IpAddr, targets: OutboundTargets) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => refused_v4(v4, targets.loopback_ok()),
        IpAddr::V6(v6) => refused_v6(v6, targets.loopback_ok()),
    }
}

fn refused_v4(ip: Ipv4Addr, loopback_ok: bool) -> Option<&'static str> {
    let [a, b, c, _] = ip.octets();
    Some(match (a, b, c) {
        (127, ..) if loopback_ok => return None,
        (127, ..) => "a loopback address",
        (0, ..) => "an unspecified address",
        (10, ..) | (172, 16..=31, _) | (192, 168, _) => "a private address",
        (100, 64..=127, _) => "a shared (carrier-grade NAT) address",
        (169, 254, _) => "a link-local address (where cloud metadata services live)",
        (192, 0, 0) | (192, 88, 99) => "a special-purpose address",
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113) => "a documentation address",
        (198, 18..=19, _) => "a benchmarking address",
        (224..=239, ..) => "a multicast address",
        (240..=255, ..) => "a reserved or broadcast address",
        _ => return None,
    })
}

fn refused_v6(ip: Ipv6Addr, loopback_ok: bool) -> Option<&'static str> {
    let seg = ip.segments();
    let embedded = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    if ip.is_loopback() {
        return (!loopback_ok).then_some("a loopback address");
    }
    if ip.is_unspecified() {
        return Some("an unspecified address");
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return refused_v4(v4, loopback_ok);
    }
    // IPv4-compatible (::a.b.c.d) and NAT64 (64:ff9b::a.b.c.d).
    if seg[..6] == [0; 6] || seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return refused_v4(embedded(seg[6], seg[7]), loopback_ok);
    }
    // 6to4 (2002:a.b.c.d::/48).
    if seg[0] == 0x2002 {
        return refused_v4(embedded(seg[1], seg[2]), loopback_ok);
    }
    // Everything outside 2000::/3: unique-local, link-local, site-local,
    // multicast, discard, local-use NAT64, and the rest.
    if seg[0] & 0xe000 != 0x2000 {
        return Some("not a global unicast address");
    }
    Some(match (seg[0], seg[1]) {
        // 2001::/23: Teredo, ORCHID, and other special-purpose blocks.
        (0x2001, 0..=0x01ff) => "a special-purpose address",
        (0x2001, 0x0db8) | (0x3fff, 0..=0x0fff) => "a documentation address",
        _ => return None,
    })
}

/// Every address must be acceptable: a name that resolves to a public
/// address and a private one is refused, so the connection can't land on
/// the private one.
pub(crate) fn check_addresses(
    addrs: &[SocketAddr],
    targets: OutboundTargets,
) -> std::result::Result<(), String> {
    if addrs.is_empty() {
        return Err("resolves to no address".to_owned());
    }
    for a in addrs {
        if let Some(why) = refused_address(a.ip(), targets) {
            return Err(format!("resolves to {}, {why}", a.ip()));
        }
    }
    Ok(())
}

/// The host of `url` if it is an IP address. Such hosts skip the
/// resolver, so they are checked directly.
fn literal_ip(url: &Url) -> Option<IpAddr> {
    url.host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

/// The host of a URL, as logs and audit entries show it (paths and
/// queries of webhook URLs are often secrets).
#[must_use]
pub fn host_of(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "(unparsable URL)".to_owned())
}

/// Check a URL's form: `https://` (or `http://` with loopback allowed),
/// a host, no user info, at most `max_len` characters, and a host that is
/// not a refused IP literal. `what` names the URL in errors ("webhook
/// URL", "peer URL").
///
/// # Errors
/// [`CoreError::BadRequest`] saying what is wrong.
pub fn parse_target(
    raw: &str,
    targets: OutboundTargets,
    what: &str,
    max_len: usize,
) -> Result<Url> {
    let bad = |why: String| CoreError::BadRequest(format!("{what}: {why}"));
    if raw.len() > max_len {
        return Err(bad(format!("longer than {max_len} characters")));
    }
    let url = Url::parse(raw.trim()).map_err(|e| bad(e.to_string()))?;
    match (url.scheme(), targets) {
        ("https", _) | ("http", OutboundTargets::AllowLoopback) => {}
        _ => return Err(bad("must start with https://".to_owned())),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad("must not contain a user name or password".to_owned()));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(bad("has no host".to_owned()));
    }
    if let Some(ip) = literal_ip(&url)
        && let Some(why) = refused_address(ip, targets)
    {
        return Err(bad(format!("{ip} is {why}")));
    }
    Ok(url)
}

/// Check where a URL's host resolves now, so the owner hears about a
/// refused target when saving it rather than from failed requests.
///
/// # Errors
/// [`CoreError::BadRequest`] if the name doesn't resolve, takes too long,
/// or resolves to any refused address.
pub async fn check_resolves(url: &Url, targets: OutboundTargets, what: &str) -> Result<()> {
    if literal_ip(url).is_some() {
        return Ok(());
    }
    let host = url.host_str().unwrap_or_default();
    let port = url.port_or_known_default().unwrap_or(443);
    let bad = |why: String| CoreError::BadRequest(format!("{what}: {host} {why}"));
    let addrs: Vec<SocketAddr> =
        match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port))).await {
            Ok(Ok(addrs)) => addrs.collect(),
            Ok(Err(e)) => return Err(bad(format!("does not resolve ({e})"))),
            Err(_) => return Err(bad("took too long to resolve".to_owned())),
        };
    check_addresses(&addrs, targets).map_err(bad)
}

/// A resolver that refuses names resolving to refused addresses. The
/// connection then goes to the addresses it checked, so a name can't be
/// re-pointed (DNS rebinding) between the check and the connection.
#[derive(Debug, Clone, Copy)]
struct GuardedResolver(OutboundTargets);

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let targets = self.0;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            check_addresses(&addrs, targets).map_err(|why| format!("{host} {why}"))?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// A client for guarded requests: the guarded resolver, no redirects, no
/// proxy (a proxy would resolve names out of the guard's reach), https
/// only unless loopback is allowed, and the timeouts. Callers must still
/// check each URL with [`parse_target`], since IP literals skip the
/// resolver.
///
/// # Errors
/// The client could not be built (TLS backend).
pub fn guarded_client(
    targets: OutboundTargets,
    connect_timeout: Duration,
    timeout: Duration,
    user_agent: &str,
) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(targets == OutboundTargets::Public)
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .dns_resolver(GuardedResolver(targets))
        .user_agent(user_agent)
        .build()
}

/// A request error without the URL (webhook URLs can be secrets), with its
/// causes, at most [`MAX_ERROR`] bytes.
#[must_use]
pub fn describe(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut msg = if e.is_timeout() {
        "timed out".to_owned()
    } else if e.is_connect() {
        "could not connect".to_owned()
    } else {
        e.to_string()
    };
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        let s_msg = s.to_string();
        if !msg.ends_with(&s_msg) {
            msg.push_str(": ");
            msg.push_str(&s_msg);
        }
        source = s.source();
    }
    clip(msg)
}

/// At most [`MAX_ERROR`] bytes of `s`, cut on a character boundary.
#[must_use]
pub fn clip(mut s: String) -> String {
    if s.len() > MAX_ERROR {
        let mut end = MAX_ERROR - 3;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str("...");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_unicast_addresses_are_reached() {
        let public = OutboundTargets::Public;
        for ok in [
            "93.184.215.14",
            "1.1.1.1",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "2a00:1450:4001:80b::200e",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            let ip: IpAddr = ok.parse().unwrap();
            assert_eq!(refused_address(ip, public), None, "{ok}");
        }
        for (bad, why) in [
            ("127.0.0.1", "loopback"),
            ("127.255.0.9", "loopback"),
            ("0.0.0.0", "unspecified"),
            ("10.1.2.3", "private"),
            ("172.16.0.1", "private"),
            ("172.31.255.255", "private"),
            ("192.168.1.1", "private"),
            ("100.64.0.1", "shared"),
            ("100.127.255.255", "shared"),
            ("169.254.169.254", "link-local"),
            ("192.0.0.170", "special-purpose"),
            ("192.0.2.1", "documentation"),
            ("198.51.100.7", "documentation"),
            ("203.0.113.9", "documentation"),
            ("198.18.0.1", "benchmarking"),
            ("224.0.0.1", "multicast"),
            ("239.255.255.250", "multicast"),
            ("240.0.0.1", "reserved"),
            ("255.255.255.255", "broadcast"),
            ("::1", "loopback"),
            ("::", "unspecified"),
            ("::ffff:127.0.0.1", "loopback"),
            ("::ffff:169.254.169.254", "link-local"),
            ("::ffff:10.0.0.1", "private"),
            ("::10.0.0.1", "private"),
            ("64:ff9b::a9fe:a9fe", "link-local"),
            ("64:ff9b:1::1", "global unicast"),
            ("2002:a00:1::1", "private"),
            ("2002:7f00:1::1", "loopback"),
            ("fc00::1", "global unicast"),
            ("fd12:3456::1", "global unicast"),
            ("fe80::1", "global unicast"),
            ("fec0::1", "global unicast"),
            ("ff02::1", "global unicast"),
            ("100::1", "global unicast"),
            ("2001::1", "special-purpose"),
            ("2001:10::1", "special-purpose"),
            ("2001:db8::1", "documentation"),
            ("3fff::1", "documentation"),
            ("5f00::1", "global unicast"),
            ("::ffff:0:a00:1", "global unicast"),
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            let got = refused_address(ip, public);
            assert!(got.is_some_and(|g| g.contains(why)), "{bad}: {got:?}");
        }
        // Loopback, and only loopback, opens up for development.
        let dev = OutboundTargets::AllowLoopback;
        for ok in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(refused_address(ok.parse().unwrap(), dev), None, "{ok}");
        }
        for bad in ["10.0.0.1", "169.254.169.254", "fd00::1", "0.0.0.0"] {
            assert!(
                refused_address(bad.parse().unwrap(), dev).is_some(),
                "{bad}"
            );
        }
    }

    #[test]
    fn urls_are_https_without_user_info_or_refused_literals() {
        let public = OutboundTargets::Public;
        let parse = |raw: &str, t| parse_target(raw, t, "webhook URL", 2048);
        parse("https://hooks.example.com/x?token=1", public).unwrap();
        for (bad, why) in [
            ("http://hooks.example.com/x", "https://"),
            ("ftp://hooks.example.com/x", "https://"),
            ("https://user:pw@hooks.example.com/", "user name"),
            ("https://user@hooks.example.com/", "user name"),
            ("https://127.0.0.1/", "loopback"),
            ("https://[::1]:8443/", "loopback"),
            ("https://169.254.169.254/latest/meta-data", "link-local"),
            ("https://0x7f.1/", "loopback"),
            ("https://2130706433/", "loopback"),
            ("https://[::ffff:a9fe:a9fe]/", "link-local"),
            ("not a url", "webhook URL"),
        ] {
            let err = parse(bad, public).unwrap_err().to_string();
            assert!(err.contains(why), "{bad}: {err}");
        }
        let long = format!("https://hooks.example.com/{}", "a".repeat(2048));
        assert!(parse(&long, public).is_err());
        let dev = OutboundTargets::AllowLoopback;
        parse("http://127.0.0.1:9/hook", dev).unwrap();
        assert!(parse("http://10.0.0.1/hook", dev).is_err());
        let err = parse_target("https://10.0.0.1/", public, "peer URL", 2048).unwrap_err();
        assert!(err.to_string().contains(": peer URL: "), "{err}");
    }

    #[test]
    fn names_resolving_to_any_refused_address_are_refused() {
        let addrs: Vec<SocketAddr> = vec![
            "93.184.215.14:443".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        ];
        let err = check_addresses(&addrs, OutboundTargets::Public).unwrap_err();
        assert!(err.contains("10.0.0.1") && err.contains("private"), "{err}");
        assert!(check_addresses(&[], OutboundTargets::Public).is_err());
        check_addresses(&addrs[..1], OutboundTargets::Public).unwrap();
    }

    #[test]
    fn errors_never_carry_the_url() {
        assert_eq!(
            host_of("https://hooks.example.com/services/T0/B0/XYZ"),
            "hooks.example.com"
        );
        assert_eq!(clip("x".repeat(600)).len(), MAX_ERROR);
    }
}
