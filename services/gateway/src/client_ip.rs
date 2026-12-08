//! The client IP: what an audit event records, and what `public` routes and the
//! failed-auth limiter key on.
//!
//! The TCP peer, unless the peer is a trusted proxy (`TRUSTED_PROXIES`). Then
//! `X-Forwarded-For` is walked from the right, past trusted proxies, to the first
//! address that is not one. A client can put anything at the left of the header,
//! so the left is never read past an untrusted hop.

use std::net::IpAddr;

/// An address or a CIDR block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let (addr, prefix) = match raw.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (raw, None),
        };
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| format!("{raw:?} is not an IP address or CIDR"))?;
        let addr = addr.to_canonical();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("{raw:?} has an invalid prefix length"))?,
            None => max,
        };
        Ok(Self { addr, prefix })
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// The proxies whose `X-Forwarded-For` the gateway believes. Empty = none: the
/// client IP is the TCP peer.
#[derive(Clone, Debug, Default)]
pub struct TrustedProxies(Vec<Cidr>);

impl TrustedProxies {
    /// Comma-separated addresses and CIDR blocks.
    pub fn parse(raw: &str) -> Result<Self, String> {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(Cidr::parse)
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    fn trusts(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|c| c.contains(ip))
    }

    /// Whether `peer` is a configured trusted proxy (`TRUSTED_PROXIES`).
    pub fn trusts_peer(&self, peer: Option<IpAddr>) -> bool {
        peer.is_some_and(|p| self.trusts(p.to_canonical()))
    }

    /// The client IP for a request from `peer` carrying these `X-Forwarded-For`
    /// values, in header order (oldest to newest).
    ///
    /// Operates on raw header bytes (`&[u8]`) so `obs-text` (`0x80..=0xFF`) in
    /// one header never causes that header to be skipped and expose an earlier
    /// attacker-supplied header. Walks from newest header to oldest and
    /// rightmost comma-separated hop to leftmost, stopping immediately on the
    /// first non-UTF-8 or unparseable hop.
    pub fn client_ip<'a>(
        &self,
        peer: IpAddr,
        forwarded_for: impl IntoIterator<Item = &'a [u8]>,
    ) -> IpAddr {
        let peer = peer.to_canonical();
        if !self.trusts(peer) {
            return peer;
        }
        let headers: Vec<&[u8]> = forwarded_for.into_iter().collect();
        let mut client = peer;
        for header in headers.into_iter().rev() {
            for raw_hop in header.rsplit(|&b| b == b',') {
                // A hop a trusted proxy wrote is an ASCII IP address. Anything
                // else (non-UTF-8 `obs-text`, empty, or garbage) came from
                // further left, so stop immediately at the last proxy we
                // believed without skipping into earlier headers.
                let Ok(hop) = std::str::from_utf8(raw_hop.trim_ascii()) else {
                    return client;
                };
                let Ok(ip) = hop.parse::<IpAddr>() else {
                    return client;
                };
                client = ip.to_canonical();
                if !self.trusts(client) {
                    return client;
                }
            }
        }
        client
    }

    /// `url.scheme`: the last entry of `X-Forwarded-Proto` when `peer` is a
    /// trusted proxy and that entry is `http` or `https`; otherwise the scheme of
    /// the connection the gateway accepted (`https` when `tls`).
    ///
    /// Operates on raw header bytes (`&[u8]`) so a newest header containing
    /// `obs-text` (`0x80..=0xFF`) is never silently dropped to expose an
    /// earlier attacker-supplied header.
    pub fn url_scheme<'a>(
        &self,
        peer: Option<IpAddr>,
        tls: bool,
        forwarded_proto: impl IntoIterator<Item = &'a [u8]>,
    ) -> &'static str {
        let accepted = if tls { "https" } else { "http" };
        if !peer.is_some_and(|p| self.trusts(p.to_canonical())) {
            return accepted;
        }
        let last = forwarded_proto
            .into_iter()
            .last()
            .and_then(|v| v.rsplit(|&b| b == b',').next())
            .and_then(|hop| std::str::from_utf8(hop.trim_ascii()).ok());
        match last {
            Some(p) if p.eq_ignore_ascii_case("https") => "https",
            Some(p) if p.eq_ignore_ascii_case("http") => "http",
            _ => accepted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn trusted(raw: &str) -> TrustedProxies {
        TrustedProxies::parse(raw).unwrap()
    }

    #[test]
    fn untrusted_peer_ignores_the_header() {
        let t = TrustedProxies::default();
        assert_eq!(
            t.client_ip(ip("203.0.113.7"), [b"6.6.6.6".as_slice()]),
            ip("203.0.113.7")
        );
        let t = trusted("10.0.0.0/8");
        assert_eq!(
            t.client_ip(ip("203.0.113.7"), [b"6.6.6.6".as_slice()]),
            ip("203.0.113.7")
        );
    }

    #[test]
    fn trusted_peer_takes_the_rightmost_untrusted_hop() {
        let t = trusted("10.0.0.0/8");
        // The client sent 6.6.6.6; the proxy appended the address it saw.
        assert_eq!(
            t.client_ip(ip("10.0.0.2"), [b"6.6.6.6, 198.51.100.4".as_slice()]),
            ip("198.51.100.4")
        );
    }

    #[test]
    fn walks_past_a_chain_of_trusted_proxies() {
        let t = trusted("10.0.0.0/8, 172.16.0.5");
        assert_eq!(
            t.client_ip(
                ip("10.0.0.2"),
                [
                    b"6.6.6.6, 198.51.100.4, 172.16.0.5".as_slice(),
                    b"10.1.2.3".as_slice(),
                ]
            ),
            ip("198.51.100.4")
        );
    }

    #[test]
    fn trusted_peer_without_a_header_is_the_client() {
        let t = trusted("10.0.0.0/8");
        assert_eq!(t.client_ip(ip("10.0.0.2"), []), ip("10.0.0.2"));
    }

    #[test]
    fn every_hop_trusted_is_the_leftmost() {
        let t = trusted("10.0.0.0/8");
        assert_eq!(
            t.client_ip(ip("10.0.0.2"), [b"10.0.0.9, 10.0.0.3".as_slice()]),
            ip("10.0.0.9")
        );
    }

    #[test]
    fn garbage_stops_at_the_last_trusted_proxy() {
        let t = trusted("10.0.0.0/8");
        assert_eq!(
            t.client_ip(ip("10.0.0.2"), [b"unknown, 10.0.0.3".as_slice()]),
            ip("10.0.0.3")
        );
        assert_eq!(
            t.client_ip(ip("10.0.0.2"), [b"".as_slice()]),
            ip("10.0.0.2")
        );
    }

    #[test]
    fn obs_text_in_forwarded_for_cannot_spoof_client_ip() {
        let t = trusted("10.0.0.0/8");
        let peer = ip("10.0.0.2");

        // (a) Two headers where the second contains obs-text followed by the
        // proxy-appended client IP: must return 203.0.113.5, NOT the first
        // header's attacker-spoofed IP.
        assert_eq!(
            t.client_ip(
                peer,
                [b"198.51.100.1".as_slice(), b"\x80, 203.0.113.5".as_slice()]
            ),
            ip("203.0.113.5")
        );

        // (b) Single folded header containing obs-text on the left and the real
        // client IP on the right: must return 203.0.113.5, NOT fall back to peer.
        assert_eq!(
            t.client_ip(peer, [b"\x80, 203.0.113.5".as_slice()]),
            ip("203.0.113.5")
        );

        // (c) Unparseable obs-text at the rightmost hop must stop immediately
        // and fall back to peer IP, NOT expose 198.51.100.1.
        assert_eq!(t.client_ip(peer, [b"198.51.100.1, \x80".as_slice()]), peer);
        assert_eq!(
            t.client_ip(peer, [b"198.51.100.1".as_slice(), b"\x80".as_slice()]),
            peer
        );

        // If the rightmost hop is a trusted proxy and the hop to its left is
        // obs-text, stop at that trusted proxy and never walk into the first header.
        assert_eq!(
            t.client_ip(
                peer,
                [b"198.51.100.1".as_slice(), b"\x80, 10.0.0.5".as_slice()]
            ),
            ip("10.0.0.5")
        );
    }

    #[test]
    fn v4_mapped_v6_peer_matches_v4_cidr() {
        let t = trusted("10.0.0.0/8");
        assert_eq!(
            t.client_ip(ip("::ffff:10.0.0.2"), [b"198.51.100.4".as_slice()]),
            ip("198.51.100.4")
        );
        assert_eq!(
            t.client_ip(ip("::ffff:203.0.113.7"), [b"6.6.6.6".as_slice()]),
            ip("203.0.113.7")
        );
    }

    #[test]
    fn v6_cidr() {
        let t = trusted("fd00::/8");
        assert_eq!(
            t.client_ip(ip("fd12::1"), [b"2001:db8::9".as_slice()]),
            ip("2001:db8::9")
        );
        assert_eq!(
            t.client_ip(ip("2001:db8::1"), [b"6.6.6.6".as_slice()]),
            ip("2001:db8::1")
        );
    }

    #[test]
    fn zero_prefix_trusts_everything() {
        let t = trusted("0.0.0.0/0");
        assert_eq!(
            t.client_ip(ip("203.0.113.7"), [b"198.51.100.4".as_slice()]),
            ip("198.51.100.4")
        );
    }

    #[test]
    fn parse_rejects_bad_entries() {
        assert!(TrustedProxies::parse("10.0.0.0/33").is_err());
        assert!(TrustedProxies::parse("not-an-ip").is_err());
        assert!(TrustedProxies::parse("10.0.0.0/x").is_err());
        assert!(TrustedProxies::parse("").unwrap().0.is_empty());
        assert_eq!(trusted(" 10.0.0.1 , ").0.len(), 1);
    }

    #[test]
    fn url_scheme_takes_a_trusted_proxys_last_forwarded_proto() {
        let t = trusted("10.0.0.0/8");
        let proxy = Some(ip("10.0.0.2"));
        assert_eq!(t.url_scheme(proxy, false, [b"https".as_slice()]), "https");
        // The client sent "http"; the proxy appended what it saw.
        assert_eq!(
            t.url_scheme(proxy, false, [b"http, https".as_slice()]),
            "https"
        );
        assert_eq!(
            t.url_scheme(proxy, false, [b"https".as_slice(), b"http".as_slice()]),
            "http"
        );
        assert_eq!(t.url_scheme(proxy, true, [b"HTTP".as_slice()]), "http");
        // Not http or https, or no header: the accepted connection's scheme.
        assert_eq!(
            t.url_scheme(proxy, false, [b"https, ws".as_slice()]),
            "http"
        );
        assert_eq!(t.url_scheme(proxy, true, [b"gopher".as_slice()]), "https");
        assert_eq!(t.url_scheme(proxy, false, []), "http");
    }

    #[test]
    fn obs_text_in_forwarded_proto_cannot_spoof_url_scheme() {
        let t = trusted("10.0.0.0/8");
        let proxy = Some(ip("10.0.0.2"));

        // Two headers where the second carries obs-text before the proxy's hop:
        // must take the second header's rightmost hop ("http"), NOT the first header's "https".
        assert_eq!(
            t.url_scheme(
                proxy,
                false,
                [b"https".as_slice(), b"\x80, http".as_slice()]
            ),
            "http"
        );

        // Single folded header with obs-text before the proxy's hop: must take "https".
        assert_eq!(
            t.url_scheme(proxy, false, [b"\x80, https".as_slice()]),
            "https"
        );

        // Unparseable obs-text at the rightmost hop must fall back to the accepted
        // connection scheme, NOT expose an earlier spoofed "https".
        assert_eq!(
            t.url_scheme(proxy, false, [b"https, \x80".as_slice()]),
            "http"
        );
        assert_eq!(
            t.url_scheme(proxy, true, [b"http, \x80".as_slice()]),
            "https"
        );
        assert_eq!(
            t.url_scheme(proxy, false, [b"https".as_slice(), b"\x80".as_slice()]),
            "http"
        );
    }

    #[test]
    fn url_scheme_ignores_an_untrusted_peers_forwarded_proto() {
        let t = trusted("10.0.0.0/8");
        assert_eq!(
            t.url_scheme(Some(ip("203.0.113.7")), false, [b"https".as_slice()]),
            "http"
        );
        assert_eq!(
            t.url_scheme(Some(ip("203.0.113.7")), true, [b"http".as_slice()]),
            "https"
        );
        assert_eq!(t.url_scheme(None, false, [b"https".as_slice()]), "http");
        let none = TrustedProxies::default();
        assert_eq!(
            none.url_scheme(Some(ip("10.0.0.2")), false, [b"https".as_slice()]),
            "http"
        );
    }
}
