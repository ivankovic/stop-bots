/*  This file is part of the stop-bots project.
 *
 *  Copyright (C) 2026 Marko Ivankovic
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU Affero General Public License as published
 *  by the Free Software Foundation, version 3 of the License.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU Affero General Public License for more details.
 *
 *  You should have received a copy of the GNU Affero General License
 *  along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! IP-range data, as opposed to `botlist`'s user-agent data: four
//! families of CIDR lists, each fetched, parsed and stored here, all of
//! them ending up in `Db::derived_firewall_entries`, which
//! [`crate::firewall::derived_firewall_rules`] turns into synthetic rules
//! layered on top of the admin-managed `firewall_rules` table:
//!
//! - this module itself: published crawler CIDR lists (Google, Bing,
//!   OpenAI's GPTBot) via [`IpRangeSourceKind`], and IPdeny's per-country
//!   CIDR blocks;
//! - [`reputation`]: third-party abuse feeds and cloud providers'
//!   published address space, each with its own on/off switch;
//! - [`hosting`]: whole hosting providers by ASN, cut out of the iptoasn
//!   routing table.
//!
//! Unlike `botlist`'s three sources, Google, Bing and GPTBot all publish the
//! *exact same* JSON shape (`{"prefixes": [{"ipv4Prefix": "..."} |
//! {"ipv6Prefix": "..."}]}`), so [`IpRangeSourceKind`] shares one parser
//! instead of dispatching to per-source modules the way `botlist::SourceKind`
//! does.

pub mod hosting;
pub mod reputation;

use crate::db::{Category, Db, IpRangeSource};
use anyhow::{Context, Result};
use serde::Deserialize;

/// A published crawler IP-range source. See this module's doc comment for
/// why all three share one parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpRangeSourceKind {
    GoogleBot,
    BingBot,
    GptBot,
}

impl IpRangeSourceKind {
    pub const ALL: [IpRangeSourceKind; 3] = [
        IpRangeSourceKind::GoogleBot,
        IpRangeSourceKind::BingBot,
        IpRangeSourceKind::GptBot,
    ];

    pub fn id(self) -> &'static str {
        match self {
            IpRangeSourceKind::GoogleBot => "googlebot",
            IpRangeSourceKind::BingBot => "bingbot",
            IpRangeSourceKind::GptBot => "gptbot",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            IpRangeSourceKind::GoogleBot => "Googlebot IP ranges",
            IpRangeSourceKind::BingBot => "Bingbot IP ranges",
            IpRangeSourceKind::GptBot => "GPTBot IP ranges",
        }
    }

    pub fn url(self) -> &'static str {
        match self {
            IpRangeSourceKind::GoogleBot => {
                "https://developers.google.com/search/apis/ipranges/googlebot.json"
            }
            IpRangeSourceKind::BingBot => "https://www.bing.com/toolbox/bingbot.json",
            IpRangeSourceKind::GptBot => "https://openai.com/gptbot.json",
        }
    }

    /// Which category's global default governs whether this source's
    /// ranges are currently blocked (see `Db::blocked_ip_ranges`). Google
    /// and Bing are search engines (Allowed by default — these sources are
    /// inert until Search is blocked); GPTBot is an AI crawler (Blocked by
    /// default).
    pub fn category(self) -> Category {
        match self {
            IpRangeSourceKind::GoogleBot | IpRangeSourceKind::BingBot => Category::Search,
            IpRangeSourceKind::GptBot => Category::Ai,
        }
    }

    pub fn from_id(id: &str) -> Option<IpRangeSourceKind> {
        Self::ALL.into_iter().find(|kind| kind.id() == id)
    }

    pub fn parse(self, raw: &str) -> Result<Vec<String>> {
        parse_prefixes_json(raw)
    }

    pub async fn fetch(self) -> Result<String> {
        crate::fetch::text(self.url(), self.name()).await
    }

    fn as_source(self) -> IpRangeSource {
        IpRangeSource {
            id: self.id().to_string(),
            name: self.name().to_string(),
            url: self.url().to_string(),
            category: self.category(),
            last_fetched_at: None,
            range_count: 0,
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawPrefixDoc {
    prefixes: Vec<RawPrefix>,
}

#[derive(Debug, Deserialize)]
struct RawPrefix {
    #[serde(rename = "ipv4Prefix")]
    ipv4_prefix: Option<String>,
    #[serde(rename = "ipv6Prefix")]
    ipv6_prefix: Option<String>,
}

/// Parses the `{"prefixes": [...]}` shape Google, Bing and OpenAI all
/// publish into a flat list of CIDR strings (IPv4 and IPv6 mixed together —
/// same "just a CIDR string" shape `firewall_rules.address` and
/// `iptables::render`'s `:`-based IPv6 filter already expect).
pub(crate) fn parse_prefixes_json(raw: &str) -> Result<Vec<String>> {
    let doc: RawPrefixDoc = serde_json::from_str(raw).context("failed to parse IP range JSON")?;
    Ok(doc
        .prefixes
        .into_iter()
        .filter_map(|p| p.ipv4_prefix.or(p.ipv6_prefix))
        .collect())
}

/// What to add to a fetch's one-line summary when storing `cidrs` will
/// drop entries for being too broad for any real feed (see
/// [`crate::db::FEED_MIN_PREFIX_V4`]), or `None` when it drops none.
///
/// A feed that suddenly carries `0.0.0.0/0` has been tampered with or has
/// broken, and dropping the line quietly would let it pass as a clean
/// fetch. Names the first few, which is what tells the two apart.
pub fn too_broad_note(cidrs: &[String]) -> Option<String> {
    const SHOWN: usize = 3;
    let dropped = crate::db::too_broad_feed_entries(cidrs);
    if dropped.is_empty() {
        return None;
    }
    let more = if dropped.len() > SHOWN { ", …" } else { "" };
    Some(format!(
        "dropped {} range(s) too broad for any real feed: {}{more}",
        dropped.len(),
        dropped[..dropped.len().min(SHOWN)].join(", ")
    ))
}

/// One crawler source as both front-ends' Dashboards show it: how many
/// ranges it holds and when it was last fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrawlerSource {
    pub kind: IpRangeSourceKind,
    pub range_count: i64,
    /// `None` until the first successful fetch.
    pub last_fetched_at: Option<i64>,
}

impl CrawlerSource {
    /// "Googlebot" rather than "Googlebot IP ranges", for a row under a
    /// title that already says what the rows are.
    pub fn short_name(&self) -> &'static str {
        let name = self.kind.name();
        name.strip_suffix(" IP ranges").unwrap_or(name)
    }
}

/// Every crawler source, in [`IpRangeSourceKind::ALL`] order, whether or
/// not it has a row yet.
///
/// Built from the kinds rather than from `ip_range_sources`: a source is
/// only registered once it has been fetched, and a Dashboard that listed
/// only the fetched ones would offer no way to fetch the rest.
pub fn crawler_sources(db: &Db) -> Result<Vec<CrawlerSource>> {
    let stored = db.list_ip_range_sources()?;
    Ok(IpRangeSourceKind::ALL
        .into_iter()
        .map(|kind| {
            let row = stored.iter().find(|s| s.id == kind.id());
            CrawlerSource {
                kind,
                range_count: row.map_or(0, |s| s.range_count),
                last_fetched_at: row.and_then(|s| s.last_fetched_at),
            }
        })
        .collect())
}

/// Registers every known IP-range source in `db` that isn't there yet, same
/// never-clobber convention as `botlist::register_all_sources`.
pub fn register_all_ip_range_sources(db: &Db) -> Result<()> {
    for kind in IpRangeSourceKind::ALL {
        db.register_ip_range_source(&kind.as_source())?;
    }
    Ok(())
}

/// Stores `cidrs` under `kind`'s source row, registering it first if this is
/// the first time it's been fetched. Returns the count now stored.
pub fn store(db: &Db, kind: IpRangeSourceKind, cidrs: &[String]) -> Result<usize> {
    db.register_ip_range_source(&kind.as_source())?;
    db.replace_ip_ranges(kind.id(), cidrs)
}

/// Fetches `kind`'s list over the network, parses it and stores it in `db`.
pub async fn update(db: &Db, kind: IpRangeSourceKind) -> Result<usize> {
    let raw = kind
        .fetch()
        .await
        .with_context(|| format!("failed to update {}", kind.name()))?;
    let cidrs = kind.parse(&raw)?;
    store(db, kind, &cidrs)
}

/// The two URLs for a country's aggregated zone files — IPv4 and IPv6, which
/// IPdeny publishes under entirely different paths.
///
/// Both, because one is not enough for the thing these lists are used for. An
/// allow-list has to say something about every address family the host
/// answers on, and a v4-only list leaves `geo_firewall_rules` two bad
/// options on a dual-stack host: block every IPv6 client, or leave IPv6
/// unfiltered. Neither is "allow these countries". This is not hypothetical
/// — it is what shipped until 0.0.4, and the consequence was the first
/// option, silently.
///
/// Aggregated (i.e. consolidated into fewer, larger CIDR blocks — IPdeny
/// also publishes an unaggregated version with many more, smaller blocks)
/// deliberately: even aggregated, a large country's list can run into the
/// tens of thousands of CIDRs (e.g. `us-aggregated.zone` has ~29,000 lines);
/// the unaggregated version would be several times that.
fn country_zone_urls(country_code: &str) -> [String; 2] {
    [
        format!("https://www.ipdeny.com/ipblocks/data/aggregated/{country_code}-aggregated.zone"),
        format!(
            "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/{country_code}-aggregated.zone"
        ),
    ]
}

/// Normalizes and validates a country code into IPdeny's expected lowercase
/// two-letter form, rejecting anything else before it's used to build a URL.
/// `pub` so the Dashboard's "add a country to block" popup can validate
/// what's typed before ever dispatching a fetch.
pub fn validate_country_code(country_code: &str) -> Result<String> {
    let cc = country_code.trim().to_ascii_lowercase();
    if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_lowercase()) {
        Ok(cc)
    } else {
        anyhow::bail!(
            "invalid country code: {country_code:?} (expected a 2-letter ISO code, e.g. \"us\")"
        )
    }
}

/// Downloads `country_code`'s aggregated zone files from IPdeny over HTTP,
/// both families, concatenated into one zone-file-shaped string.
///
/// Concatenated rather than returned as a pair because every caller — the
/// refresh plan, the TUI's fetch, `store_country` — wants the same thing
/// from it: lines to parse. `parse_zone_file` is line-based and the store
/// is keyed by `(country_code, cidr)`, so a v6 CIDR needs no separate
/// column and no migration to sit beside a v4 one.
///
/// **Both fetches must succeed.** A half-fetched country is the failure this
/// function exists to prevent, so it is better to keep yesterday's complete
/// list — `replace_country_ranges` is transactional and only runs on success
/// — than to store a v4-only one and let the caller draw conclusions from a
/// family it has no data for. This costs nothing in reach: IPdeny's two
/// paths agree about which countries exist, so a code with no v6 list has no
/// v4 list either (`bv`, `hm`, `pn`, `gs` and `tf` all 404 on both), and
/// those already failed before this function fetched twice.
pub async fn fetch_country(country_code: &str) -> Result<String> {
    let cc = validate_country_code(country_code)?;
    let [v4_url, v6_url] = country_zone_urls(&cc);
    let v4 = crate::fetch::text(
        &v4_url,
        &format!("the IPv4 ranges for country {cc} (unknown code?)"),
    )
    .await?;
    let v6 = crate::fetch::text(&v6_url, &format!("the IPv6 ranges for country {cc}")).await?;
    Ok(format!("{v4}\n{v6}"))
}

/// Parses an IPdeny zone file (one CIDR per line, blank lines allowed) into
/// a flat list of CIDR strings.
pub fn parse_zone_file(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// Whether `ip` falls inside `cidr`. Used only for the lockout safety check
/// in `main.rs::render_firewall` (cross-referencing recently-connected SSH
/// client IPs against everything about to be blocked) — not on any path
/// that decides what to block, so it deliberately treats a malformed CIDR
/// or a family mismatch (an IPv4 `ip` against an IPv6 `cidr`, or vice versa)
/// as simply "no match" rather than an error worth propagating.
pub fn cidr_contains(cidr: &str, ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;

    // `firewall_rules.address` (unlike a fetched IP-range CIDR) is
    // routinely a bare IP with no "/len" at all — e.g. an admin's own
    // `add-firewall-rule --address 4.5.6.7`. Treat that as an exact match
    // rather than "no CIDR here, so never matches": a bare address is
    // functionally a /32 (or /128), and the lockout check must recognize
    // it as covering the corresponding connected IP.
    let Some((base, prefix_len)) = cidr.split_once('/') else {
        return cidr.parse::<IpAddr>().is_ok_and(|base| base == ip);
    };
    let Ok(prefix_len) = prefix_len.parse::<u32>() else {
        return false;
    };
    let Ok(base) = base.parse::<IpAddr>() else {
        return false;
    };

    match (base, ip) {
        (IpAddr::V4(base), IpAddr::V4(ip)) => {
            if prefix_len > 32 {
                return false;
            }
            let mask = if prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - prefix_len)
            };
            (u32::from(base) & mask) == (u32::from(ip) & mask)
        }
        (IpAddr::V6(base), IpAddr::V6(ip)) => {
            if prefix_len > 128 {
                return false;
            }
            let mask = if prefix_len == 0 {
                0
            } else {
                u128::MAX << (128 - prefix_len)
            };
            (u128::from(base) & mask) == (u128::from(ip) & mask)
        }
        _ => false,
    }
}

/// Whether two addresses/CIDRs share any address.
///
/// Two prefixes either nest or are disjoint, so they overlap exactly when
/// one contains the other's base address — which [`cidr_contains`] already
/// answers, with the same "malformed or mixed-family is no match"
/// leniency.
pub fn cidrs_overlap(a: &str, b: &str) -> bool {
    fn base(cidr: &str) -> Option<std::net::IpAddr> {
        cidr.split('/').next()?.parse().ok()
    }
    base(b).is_some_and(|ip| cidr_contains(a, ip)) || base(a).is_some_and(|ip| cidr_contains(b, ip))
}

/// A prefix as numbers, so that thousands of them can be compared without
/// parsing a string each time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Prefix {
    v6: bool,
    base: u128,
    len: u32,
}

impl Prefix {
    /// A CIDR or a bare address (a /32 or /128), with any host bits
    /// cleared.
    fn parse(cidr: &str) -> Option<Prefix> {
        use std::net::IpAddr;
        let (address, len) = match cidr.split_once('/') {
            Some((address, len)) => (address, Some(len.parse::<u32>().ok()?)),
            None => (cidr, None),
        };
        let (v6, base, bits) = match address.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => (false, u128::from(u32::from(v4)), 32),
            IpAddr::V6(v6) => (true, u128::from(v6), 128),
        };
        let len = len.unwrap_or(bits);
        if len > bits {
            return None;
        }
        let prefix = Prefix { v6, base, len };
        Some(Prefix {
            base: base & prefix.mask(),
            ..prefix
        })
    }

    fn bits(self) -> u32 {
        if self.v6 {
            128
        } else {
            32
        }
    }

    /// The network bits of an address of this family.
    fn mask(self) -> u128 {
        let host = self.bits() - self.len;
        let all = if self.v6 {
            u128::MAX
        } else {
            u128::from(u32::MAX)
        };
        if host >= 128 {
            0
        } else {
            all & !((1u128 << host) - 1)
        }
    }

    fn contains(self, other: Prefix) -> bool {
        self.v6 == other.v6 && self.len <= other.len && other.base & self.mask() == self.base
    }

    fn overlaps(self, other: Prefix) -> bool {
        self.contains(other) || other.contains(self)
    }

    /// The two prefixes one bit longer that make up this one.
    fn halves(self) -> [Prefix; 2] {
        let len = self.len + 1;
        let upper = 1u128 << (self.bits() - len);
        [
            Prefix { len, ..self },
            Prefix {
                len,
                base: self.base | upper,
                ..self
            },
        ]
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.v6 {
            write!(f, "{}/{}", std::net::Ipv6Addr::from(self.base), self.len)
        } else {
            write!(
                f,
                "{}/{}",
                std::net::Ipv4Addr::from(self.base as u32),
                self.len
            )
        }
    }
}

/// Ranges to keep out of other ranges: see [`Holes::punch`].
pub struct Holes(Vec<Prefix>);

impl Holes {
    /// Every parseable entry of `cidrs`; the rest have nothing to take out.
    pub fn new<S: AsRef<str>>(cidrs: &[S]) -> Holes {
        Holes(
            cidrs
                .iter()
                .filter_map(|c| Prefix::parse(c.as_ref()))
                .collect(),
        )
    }

    /// `cidr` with every address inside one of the holes taken out: none
    /// of it when a hole covers it whole, and otherwise the fewest
    /// prefixes that cover the rest. A `cidr` no hole touches comes back
    /// exactly as given, and so does one that does not parse, since there
    /// is nothing known to take out of it.
    ///
    /// Taking one /24 out of a /16 leaves eight prefixes, one per bit
    /// between the two lengths.
    pub fn punch(&self, cidr: &str) -> Vec<String> {
        let Some(prefix) = Prefix::parse(cidr) else {
            return vec![cidr.to_string()];
        };
        let touching: Vec<Prefix> = self
            .0
            .iter()
            .copied()
            .filter(|hole| hole.overlaps(prefix))
            .collect();
        if touching.is_empty() {
            return vec![cidr.to_string()];
        }
        let mut kept = Vec::new();
        punch_into(prefix, &touching, &mut kept);
        kept.iter().map(Prefix::to_string).collect()
    }
}

fn punch_into(prefix: Prefix, holes: &[Prefix], kept: &mut Vec<Prefix>) {
    let touching: Vec<Prefix> = holes
        .iter()
        .copied()
        .filter(|hole| hole.overlaps(prefix))
        .collect();
    if touching.is_empty() {
        kept.push(prefix);
    } else if !touching.iter().any(|hole| hole.contains(prefix)) {
        for half in prefix.halves() {
            punch_into(half, &touching, kept);
        }
    }
}

/// Whether `ip` is loopback, RFC1918 (IPv4 private) or IPv6 unique-local
/// (`fc00::/7`) — never worth suggesting as a firewall block, since it's
/// necessarily either this host talking to itself or a client on the same
/// private network (a monitoring box, a jump host, ...), not an internet
/// scanner/bot. Shared by `sshlog::scanning_ips` and
/// `accesslog::scanning_ips`. Best-effort: doesn't attempt every
/// documented/reserved range, just the ones a scanner could never
/// plausibly connect from.
pub fn is_local_or_private(ip: &std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            // Loopback, unique-local fc00::/7 and link-local fe80::/10:
            // the last is where a router's neighbour and router
            // advertisements come from.
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Fetches, parses and stores `country_code`'s current CIDR list. Returns
/// the count now stored.
pub async fn update_country(db: &Db, country_code: &str) -> Result<usize> {
    let raw = fetch_country(&validate_country_code(country_code)?).await?;
    store_country(db, country_code, &raw)
}

/// Parses an already-obtained zone file and stores it under `country_code`.
///
/// Split from [`update_country`] the same way [`store`] is split from
/// [`update`]: it is the half that needs no network, which is what makes a
/// `--source` override — and the tests that use one — possible.
pub fn store_country(db: &Db, country_code: &str, raw: &str) -> Result<usize> {
    let cc = validate_country_code(country_code)?;
    db.replace_country_ranges(&cc, &parse_zone_file(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOGLEBOT_SAMPLE: &str =
        include_str!("../../tests/fixtures/ipranges/googlebot-sample.json");
    const COUNTRY_SAMPLE: &str = include_str!("../../tests/fixtures/ipranges/country-sample.zone");

    #[test]
    fn parse_prefixes_json_extracts_both_ipv4_and_ipv6() {
        let cidrs = parse_prefixes_json(GOOGLEBOT_SAMPLE).unwrap();
        assert_eq!(
            cidrs,
            vec![
                "192.178.4.0/27".to_string(),
                "2001:4860:4801:10::/64".to_string(),
                "192.178.5.0/27".to_string(),
            ]
        );
    }

    #[test]
    fn punching_takes_out_exactly_the_holes() {
        let holes = Holes::new(&["40.77.167.0/24", "2001:4860:4801:10::/64", "not a cidr"]);
        let cases: [(&str, &str, &[&str]); 7] = [
            ("an address inside a hole", "40.77.167.5", &[]),
            ("a prefix inside a hole", "40.77.167.128/25", &[]),
            ("the hole itself", "40.77.167.0/24", &[]),
            (
                "an address outside every hole, as given",
                "198.51.100.9",
                &["198.51.100.9"],
            ),
            ("what does not parse, as given", "bogus", &["bogus"]),
            (
                "a /22 around a hole",
                "40.77.164.0/22",
                &["40.77.164.0/23", "40.77.166.0/24"],
            ),
            (
                "an IPv6 /62 around a hole",
                "2001:4860:4801:10::/62",
                &["2001:4860:4801:11::/64", "2001:4860:4801:12::/63"],
            ),
        ];
        for (what, cidr, expected) in cases {
            assert_eq!(holes.punch(cidr), expected, "{what}");
        }
    }

    /// Whatever the shape of the hole, what is left covers every address
    /// the block did except those in the hole.
    #[test]
    fn a_punched_block_still_covers_everything_around_the_hole() {
        let holes = Holes::new(&["10.0.5.16/28", "10.0.200.0/24"]);
        let left = holes.punch("10.0.0.0/16");
        for last in [0u8, 15, 16, 31, 32, 255] {
            for third in [0u8, 5, 199, 200, 201, 255] {
                let ip: std::net::IpAddr = format!("10.0.{third}.{last}").parse().unwrap();
                let in_hole = (third == 5 && (16..32).contains(&last)) || third == 200;
                assert_eq!(
                    left.iter().any(|cidr| cidr_contains(cidr, ip)),
                    !in_hole,
                    "{ip} in {left:?}"
                );
            }
        }
    }

    #[test]
    fn from_id_resolves_every_known_source_and_rejects_unknown_ones() {
        for kind in IpRangeSourceKind::ALL {
            assert_eq!(IpRangeSourceKind::from_id(kind.id()), Some(kind));
        }
        assert_eq!(IpRangeSourceKind::from_id("unknown"), None);
    }

    #[test]
    fn google_and_bing_are_governed_by_search_gptbot_by_ai() {
        assert_eq!(IpRangeSourceKind::GoogleBot.category(), Category::Search);
        assert_eq!(IpRangeSourceKind::BingBot.category(), Category::Search);
        assert_eq!(IpRangeSourceKind::GptBot.category(), Category::Ai);
    }

    #[test]
    fn register_all_ip_range_sources_registers_every_kind_exactly_once() {
        let db = Db::open_in_memory().unwrap();
        register_all_ip_range_sources(&db).unwrap();

        let mut ids: Vec<_> = db
            .list_ip_range_sources()
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        ids.sort();
        let mut expected: Vec<_> = IpRangeSourceKind::ALL
            .iter()
            .map(|k| k.id().to_string())
            .collect();
        expected.sort();
        assert_eq!(ids, expected);
    }

    #[test]
    fn store_populates_the_right_source_and_count() {
        let db = Db::open_in_memory().unwrap();
        let cidrs = parse_prefixes_json(GOOGLEBOT_SAMPLE).unwrap();
        let count = store(&db, IpRangeSourceKind::GoogleBot, &cidrs).unwrap();
        assert_eq!(count, 3);

        let source = db
            .list_ip_range_sources()
            .unwrap()
            .into_iter()
            .find(|s| s.id == "googlebot")
            .unwrap();
        assert_eq!(source.range_count, 3);
        assert!(source.last_fetched_at.is_some());
    }

    /// A source that was never fetched still gets a row, with nothing in
    /// it — that row is where the Dashboards offer the first fetch.
    #[test]
    fn crawler_sources_lists_every_kind_fetched_or_not() {
        let db = Db::open_in_memory().unwrap();
        store(
            &db,
            IpRangeSourceKind::BingBot,
            &["157.55.39.0/24".to_string()],
        )
        .unwrap();

        let sources = crawler_sources(&db).unwrap();

        let summary: Vec<(&str, i64, bool)> = sources
            .iter()
            .map(|s| (s.short_name(), s.range_count, s.last_fetched_at.is_some()))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("Googlebot", 0, false),
                ("Bingbot", 1, true),
                ("GPTBot", 0, false)
            ]
        );
    }

    #[test]
    fn validate_country_code_accepts_two_letter_codes_case_insensitively() {
        assert_eq!(validate_country_code("US").unwrap(), "us");
        assert_eq!(validate_country_code(" nl ").unwrap(), "nl");
        assert!(validate_country_code("USA").is_err());
        assert!(validate_country_code("1x").is_err());
        assert!(validate_country_code("").is_err());
    }

    #[test]
    fn country_zone_urls_cover_both_families_and_are_the_aggregated_variant() {
        let [v4, v6] = country_zone_urls("nl");
        assert_eq!(
            v6, "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/nl-aggregated.zone",
            "an allow-list with no v6 ranges either blocks every v6 client or leaves v6 \
             unfiltered; neither is what the mode means"
        );
        assert_eq!(
            v4,
            "https://www.ipdeny.com/ipblocks/data/aggregated/nl-aggregated.zone"
        );
    }

    #[test]
    fn parse_zone_file_skips_blank_lines() {
        let cidrs = parse_zone_file(COUNTRY_SAMPLE);
        assert_eq!(
            cidrs,
            vec![
                "86.48.240.0/20".to_string(),
                "91.222.132.0/22".to_string(),
                "103.71.56.0/24".to_string(),
            ]
        );
    }

    #[test]
    fn cidrs_overlap_either_way_round_and_not_when_disjoint() {
        for (a, b, overlap) in [
            ("10.0.0.0/24", "10.0.0.5", true),
            ("10.0.0.5", "10.0.0.0/24", true),
            ("10.0.0.0/28", "10.0.0.0/24", true),
            ("10.0.0.0/24", "10.0.1.0/24", false),
            ("2001:db8::/64", "2001:db8::1", true),
            ("2001:db8::/64", "10.0.0.1", false),
            ("not-an-address", "10.0.0.1", false),
        ] {
            assert_eq!(cidrs_overlap(a, b), overlap, "{a} vs {b}");
        }
    }

    #[test]
    fn cidr_contains_matches_ipv4_within_range_and_rejects_outside_it() {
        let ip: std::net::IpAddr = "192.168.1.42".parse().unwrap();
        assert!(cidr_contains("192.168.1.0/24", ip));
        assert!(!cidr_contains("192.168.2.0/24", ip));
    }

    #[test]
    fn cidr_contains_handles_the_full_prefix_length_range() {
        let ip: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        // /32 only matches the exact address.
        assert!(cidr_contains("10.0.0.1/32", ip));
        assert!(!cidr_contains("10.0.0.2/32", ip));
        // /0 matches everything.
        assert!(cidr_contains("0.0.0.0/0", ip));
    }

    #[test]
    fn cidr_contains_matches_ipv6() {
        let ip: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        assert!(cidr_contains("2001:db8::/32", ip));
        assert!(!cidr_contains("2001:db9::/32", ip));
        assert!(cidr_contains("::/0", ip));
    }

    #[test]
    fn cidr_contains_never_matches_across_address_families() {
        let v4: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        let v6: std::net::IpAddr = "::1".parse().unwrap();
        assert!(!cidr_contains("::/0", v4));
        assert!(!cidr_contains("0.0.0.0/0", v6));
    }

    #[test]
    fn cidr_contains_is_false_not_an_error_for_malformed_input() {
        let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        assert!(!cidr_contains("not-a-cidr", ip));
        assert!(!cidr_contains("1.2.3.4/not-a-number", ip));
        assert!(!cidr_contains("1.2.3.4/99", ip));
    }

    /// `firewall_rules.address` is routinely a bare IP with no "/len" at
    /// all (e.g. `add-firewall-rule --address 4.5.6.7`) — must be treated
    /// as an exact match, not "no CIDR here, so never matches", or the
    /// lockout check in `main.rs` would never recognize an admin's own
    /// plain-IP Allow rule as covering their connected IP.
    #[test]
    fn cidr_contains_treats_a_bare_address_as_an_exact_match() {
        let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        assert!(cidr_contains("1.2.3.4", ip));
        assert!(!cidr_contains("1.2.3.5", ip));

        let ip6: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        assert!(cidr_contains("2001:db8::1", ip6));
        assert!(!cidr_contains("2001:db8::2", ip6));
    }

    #[test]
    fn is_local_or_private_flags_loopback_and_rfc1918_ipv4() {
        for addr in ["127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.5"] {
            let ip: std::net::IpAddr = addr.parse().unwrap();
            assert!(is_local_or_private(&ip), "{addr} should be local/private");
        }
    }

    #[test]
    fn is_local_or_private_flags_loopback_unique_local_and_link_local_ipv6() {
        for addr in ["::1", "fc00::1", "fd12:3456::1", "fe80::1", "febf::1"] {
            let ip: std::net::IpAddr = addr.parse().unwrap();
            assert!(is_local_or_private(&ip), "{addr} should be local/private");
        }
    }

    #[test]
    fn is_local_or_private_does_not_flag_public_addresses() {
        for addr in ["198.51.100.9", "2001:db8::1", "fec0::1"] {
            let ip: std::net::IpAddr = addr.parse().unwrap();
            assert!(!is_local_or_private(&ip), "{addr} should be public");
        }
    }
}
