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

//! SQLite-backed storage for known bots, bot-list sources, discovered NGINX
//! sites and global per-category blocking defaults.

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

mod blocks;
pub mod egress;
pub mod evidence;
pub mod guard;
pub mod keys;
mod managed;
mod offences;
pub mod schema;
mod uapage;
pub mod waf;

pub use crate::blocks::RuleSource;
pub use blocks::{BlockQuery, UNBLOCK_MIN_SECONDS};

pub use managed::ManagedFile;

/// Whether a category or bot should be allowed through or blocked at the NGINX layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Policy {
    Allowed,
    #[default]
    Blocked,
}

impl Policy {
    fn as_str(self) -> &'static str {
        match self {
            Policy::Allowed => "allowed",
            Policy::Blocked => "blocked",
        }
    }

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "allowed" => Ok(Policy::Allowed),
            "blocked" => Ok(Policy::Blocked),
            other => anyhow::bail!("invalid policy value: {other}"),
        }
    }
}

/// Per-bot status: either following the category default, or explicitly
/// overridden by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BotStatus {
    Default,
    Allowed,
    Blocked,
}

impl BotStatus {
    fn as_str(self) -> &'static str {
        match self {
            BotStatus::Default => "default",
            BotStatus::Allowed => "allowed",
            BotStatus::Blocked => "blocked",
        }
    }

    fn from_str(s: &str) -> Self {
        match s {
            "allowed" => BotStatus::Allowed,
            "blocked" => BotStatus::Blocked,
            _ => BotStatus::Default,
        }
    }
}

/// The bot categories the system understands today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Scanner,
    Search,
    Ai,
}

impl Category {
    fn settings_key(self) -> &'static str {
        match self {
            Category::Scanner => keys::DEFAULT_STATUS_SCANNER,
            Category::Search => keys::DEFAULT_STATUS_SEARCH,
            Category::Ai => keys::DEFAULT_STATUS_AI,
        }
    }

    /// A plain identifier for this category, used as the `category` column
    /// value in `site_category_overrides` — distinct from [`Self::settings_key`],
    /// which is a compound key specific to the flat `settings` table.
    fn as_str(self) -> &'static str {
        match self {
            Category::Scanner => "scanner",
            Category::Search => "search",
            Category::Ai => "ai",
        }
    }

    /// Falls back to `Ai` for any unrecognized value, same
    /// never-fail-a-read-over-a-stored-enum convention as
    /// [`BotStatus::from_str`] and how `list_firewall_rules` reads back
    /// [`FirewallAction`] — the column is only ever written by
    /// [`Self::as_str`], so a mismatch here would mean a bug elsewhere, not
    /// bad user input to reject.
    fn from_str(s: &str) -> Self {
        match s {
            "scanner" => Category::Scanner,
            "search" => Category::Search,
            _ => Category::Ai,
        }
    }
}

/// How the countries in `selected_countries` should be enforced host-wide.
/// See [`Db::geo_firewall_rules`] for exactly what each mode produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GeoMode {
    /// Selected countries are blocked; everything else is allowed (the
    /// default — matches the original, simpler design before allowlisting
    /// existed, and is the only mode safe to render on either firewall
    /// backend).
    #[default]
    Blocklist,
    /// Selected countries are the *only* ones allowed; everything else is
    /// blocked host-wide via a trailing catch-all. Meaningfully more
    /// dangerous than Blocklist — see `main.rs::render_firewall`'s
    /// nftables-only guard.
    Allowlist,
}

impl GeoMode {
    fn as_str(self) -> &'static str {
        match self {
            GeoMode::Blocklist => "blocklist",
            GeoMode::Allowlist => "allowlist",
        }
    }

    /// Falls back to `Blocklist` for any unrecognized value, same
    /// never-fail-a-read-over-a-stored-enum convention as
    /// [`Category::from_str`] — the column is only ever written by
    /// [`Self::as_str`].
    fn from_str(s: &str) -> Self {
        match s {
            "allowlist" => GeoMode::Allowlist,
            _ => GeoMode::Blocklist,
        }
    }
}

/// Which TUI the operator sees: one screen with the few settings most
/// hosts need, or every screen there is. See [`Db::get_ui_mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiMode {
    /// Who can visit, countries, and whether it keeps running by itself,
    /// under a one-line status.
    Simple,
    /// Every screen and every setting.
    Advanced,
}

impl UiMode {
    pub fn as_str(self) -> &'static str {
        match self {
            UiMode::Simple => "simple",
            UiMode::Advanced => "advanced",
        }
    }

    /// The other one: what `v` switches to.
    pub fn toggle(self) -> Self {
        match self {
            UiMode::Simple => UiMode::Advanced,
            UiMode::Advanced => UiMode::Simple,
        }
    }
}

/// The defaults generation (see `schema::DEFAULTS_GENERATION`) from which
/// a database opens the TUI in [`UiMode::Simple`]. An older one opens in
/// Advanced: its operator already knows those screens, and an upgrade is no
/// time to take them away.
pub const SIMPLE_UI_INTRODUCED_IN: u32 = 5;

/// What NGINX should do with a request whose user agent matched the
/// sentinel block's pattern, or that one of the request-shape rules
/// caught — the body of the generated `if`.
///
/// Host-wide rather than per-site: it's a house style ("how do we turn
/// bots away"), not a per-site policy decision, and every per-site knob is
/// about *which* requests are blocked rather than *how*.
///
/// The options are not five numbers to pick between; each says something
/// different to the client, and the difference matters most for the
/// clients you *didn't* mean to catch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlockResponse {
    /// `403` — "I can see who you are, and no." The default, and what
    /// every config this project has ever written used before this
    /// setting existed, so an existing install's blocks don't change
    /// shape on upgrade. The only option that tells a wrongly-caught
    /// human what happened.
    #[default]
    Forbidden,
    /// `404` — pretend the resource isn't there. Gives a scanner nothing
    /// to distinguish "blocked" from "doesn't exist", so it can't tell it
    /// has been noticed and has nothing to adapt to.
    NotFound,
    /// `410` — "gone, permanently". The one option that asks a
    /// well-behaved crawler to *stop coming back*: unlike 403 or 404, a
    /// 410 is a signal to drop the URL from an index for good. Worth
    /// preferring over 403 when the traffic you're turning away is
    /// crawlers rather than attackers.
    Gone,
    /// `418` — "I'm a teapot", from RFC 2324's April Fools' coffee-pot
    /// protocol. A joke, included because it is a good one, with two
    /// practical notes: it is not registered with IANA, and NGINX has no
    /// canned error page for it, so a client gets the status line and an
    /// empty body. Intermediaries that only understand registered codes
    /// may not pass it through cleanly.
    Teapot,
    /// `429` — "too many requests". Tells a well-behaved client to back
    /// off and retry later rather than that it is unwelcome, which is the
    /// honest answer when the rule that caught it was about volume.
    TooManyRequests,
    /// `444` — NGINX's non-standard "close the connection without any
    /// response at all". Cheapest (nothing is generated or sent) and
    /// gives a scanner no status code whatsoever. The trade-off is that
    /// it's indistinguishable from the server being down, so a legitimate
    /// client caught by an over-broad rule has no way to tell it was
    /// deliberate.
    Close,
    /// Hold the connection open instead of answering quickly: a `403`
    /// whose response body is throttled to one byte per second, so the
    /// client waits rather than being freed to make its next request.
    ///
    /// The point is cost asymmetry — a blocked client's connection slot is
    /// occupied for the duration while ours costs almost nothing — and it
    /// is the *gentlest* option for a false positive, since a wrongly
    /// caught client is slowed rather than refused.
    ///
    /// Two honest caveats. It holds one of *your* worker connections too,
    /// so a flood of tarpitted clients competes with real ones for
    /// `worker_connections`. And how long it actually lasts depends on how
    /// NGINX chooses to write a small error body.
    Tarpit,
}

impl BlockResponse {
    /// Every option, in the order the TUI lists them: the four that a
    /// client can act on, then the joke, then the two that answer with
    /// nothing useful at all.
    pub const ALL: [BlockResponse; 7] = [
        BlockResponse::Forbidden,
        BlockResponse::NotFound,
        BlockResponse::Gone,
        BlockResponse::TooManyRequests,
        BlockResponse::Teapot,
        BlockResponse::Close,
        BlockResponse::Tarpit,
    ];

    /// Stored form. The two original values are unchanged so an existing
    /// database keeps its setting.
    ///
    /// Named `stored`/`from_stored` rather than `as_str`/`from_str`: this
    /// is a database representation, not a display one, and `from_str` on
    /// an inherent impl reads as `std::str::FromStr` when it isn't.
    pub fn stored(self) -> &'static str {
        match self {
            BlockResponse::Forbidden => "403",
            BlockResponse::NotFound => "404",
            BlockResponse::Gone => "410",
            BlockResponse::Teapot => "418",
            BlockResponse::TooManyRequests => "429",
            BlockResponse::Close => "444",
            BlockResponse::Tarpit => "tarpit",
        }
    }

    /// Falls back to `Forbidden` for any unrecognized value, same
    /// never-fail-a-read-over-a-stored-enum convention [`GeoMode::from_str`]
    /// uses — the column is only ever written by [`Self::as_str`].
    pub fn from_stored(s: &str) -> Self {
        BlockResponse::ALL
            .into_iter()
            .find(|r| r.stored() == s)
            .unwrap_or(BlockResponse::Forbidden)
    }

    /// The NGINX status code this renders as. Tarpit is a 403 that is
    /// merely slow to arrive.
    pub fn status_code(self) -> u16 {
        match self {
            BlockResponse::Forbidden | BlockResponse::Tarpit => 403,
            BlockResponse::NotFound => 404,
            BlockResponse::Gone => 410,
            BlockResponse::Teapot => 418,
            BlockResponse::TooManyRequests => 429,
            BlockResponse::Close => 444,
        }
    }

    /// Whether the response body should be throttled to a crawl.
    pub fn is_tarpit(self) -> bool {
        matches!(self, BlockResponse::Tarpit)
    }

    /// A short label for the TUI. Spelled out rather than left as a
    /// number — "444" means nothing to anyone who hasn't memorised
    /// NGINX's non-standard codes, and "410" reads as an arbitrary
    /// alternative to 403 unless you're told what it's *for*.
    pub fn label(self) -> &'static str {
        match self {
            BlockResponse::Forbidden => "403 Forbidden",
            BlockResponse::NotFound => "404 Not Found",
            BlockResponse::Gone => "410 Gone",
            BlockResponse::Teapot => "418 I'm a teapot",
            BlockResponse::TooManyRequests => "429 Too Many Requests",
            BlockResponse::Close => "444 close connection",
            BlockResponse::Tarpit => "Tarpit (slow 403)",
        }
    }

    /// One line on what this option is *for*, shown beside it in the
    /// chooser. Without it the list reads as five interchangeable numbers.
    pub fn rationale(self) -> &'static str {
        match self {
            BlockResponse::Forbidden => "says it was deliberate; a caught human can tell",
            BlockResponse::NotFound => "hides that anything was blocked at all",
            BlockResponse::Gone => "asks well-behaved crawlers to drop the URL for good",
            BlockResponse::TooManyRequests => "tells a polite client to back off and retry",
            BlockResponse::Teapot => "a joke (RFC 2324); unregistered, empty body",
            BlockResponse::Close => "no reply at all; looks like the server is down",
            BlockResponse::Tarpit => "holds their connection open — and one of yours",
        }
    }
}

/// A third-party CIDR feed — an abuse/reputation list, or a cloud
/// provider's published address space. Unlike [`IpRangeSource`] these have
/// no bot category: they're either switched on (every CIDR becomes a
/// derived Block rule) or off, with nothing in between.
#[derive(Debug, Clone, PartialEq)]
pub struct ReputationSource {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub last_fetched_at: Option<i64>,
    pub range_count: i64,
}

/// A hosting provider's network selected for blocking, by AS number (see
/// `ipranges::hosting`). Being a row is being selected.
#[derive(Debug, Clone, PartialEq)]
pub struct HostingAsn {
    pub asn: u32,
    /// What the iptoasn table calls the network, from the last fetch;
    /// `None` until one.
    pub description: Option<String>,
    pub added_at: i64,
    pub last_fetched_at: Option<i64>,
    pub range_count: i64,
}

/// A bot-list data source that bots can be fetched from.
#[derive(Debug, Clone, PartialEq)]
pub struct Source {
    pub id: String,
    pub name: String,
    pub url: String,
    pub last_fetched_at: Option<i64>,
    pub bot_count: i64,
}

/// A single known bot, *merged* from every source that currently reports
/// it (see `bot_source_entries` and [`Db::upsert_bot`]): `is_ai`/
/// `is_search_engine`/`is_scanner` are true if *any* contributing source
/// says so, and `user_agent_pattern` is every distinct contributed pattern
/// joined with `|`. `source_id` is now purely informational — one of the
/// contributing sources, deterministically but arbitrarily chosen —
/// nothing in this codebase's blocking logic reads it; it stays on this
/// struct/table only because dropping it would need a schema migration
/// this project has never needed before, not because it means anything.
#[derive(Debug, Clone, PartialEq)]
pub struct Bot {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub is_ai: bool,
    pub is_search_engine: bool,
    pub is_scanner: bool,
    pub user_agent_pattern: String,
    pub status: BotStatus,
    pub source_id: String,
    pub updated_at: i64,
}

/// One source's raw contribution for a bot — what a bot-list parser
/// produces. The user's manual `status` override is intentionally not
/// part of this struct so that refreshing a bot list never clobbers it;
/// see [`Db::upsert_bot`]. Multiple `NewBot`s with the same `slug` but
/// different `source_id`s are expected and merged, not treated as
/// conflicting versions of one record — see `bot_source_entries`.
#[derive(Debug, Clone, PartialEq)]
pub struct NewBot {
    pub slug: String,
    pub name: String,
    pub is_ai: bool,
    pub is_search_engine: bool,
    pub is_scanner: bool,
    pub user_agent_pattern: String,
    pub source_id: String,
}

/// One `bot_source_entries` row as [`Db::recompute_merged_bot`] reads it
/// back: a single source's contribution to a bot, before the merge. The
/// `slug` is the query's parameter, not a column, so it is not carried.
struct BotSourceEntry {
    source_id: String,
    name: String,
    is_ai: bool,
    is_search_engine: bool,
    is_scanner: bool,
    user_agent_pattern: String,
}

/// An NGINX site (server block) discovered on disk.
#[derive(Debug, Clone, PartialEq)]
pub struct Site {
    pub id: i64,
    pub server_name: String,
    pub config_path: String,
    pub discovered_at: i64,
}

/// A single bot's blocking override for one site, from `site_bot_overrides`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiteBotOverride {
    pub bot_id: i64,
    pub policy: Policy,
}

/// What `bot` gets on one site: the site's own override for it if there
/// is one, then its global override, then its categories — the per-bot
/// view of [`Db::blocked_user_agent_patterns_for_site`]'s cascade, for the
/// screens that show one bot at a time (the TUI's site detail). `ai`/`search`/`scanner` are already the *effective* values
/// for the site: its category override if it has one, else the global
/// default.
pub fn effective_bot_policy(
    bot: &Bot,
    site_override: Option<Policy>,
    ai: Policy,
    search: Policy,
    scanner: Policy,
) -> Policy {
    if let Some(policy) = site_override {
        return policy;
    }
    match bot.status {
        BotStatus::Allowed => Policy::Allowed,
        BotStatus::Blocked => Policy::Blocked,
        BotStatus::Default => {
            let blocked = (bot.is_ai && ai == Policy::Blocked)
                || (bot.is_search_engine && search == Policy::Blocked)
                || (bot.is_scanner && scanner == Policy::Blocked);
            if blocked {
                Policy::Blocked
            } else {
                Policy::Allowed
            }
        }
    }
}

/// What a firewall rule should do with matching traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallAction {
    Allow,
    Block,
    Reject,
}

impl FirewallAction {
    fn as_str(self) -> &'static str {
        match self {
            FirewallAction::Allow => "allow",
            FirewallAction::Block => "block",
            FirewallAction::Reject => "reject",
        }
    }

    /// Parses an action, accepting both our canonical names and the
    /// upstream iptables/nftables spellings (`ACCEPT`/`accept`, `DROP`/
    /// `drop`, `REJECT`/`reject`), case-insensitively.
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "allow" | "accept" => Ok(FirewallAction::Allow),
            "block" | "drop" => Ok(FirewallAction::Block),
            "reject" => Ok(FirewallAction::Reject),
            other => anyhow::bail!("invalid firewall action: {other}"),
        }
    }
}

/// A firewall rule: allow, block or reject traffic from `address` (an IP
/// address or CIDR range), optionally restricted to `port`. `expires_at`
/// (Unix seconds) is `None` for a permanent, hand-added rule (via
/// [`Db::add_firewall_rule`]); `Some` for a temporary one (via
/// [`Db::add_firewall_rule_with_ttl`], e.g. `run-detector ssh-scanners`/
/// `run-detector web-scanners`'s auto-detected rows) — see
/// [`Db::list_firewall_rules`] for how expiry is actually enforced.
///
/// `source`, `created_at` and `evidence` say why it exists (see
/// [`crate::blocks`]). A stored rule always has a `created_at`; `source`
/// and `evidence` are `None` on a rule written before 0.1. A rule that is
/// never stored — an Allow for an SSH login or a trusted address, a range
/// from a downloaded list — has a `source` naming which, and no id.
#[derive(Debug, Clone, PartialEq)]
pub struct FirewallRule {
    pub id: i64,
    pub address: String,
    pub port: Option<u16>,
    pub action: FirewallAction,
    pub enabled: bool,
    pub expires_at: Option<i64>,
    pub source: Option<RuleSource>,
    pub created_at: Option<i64>,
    pub evidence: Option<String>,
}

/// The port an ACME http-01 challenge is fetched on, which no feed of
/// whole cloud providers closes — see [`Db::derived_firewall_entries`].
pub const ACME_HTTP_PORT: u16 = 80;

/// Fields needed to add a new firewall rule.
///
/// `source` is not optional: every writer says who it is, so no rule
/// written from 0.1 on has to be explained as "before 0.1".
#[derive(Debug, Clone, PartialEq)]
pub struct NewFirewallRule {
    pub address: String,
    pub port: Option<u16>,
    pub action: FirewallAction,
    pub source: RuleSource,
    /// The log line that made a detector write it, if there was one.
    /// Cleaned up by [`crate::blocks::evidence_line`] on the way in.
    pub evidence: Option<String>,
}

/// How big the database file is and how much of it is free space SQLite
/// is holding on to — see [`Db::size_on_disk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbSize {
    /// The database's size in pages. Its `-wal` is not counted: that is
    /// bounded by `journal_size_limit` and emptied by every checkpoint.
    pub bytes: u64,
    /// The part of `bytes` that is on the freelist: already reclaimable by
    /// SQLite for its own reuse, and returnable to the filesystem by
    /// [`Db::vacuum`].
    pub free_bytes: u64,
}

/// One distinct user agent's accumulated hit count from successful
/// (non-4xx/5xx) NGINX access-log traffic — see
/// [`Db::record_user_agent_hits`]/[`Db::list_user_agent_stats`] and
/// `accesslog::successful_user_agent_counts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAgentStat {
    pub user_agent: String,
    pub hit_count: i64,
    pub last_seen_at: i64,
}

/// A published IP-range source for a known crawler (Google, Bing, OpenAI's
/// GPTBot, ...), distinct from the UA-pattern `bots`/`sources` tables: these
/// publishers ship one CIDR list covering *all* of their crawling activity,
/// which doesn't line up with this app's much more granular per-variant bot
/// slugs (Google alone splits into a dozen `google-crawler-*` well-known-bots
/// entries). Blocking decisions for a source are made at the coarser
/// `category` level instead — see [`Db::blocked_ip_ranges`].
#[derive(Debug, Clone, PartialEq)]
pub struct IpRangeSource {
    pub id: String,
    pub name: String,
    pub url: String,
    pub category: Category,
    pub last_fetched_at: Option<i64>,
    pub range_count: i64,
}

/// Returns whether `address` is a plain IP address or CIDR range. A CIDR's
/// prefix length must be within the address family's actual bit width (0-32
/// for IPv4, 0-128 for IPv6) — otherwise it's a mask no renderer can turn
/// into a real `iptables`/`nft` rule, e.g. `1.2.3.4/40` or `1.2.3.4/999`
/// would slip past this check and fail at *apply* time instead, and on
/// iptables (whose generated script runs under `set -e`) that means the
/// script aborts partway through, having applied only some of its rules.
///
/// This is a security boundary, not a tidiness check. Every address stored
/// here is interpolated verbatim into a generated firewall script, and that
/// script is executable input: `sh` for iptables, `nft -f` for nftables. An
/// unvalidated `1.2.3.4/24; touch /tmp/pwned` from a downloaded feed renders
/// as `iptables -A STOP-BOTS -s 1.2.3.4/24; touch /tmp/pwned -j DROP`, which
/// `firewall::apply_script` then runs as root. So every write path into an
/// address column goes through this — admin-entered rules *and* the
/// downloaded ranges in `ip_ranges`/`country_ip_ranges`, which used to be
/// trusted on the grounds that their upstreams are reputable. Reputable is
/// not the same as uncompromised, and `SECURITY.md` puts a hostile upstream
/// list explicitly in scope.
pub fn is_valid_address(address: &str) -> bool {
    use std::net::IpAddr;

    let address = address.trim();
    let Some((prefix, suffix)) = address.split_once('/') else {
        return address.parse::<IpAddr>().is_ok();
    };
    // `"+5".parse::<u32>()` succeeds, so the digit check must stay even
    // though we now also parse the value — otherwise a mask like `/+5`
    // would slip back through as "valid".
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix_len) = suffix.parse::<u32>() else {
        return false;
    };
    match prefix.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => prefix_len <= 32,
        Ok(IpAddr::V6(_)) => prefix_len <= 128,
        Err(_) => false,
    }
}

/// `address` in the one form a trusted address is stored in, or why it
/// cannot be trusted.
///
/// Normalised because the same range has many spellings, and every one of
/// them ends up somewhere that cares: the table's primary key dedupes on
/// the text, NGINX's `geo` warns about `10.0.0.5/24` ("low address bits
/// are meaningless"), and `untrust-address` has to find the row a
/// differently-typed `trust-address` wrote. So host bits are cleared, a
/// full-length prefix becomes the bare address, and IPv6 takes its
/// canonical compressed form.
///
/// A `/0` is refused rather than stored. Trusting every address is not a
/// setting, it is switching this tool off — every firewall rule and every
/// NGINX block would be overridden — and it is far likelier to be a typo
/// for a real prefix than a decision.
pub fn normalize_trusted_address(address: &str) -> Result<String> {
    use std::net::IpAddr;

    let address = address.trim();
    if !is_valid_address(address) {
        anyhow::bail!("not an IP address or CIDR range: {address:?}");
    }
    let Some((base, prefix)) = address.split_once('/') else {
        // Validated above, so this parses.
        return Ok(address.parse::<IpAddr>()?.to_string());
    };
    let prefix: u32 = prefix.parse()?;
    if prefix == 0 {
        anyhow::bail!(
            "refusing to trust {address}: that is every address, which would switch off every \
             block this tool writes"
        );
    }
    Ok(match base.parse::<IpAddr>()? {
        IpAddr::V4(ip) if prefix == 32 => ip.to_string(),
        IpAddr::V6(ip) if prefix == 128 => ip.to_string(),
        IpAddr::V4(ip) => {
            let network = u32::from(ip) & (u32::MAX << (32 - prefix));
            format!("{}/{prefix}", std::net::Ipv4Addr::from(network))
        }
        IpAddr::V6(ip) => {
            let network = u128::from(ip) & (u128::MAX << (128 - prefix));
            format!("{}/{prefix}", std::net::Ipv6Addr::from(network))
        }
    })
}

/// Whether `address` is a `/0` — every IPv4 or every IPv6 address.
///
/// Refused as a manual block by everything that takes one (the TUI and
/// `add-firewall-rule`), for the reason
/// [`normalize_trusted_address`] refuses it as a trust: it is not a rule,
/// it is the host off the network, and it is far likelier to be a typo for
/// a real prefix. The geo allow-list's catch-all is generated, not stored,
/// so this never stands in its way.
pub fn is_every_address(address: &str) -> bool {
    is_valid_address(address)
        && address
            .trim()
            .split_once('/')
            .is_some_and(|(_, prefix)| prefix.parse::<u32>() == Ok(0))
}

/// A path exemption that applies only to clients whose user agent contains
/// `user_agent`, ignoring case.
///
/// For an app of your own that a bot list catches by its HTTP library —
/// the Boox reader's WebDAV client says only `okhttp/4.10.0`, and `okhttp`
/// is on the NGINX Ultimate Bad Bot Blocker list — where trusting the user
/// agent host-wide would let every scraper using the same library through
/// everywhere, and a plain path exemption would let every bot through on
/// that path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentExemption {
    pub path: String,
    pub user_agent: String,
}

/// `user_agent` as it will be stored as trusted, or why it cannot be.
///
/// Matched as a case-insensitive substring, the same way a manually
/// blocked user agent is, so each refusal here is about a string that
/// would trust more than it says:
///
/// - **Empty.** An empty substring is contained in every user agent, so it
///   would trust every client — and it fails *open*, silently.
/// - **`"`, `\` or a control character.** The string is written into a
///   quoted NGINX `map` key. A quote ends it early; a backslash is
///   collapsed by NGINX's own string parser before the regex engine sees
///   it, so the escaping that makes the rest literal stops being literal
///   there. Neither is worth the risk for a real user agent, which has
///   neither.
pub fn validate_trusted_user_agent(user_agent: &str) -> Result<String> {
    validate_user_agent_fragment(user_agent, "a trusted user agent")
}

/// `user_agent` as it will be stored on an agent exemption (see
/// [`AgentExemption`]), or why it cannot be.
///
/// The same refusals as [`validate_trusted_user_agent`], for the same
/// reasons: it is matched the same way and written into a quoted NGINX
/// string the same way. An empty one would turn the exemption into one for
/// every client — which is a plain path exemption, and should be added as
/// one so that it reads as what it is.
pub fn validate_exemption_user_agent(user_agent: &str) -> Result<String> {
    validate_user_agent_fragment(user_agent, "an exemption's user agent")
}

/// Why `user_agent` cannot be blocked, if it cannot.
///
/// It is written as an escaped, case-insensitive substring into the same
/// quoted regex as every bot pattern, so it gets the same check
/// (`nginx::pattern_problem`) at the point an operator can still be told,
/// instead of only at write time, where the block silently leaves it out.
/// The one that mattered: an empty string, which is in every user agent —
/// a block form posting `user_agent=` blocked every visitor of every site.
///
/// **No backslash and no control character**, although both would now be
/// written exactly (see `nginx::nginx_quoted`). A blocked user agent is a
/// literal string, and a backslash in one is how a user agent logged by a
/// site that writes JSON logs (`\"`, `\\`) turned into a rule against every
/// visitor while NGINX was misreading them. A real browser or crawler has
/// neither, so refusing them costs nothing and keeps a second mistake of
/// that kind from mattering. Bot lists are regexes, and keep their
/// backslashes.
pub fn validate_blocked_user_agent(user_agent: &str) -> Result<()> {
    if user_agent.trim().is_empty() {
        anyhow::bail!("an empty user agent would match every client");
    }
    if let Some(c) = user_agent.chars().find(|c| *c == '\\' || c.is_control()) {
        anyhow::bail!(
            "refusing to block {user_agent:?}: a blocked user agent cannot contain {c:?}"
        );
    }
    if let Some(problem) = crate::nginx::pattern_problem(&escape_regex_literal(user_agent)) {
        anyhow::bail!("refusing to block {user_agent:?}: {problem}");
    }
    Ok(())
}

/// The longest user agent `user_agent_stats` keeps, in characters.
pub const MAX_STORED_USER_AGENT_CHARS: usize = 512;

/// The most rows `user_agent_stats` holds. Chosen to sit far above what an
/// ordinary host accumulates -- a real one held ~3,200 rows after two
/// months -- so that reaching it means a rotating-user-agent flood.
pub const USER_AGENT_STATS_MAX_ROWS: usize = 20_000;

/// `user_agent` as `user_agent_stats` stores it: its first
/// [`MAX_STORED_USER_AGENT_CHARS`] characters, cut on a character
/// boundary, and shorter still if that would not fit in an NGINX pattern
/// once escaped.
///
/// The second limit is what keeps a stored user agent blockable. Blocking
/// one by hand stores the string as the stats have it, and NGINX matches
/// it as an unanchored, escaped regex, so the cut prefix still matches the
/// whole user agent it came from; but [`validate_blocked_user_agent`]
/// refuses a pattern past [`crate::nginx::MAX_PATTERN_LEN`] bytes, and 512
/// characters of four-byte UTF-8 escape to more than that. A cut never
/// ends in `\` either. (A user agent with a backslash anywhere is refused
/// as a block since `validate_blocked_user_agent` refused backslashes; the
/// stats still keep it, and it can be trusted or read, not blocked.)
pub fn stored_user_agent(user_agent: &str) -> &str {
    let mut escaped = 0;
    for (n, (at, c)) in user_agent.char_indices().enumerate() {
        let width = c.len_utf8() + usize::from(is_regex_special(c));
        if n == MAX_STORED_USER_AGENT_CHARS || escaped + width > crate::nginx::MAX_PATTERN_LEN {
            // Not ending in a backslash either: a pattern cannot, and
            // one the whole user agent did not end in is ours to avoid.
            return user_agent[..at].trim_end_matches('\\');
        }
        escaped += width;
    }
    user_agent
}

/// `path` as it will be stored as a path exemption (plain or for one user
/// agent), or why it cannot be.
///
/// **A literal path prefix**, matched from the start of the request path
/// (`nginx::exemption_regex`), never a regex: every character in it is
/// escaped before it is written. So each refusal is about a string that
/// could not mean what it says:
///
/// - **Not starting with `/`.** Every request path does, so it could never
///   match, and an exemption that never fires is invisible: the admin sees
///   a configured exemption and blocked traffic, with nothing to connect
///   the two.
/// - **`"`, `\`, whitespace or a control character.** None is in a path
///   anyone exempts, and all of them are in the escapes NGINX's config
///   reader undoes. A stored `/x\|` exempted every path on the site while
///   exemptions were written verbatim, and `/x\(` failed `nginx -t`.
pub fn validate_exempt_path(path: &str) -> Result<String> {
    let path = path.trim();
    if path.is_empty() {
        anyhow::bail!("enter a path");
    }
    if !path.starts_with('/') {
        anyhow::bail!("an exempt path must start with `/` (got {path:?})");
    }
    if let Some(c) = path
        .chars()
        .find(|c| *c == '"' || *c == '\\' || c.is_whitespace() || c.is_control())
    {
        anyhow::bail!("an exempt path cannot contain {c:?}");
    }
    reject_a_pattern_too_long_for_nginx(path, "an exempt path")?;
    Ok(path.to_string())
}

fn validate_user_agent_fragment(user_agent: &str, what: &str) -> Result<String> {
    let user_agent = user_agent.trim();
    if user_agent.is_empty() {
        anyhow::bail!("an empty user agent would match every client");
    }
    if let Some(c) = user_agent
        .chars()
        .find(|c| *c == '"' || *c == '\\' || c.is_control())
    {
        anyhow::bail!("{what} cannot contain {c:?}");
    }
    reject_a_pattern_too_long_for_nginx(user_agent, what)?;
    Ok(user_agent.to_string())
}

/// Refuses `literal` if, escaped, it is longer than a blocked user agent
/// may be ([`crate::nginx::MAX_PATTERN_LEN`]).
///
/// Each trusted user agent, agent exemption and exempt path is written as
/// one quoted NGINX parameter, which NGINX refuses past about 4 KB: one
/// that long failed `nginx -t`, and every apply after it was rolled back
/// until the row was removed. The cap is the one blocked user agents have
/// always had, and a user agent cut for the stats always fits it.
fn reject_a_pattern_too_long_for_nginx(literal: &str, what: &str) -> Result<()> {
    let escaped = escape_regex_literal(literal).len();
    if escaped > crate::nginx::MAX_PATTERN_LEN {
        anyhow::bail!(
            "{what} is too long: {escaped} bytes once escaped, at most {} fit",
            crate::nginx::MAX_PATTERN_LEN
        );
    }
    Ok(())
}

/// The entries of `addresses` that may be stored and later rendered into a
/// firewall script: valid (see [`is_valid_address`]), trimmed, and not
/// [too broad](is_too_broad_for_a_feed) to have come from a real feed.
///
/// Dropping rather than erroring, unlike the admin-entry paths. These lists
/// are fetched unattended from six different upstreams in four different
/// formats, and one bad line in a 29,000-line zone file should cost that
/// line, not the country. Rejecting the whole fetch would also be the more
/// dangerous failure: it leaves the *previous* ranges in place while
/// reporting an error nobody is awake to read.
///
/// Only fetched ranges come through here. An admin's own rules and trusted
/// addresses are typed by a person and have their own validation, which
/// refuses a `/0` for its own reasons.
fn usable_addresses(addresses: &[String]) -> impl Iterator<Item = &str> {
    addresses
        .iter()
        .map(|a| a.trim())
        .filter(|a| is_valid_address(a) && !is_too_broad_for_a_feed(a))
}

/// The shortest IPv4 prefix a fetched range may have: `/3`.
///
/// A floor, so that a feed which starts carrying `0.0.0.0/0` — or the
/// `0.0.0.0/1` + `128.0.0.0/1` pair that spells the same thing — cannot
/// turn one line into a rule for the whole internet. In a blocked
/// country's zone file that drops every client; in an allowed one's, under
/// allowlist mode, it lets every client through; and either is applied by
/// cron with nobody looking.
///
/// Set by what real feeds carry, not by what feels like "a lot of
/// addresses". FireHOL level 1 lists `224.0.0.0/3` (multicast and
/// reserved, as a bogon), and IPdeny's aggregated US zone has `/6`s and
/// `/7`s where adjacent legacy `/8`s merged (`16.0.0.0/6`, `6.0.0.0/7`).
/// A `/8` floor, the obvious number, would have dropped real entries from
/// both on every fetch.
///
/// A floor is not a coverage limit: a hostile feed can still list many
/// ranges that are each allowed. What it stops is the single entry that
/// quietly means "everything".
pub const FEED_MIN_PREFIX_V4: u32 = 3;

/// The shortest IPv6 prefix a fetched range may have: `/12`.
///
/// `/12` is the size of a regional registry's allocation from IANA, which
/// no country and no provider holds whole. The broadest entry in any feed
/// this project reads is IPdeny's US zone's `2630::/16`; the cloud feeds
/// start at `/32`. `2000::/3` — all of global unicast, and IPv6's version of
/// `0.0.0.0/0` in practice — is well outside it.
pub const FEED_MIN_PREFIX_V6: u32 = 12;

/// The most entries one fetched source may have: 250,000.
///
/// About six times the largest real one. A country is stored as its IPv4
/// and IPv6 zones together, and the US's come to roughly 40,000 lines;
/// blocklist.de runs to about 24,000 and AWS to about 17,500. A feed far
/// past that has been replaced by something else, and would turn into a
/// script `nft` takes minutes to load. Refused whole, not truncated — see
/// [`reject_an_oversized_fetch`].
pub const FEED_MAX_ENTRIES: usize = 250_000;

/// Whether a fetched `address` covers more than any real feed entry does —
/// see [`FEED_MIN_PREFIX_V4`] and [`FEED_MIN_PREFIX_V6`]. A bare address is
/// a single host and never too broad; an unparseable one is left to
/// [`is_valid_address`] to refuse.
pub fn is_too_broad_for_a_feed(address: &str) -> bool {
    let Some((base, len)) = address.trim().split_once('/') else {
        return false;
    };
    let Ok(len) = len.parse::<u32>() else {
        return false;
    };
    match base.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => len < FEED_MIN_PREFIX_V4,
        Ok(std::net::IpAddr::V6(_)) => len < FEED_MIN_PREFIX_V6,
        Err(_) => false,
    }
}

/// Every entry of `addresses` that storing it will drop for being too
/// broad, trimmed, in order — so that whoever reports on a fetch can say
/// what was dropped rather than letting a tampered feed pass as a clean
/// one.
pub fn too_broad_feed_entries(addresses: &[String]) -> Vec<&str> {
    addresses
        .iter()
        .map(|a| a.trim())
        .filter(|a| is_valid_address(a) && is_too_broad_for_a_feed(a))
        .collect()
}

/// Refuses a fetch in which *nothing* was usable.
///
/// Dropping bad lines is right for a bad line; it is wrong for a feed that
/// changed format, moved, or started serving an HTML error page — and the
/// two look identical one line at a time. Every `replace_*_ranges` deletes
/// before it inserts, so without this a format change quietly replaces a
/// working list with an empty one and reports "0 stored" to a cron log
/// nobody reads. Called inside the transaction, so the delete rolls back
/// and the previous ranges survive to be used for another day.
fn reject_a_wholly_unusable_fetch(source: &str, addresses: &[String]) -> Result<()> {
    if !addresses.is_empty() && usable_addresses(addresses).next().is_none() {
        anyhow::bail!(
            "{source}: none of the {} entries fetched is an IP address or CIDR range \
             narrow enough to store ({} too broad) — keeping the ranges already stored, \
             since a whole list of bad entries is a changed or broken feed rather than a \
             bad line",
            addresses.len(),
            too_broad_feed_entries(addresses).len()
        );
    }
    Ok(())
}

/// Refuses a fetch with more than [`FEED_MAX_ENTRIES`] entries, before
/// anything is deleted, so the previous ranges stay.
///
/// Refused rather than truncated for the reason `fetch::MAX_BODY_BYTES`
/// gives: a truncated blocklist has entries silently missing, which is
/// worse than yesterday's complete one.
fn reject_an_oversized_fetch(source: &str, addresses: &[String]) -> Result<()> {
    if addresses.len() > FEED_MAX_ENTRIES {
        anyhow::bail!(
            "{source}: {} entries fetched, over the limit of {FEED_MAX_ENTRIES} — keeping \
             the ranges already stored, since no real feed is anywhere near that size",
            addresses.len()
        );
    }
    Ok(())
}

/// The most of the IPv4 unicast space (everything below `224.0.0.0`) one
/// fetched country zone may cover: half.
///
/// The US zone is the largest by far, at about 42%. Half leaves room for it
/// to grow while still refusing a zone that has become "most of the
/// internet".
pub const COUNTRY_MAX_V4_SHARE: f64 = 0.5;

/// The same for every other feed — crawler ranges, hosting providers,
/// reputation lists: a tenth. AWS, the broadest, is about 2.7%.
pub const FEED_MAX_V4_SHARE: f64 = 0.1;

/// The most of IPv6 global unicast (`2000::/3`) any fetched source may
/// cover: 5%. No country or provider holds even one `/12` of the 512 that
/// make it up.
pub const FEED_MAX_V6_SHARE: f64 = 0.05;

/// How much address space the usable entries of `addresses` cover, as a
/// share of IPv4 unicast and of IPv6 global unicast. Overlaps are merged,
/// so a feed that lists a range and its halves is not counted twice, and
/// IPv4 at or above `224.0.0.0` is left out: multicast and reserved space
/// is what FireHOL level 1 lists as a bogon, and blocking it costs no one.
fn feed_coverage(addresses: &[String]) -> (f64, f64) {
    const V4_UNICAST_END: u64 = 224 << 24;
    let mut v4: Vec<(u64, u64)> = Vec::new();
    let mut v6: Vec<(u128, u128)> = Vec::new();
    for address in usable_addresses(addresses) {
        let (base, len) = match address.split_once('/') {
            Some((base, len)) => (base, len.parse::<u32>().ok()),
            None => (address, None),
        };
        match base.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => {
                let len = len.unwrap_or(32).min(32);
                let size = 1u64 << (32 - len);
                let start = u64::from(u32::from(ip)) & !(size - 1);
                let end = (start + size).min(V4_UNICAST_END);
                if start < end {
                    v4.push((start, end));
                }
            }
            Ok(std::net::IpAddr::V6(ip)) => {
                let len = len.unwrap_or(128).min(128);
                // Only the part inside 2000::/3 counts, and at /3 or
                // longer a range is either wholly inside it or outside.
                let start = u128::from(ip);
                if len < 3 || start >> 125 != 1 {
                    continue;
                }
                let size = 1u128 << (128 - len);
                let start = start & !(size - 1);
                v6.push((start, start.saturating_add(size)));
            }
            Err(_) => {}
        }
    }
    let v4_total = merged_len(v4) as f64 / V4_UNICAST_END as f64;
    let v6_total = merged_len(v6) as f64 / (1u128 << 125) as f64;
    (v4_total, v6_total)
}

/// The total length of `ranges` (half-open) once overlaps are merged.
fn merged_len<T>(mut ranges: Vec<(T, T)>) -> T
where
    T: Copy + Ord + Default + std::ops::Sub<Output = T> + std::ops::AddAssign,
{
    ranges.sort_unstable();
    let mut total = T::default();
    let mut current: Option<(T, T)> = None;
    for (start, end) in ranges {
        match &mut current {
            Some((_, cur_end)) if start <= *cur_end => *cur_end = (*cur_end).max(end),
            _ => {
                if let Some((s, e)) = current.replace((start, end)) {
                    total += e - s;
                }
            }
        }
    }
    if let Some((s, e)) = current {
        total += e - s;
    }
    total
}

/// Refuses a fetch whose entries, each narrow enough to pass the floor,
/// together cover more of the address space than any real source of its
/// kind does — the case [`FEED_MIN_PREFIX_V4`] says it cannot see. Refused
/// whole, before anything is deleted, so the previous ranges stay.
fn reject_an_overbroad_fetch(source: &str, addresses: &[String], max_v4_share: f64) -> Result<()> {
    let (v4, v6) = feed_coverage(addresses);
    if v4 > max_v4_share {
        anyhow::bail!(
            "{source}: the fetched ranges cover {:.0}% of the IPv4 address space, over the \
             limit of {:.0}% — keeping the ranges already stored, since no real source of \
             this kind covers that much",
            v4 * 100.0,
            max_v4_share * 100.0
        );
    }
    if v6 > FEED_MAX_V6_SHARE {
        anyhow::bail!(
            "{source}: the fetched ranges cover {:.0}% of the IPv6 address space, over the \
             limit of {:.0}% — keeping the ranges already stored, since no real source \
             covers that much",
            v6 * 100.0,
            FEED_MAX_V6_SHARE * 100.0
        );
    }
    Ok(())
}

/// How long a successful SSH login keeps its address un-blockable. Seven
/// days: long enough to cover a week away from the host, which is the
/// gap an operator is most likely to lock themselves out across, and
/// short enough that an address stops being special once it stops being
/// used.
pub const SSH_LOGIN_WINDOW_SECONDS: i64 = 7 * 24 * 60 * 60;

/// How long a successful SSH login is remembered at all. Past
/// [`SSH_LOGIN_WINDOW_SECONDS`] it no longer stops every block, but it
/// still stops the detectors that convict on a single request (see
/// `scanblock::spares_remembered_logins`): one request for `/.DS_Store` is
/// exactly what an operator checking their own site for a leak sends, and
/// a replay of a real host's logs found the operator convicted for it six
/// weeks after their last login. Ninety days, because an operator who has
/// not logged in for longer than that is not checking their site.
pub const SSH_LOGIN_MEMORY_SECONDS: i64 = 90 * 24 * 60 * 60;

/// The columns [`firewall_rule_from_row`] reads, in its order.
const FIREWALL_RULE_COLUMNS: &str =
    "id, address, port, action, enabled, expires_at, source, created_at, evidence";

/// One `firewall_rules` row, selected as [`FIREWALL_RULE_COLUMNS`].
fn firewall_rule_from_row(row: &rusqlite::Row) -> rusqlite::Result<FirewallRule> {
    let action: String = row.get(3)?;
    Ok(FirewallRule {
        id: row.get(0)?,
        address: row.get(1)?,
        port: row.get(2)?,
        action: FirewallAction::parse(&action).unwrap_or(FirewallAction::Block),
        enabled: row.get(4)?,
        expires_at: row.get(5)?,
        source: row
            .get::<_, Option<String>>(6)?
            .map(|stored| RuleSource::from_stored(&stored)),
        created_at: row.get(7)?,
        evidence: row.get(8)?,
    })
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// The database handle. Wraps a single SQLite connection.
pub struct Db {
    conn: Connection,
}

/// How long to wait for another process to let go of the database before
/// giving up.
///
/// SQLite's default is zero: a second writer does not wait, it fails
/// immediately with `SQLITE_BUSY` ("database is locked"). More than one
/// process wants this file in ordinary use — the TUI, `stop-bots tick`
/// from cron every minute, and a `batch` or any other command run by hand
/// while either is going — and every one of those collisions is short,
/// because each holder takes the lock for the length of one transaction.
///
/// Five seconds is chosen to be far longer than any transaction this
/// project runs (the slowest is a feed's worth of ranges in one
/// transaction) and short enough that a genuine deadlock still surfaces as
/// an error rather than a hang.
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// `create_dir_all`, except that every directory it creates is 0700.
///
/// `pub` because `main.rs` creates the default database's directory itself,
/// before opening it, to decide whether to fall back to a per-user path —
/// and whichever call gets there first decides the mode. A directory that
/// already exists is left exactly as it is: it belongs to whoever made it.
pub fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// Creates the database file 0600 if it does not exist yet; if it does,
/// tightens it and its SQLite companions to 0600 when anyone but the owner
/// can read them and they belong to this user.
///
/// Created here rather than left to SQLite, because SQLite creates it with
/// the umask's idea of a mode. An empty file is a valid empty database.
///
/// Existing files are tightened because the installs this was written for
/// already have a 0644 database. Only this user's own, though: root opening
/// someone else's database with `--db` has no business changing who else
/// may read it — nor one that a release with the web console gave to that
/// console's own user.
///
/// Every change goes through a descriptor opened with `O_NOFOLLOW`, never
/// by path: under a [`guard::Guard`] the names in this directory are
/// another user's to choose, and `chmod` by path follows a link. One that
/// root creates there is given to that user, the directory's owner, or
/// that user could not open its own database.
fn make_private(path: &Path, guard: Option<guard::Guard>) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(file) => {
            if let Some(guard) = guard {
                std::os::unix::fs::fchown(&file, Some(guard.uid), Some(guard.gid))?;
            }
            return Ok(());
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
    }
    // SAFETY: no preconditions; reads the process's own credentials.
    let euid = unsafe { libc::geteuid() };
    for file in guard::with_companions(path) {
        // A link, or anything this cannot open, is not this user's to
        // tighten; the guard has already refused one where it matters.
        let Ok(Some(file)) = guard::open_nofollow(&file) else {
            continue;
        };
        let meta = file.metadata()?;
        if meta.is_file() && meta.nlink() == 1 && meta.uid() == euid && meta.mode() & 0o077 != 0 {
            guard::fchmod(&file, 0o600)?;
        }
    }
    Ok(())
}

/// How large the write-ahead log may stay once a checkpoint has emptied
/// it. SQLite reuses the file rather than shrinking it, so without a limit
/// one large transaction (a feed's worth of ranges) leaves a `-wal` that
/// size on disk for good.
const WAL_SIZE_LIMIT: i64 = 16 * 1024 * 1024;

/// Switches the database to write-ahead logging.
///
/// In the default rollback mode a writer locks out every reader for the
/// length of its transaction, and the TUI, `stop-bots tick` and a
/// `batch` all read and write this file. With WAL, readers never wait for the
/// writer and the writer never waits for readers; only two writers still
/// take turns, which `busy_timeout` covers.
///
/// WAL is a property of the file, so once one process has set it every
/// later open finds it already on, older binaries included (SQLite has
/// read WAL databases since 3.7). SQLite gives the `-wal` and `-shm` files
/// the main file's mode and owner, so [`make_private`]'s 0600 covers them.
///
/// Best effort, and deliberately so: a filesystem without shared-memory
/// support refuses WAL and SQLite stays in rollback mode, which is how
/// every release before this one ran. Changing the mode also needs a
/// moment with no other connection open; if an older binary is holding
/// the file, the next open tries again.
fn use_write_ahead_log(conn: &Connection) {
    let _ = conn.query_row("PRAGMA journal_mode = WAL", [], |row| {
        row.get::<_, String>(0)
    });
    let _ = conn.query_row(
        &format!("PRAGMA journal_size_limit = {WAL_SIZE_LIMIT}"),
        [],
        |row| row.get::<_, i64>(0),
    );
}

/// `err`, with the next step when the database is someone else's.
///
/// The usual way to get here: a root run made the database root's, 0600
/// in a 0700 directory, and then someone ran `stop-bots` without sudo. "failed to secure database: Permission denied" is true
/// and does not say that. SQLite's own "unable to open database file"
/// says even less, so a denied open is also recognised by trying the
/// file directly.
fn not_yours(path: &Path, err: anyhow::Error, root: bool) -> anyhow::Error {
    let denied = crate::hint::has_io_kind(&err, std::io::ErrorKind::PermissionDenied)
        || std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .is_err_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied);
    if root || !denied {
        return err;
    }
    crate::hint::with(
        err,
        &format!(
            "{} belongs to another user — root, if stop-bots was set up with sudo. \
             Run it with sudo, or pass `--db <path>` to use a database of your own.",
            path.display()
        ),
    )
}

/// Where the host's database lives: what `stop-bots install cron` points
/// `tick` at, and what every root run without `--db` opens.
pub const SYSTEM_PATH: &str = "/var/lib/stop-bots/db.sqlite3";

/// The one line both front-ends show when the database in use is not
/// [`SYSTEM_PATH`], or `None` when it is (or when it is in memory).
///
/// It exists for the fallback. Without `--db`, a user who cannot create
/// `/var/lib/stop-bots` gets a database under `~/.local/share` instead,
/// and the note saying so went to stderr just before the TUI's alternate
/// screen hid it. Everything set from then on went to a database the
/// service and the root crontab never read, with nothing on screen to
/// say so. `defaulted` is whether the path was chosen for the user (no
/// `--db`, no `STOP_BOTS_DB`), which is what tells the fallback apart from
/// a database someone asked for.
pub fn location_notice(path: Option<&Path>, defaulted: bool) -> Option<String> {
    let path = path?;
    if path == Path::new(SYSTEM_PATH) {
        return None;
    }
    Some(if defaulted {
        format!(
            "Not root: settings go to your user database, not the system one — {}",
            path.display()
        )
    } else {
        // What it means before where it is: the header cuts this at the
        // terminal's width, and a long path first left only the path.
        format!(
            "Not the system database ({SYSTEM_PATH}) — {}",
            path.display()
        )
    })
}

/// `settings` key for [`Db::get_humans_only`].
pub const HUMANS_ONLY_KEY: &str = keys::HUMANS_ONLY;

impl Db {
    /// Opens (creating if necessary) the database at `path`, creating parent
    /// directories as needed, and brings its schema up to date — copying
    /// it first if it is older, and refusing it if it is newer (see
    /// [`schema`]).
    ///
    /// Sets [`BUSY_TIMEOUT`], which SQLite does not do for you.
    ///
    /// **Private by default.** This file holds everything the host has
    /// learned about who attacks it, and it used to be created by SQLite
    /// with the process's umask — 0644 in a 0755 directory. So a directory this call creates is
    /// 0700 ([`create_private_dir_all`]), and the file is created 0600
    /// before SQLite opens it ([`make_private`]). SQLite gives its `-wal`,
    /// `-shm` and `-journal` files the main file's mode, so those follow.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                create_private_dir_all(parent)
                    .with_context(|| format!("failed to create directory: {}", parent.display()))
                    .map_err(|err| not_yours(path, err, crate::hint::is_root()))?;
            }
        }
        Self::open_guarded(path, guard::Guard::here(path))
    }

    /// [`Db::open`] once the directory exists, with `guard` saying whether
    /// this is root in another user's directory (see [`guard`]). Separate
    /// so a test can take that path without being root.
    fn open_guarded(path: &Path, guard: Option<guard::Guard>) -> Result<Self> {
        let resolved;
        let (path, flags) = match guard {
            Some(guard) => {
                guard.check(path)?;
                resolved = guard.resolve(path)?;
                (
                    resolved.as_path(),
                    rusqlite::OpenFlags::default() | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
                )
            }
            None => (path, rusqlite::OpenFlags::default()),
        };
        make_private(path, guard)
            .with_context(|| format!("failed to secure database: {}", path.display()))
            .map_err(|err| not_yours(path, err, crate::hint::is_root()))?;
        let conn = Connection::open_with_flags(path, flags)
            .with_context(|| format!("failed to open database: {}", path.display()))
            .map_err(|err| not_yours(path, err, crate::hint::is_root()))?;
        // Root in another user's directory (one a release with the web
        // console gave to its user): the file, its schema included, is that
        // user's to write, so nothing in it may run here.
        if guard.is_some() {
            guard::harden(&conn, path)?;
        }
        conn.busy_timeout(BUSY_TIMEOUT)
            .context("failed to set the database busy timeout")?;
        use_write_ahead_log(&conn);
        schema::migrate(&conn, Some(path))?;
        Ok(Db { conn })
    }

    /// Where this database lives on disk, or `None` for an in-memory one.
    ///
    /// Asked of the connection rather than remembered from `open`, so it
    /// is right for every way a `Db` can come into existence and needs no
    /// caller to carry the path alongside the handle.
    pub fn path(&self) -> Option<std::path::PathBuf> {
        let file: String = self
            .conn
            .query_row(
                "SELECT file FROM pragma_database_list WHERE name = 'main'",
                [],
                |row| row.get(0),
            )
            .ok()?;
        (!file.is_empty()).then(|| std::path::PathBuf::from(file))
    }

    /// Opens an in-memory database. Intended for tests.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("failed to open in-memory database")?;
        schema::migrate(&conn, None)?;
        Ok(Db { conn })
    }

    /// Runs `f` inside a single transaction, committing on `Ok` and rolling
    /// back on `Err`.
    ///
    /// This exists for bulk writes, and the reason is durability cost, not
    /// atomicity: every ordinary `Db` method autocommits, which means one
    /// fsync per call — invisible for a single settings write, but a
    /// bot-list store is 700+ rows, and at one fsync each that turned a
    /// sub-millisecond amount of work into multiple seconds of disk waits
    /// (and made every test that seeds a bot list pay the same).
    ///
    /// Not re-entrant: SQLite has no nested `BEGIN`, so only top-level
    /// operations (a whole `botlist::store`, not the helpers it calls) may
    /// wrap themselves in this.
    pub fn batch<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        match f() {
            Ok(value) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(value)
            }
            Err(err) => {
                // Rollback failure is deliberately swallowed: the original
                // error is the one worth reporting, and an aborted
                // transaction rolls back on its own when the connection
                // drops anyway.
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    // ---- sources ----

    /// Inserts a source, or updates it in place if its `id` already exists.
    pub fn upsert_source(&self, source: &Source) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sources (id, name, url, last_fetched_at, bot_count)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                url = excluded.url,
                last_fetched_at = excluded.last_fetched_at,
                bot_count = excluded.bot_count",
            params![
                source.id,
                source.name,
                source.url,
                source.last_fetched_at,
                source.bot_count
            ],
        )?;
        Ok(())
    }

    /// Registers `source` if no source with that `id` exists yet; a no-op
    /// otherwise. Unlike [`Self::upsert_source`], this never overwrites an
    /// already-fetched source's `last_fetched_at`/`bot_count` — it's meant to
    /// make a known source selectable (and thus fetchable) in the TUI before
    /// it has ever been fetched, not to refresh one that has.
    pub fn register_source(&self, source: &Source) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO sources (id, name, url, last_fetched_at, bot_count)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                source.id,
                source.name,
                source.url,
                source.last_fetched_at,
                source.bot_count
            ],
        )?;
        Ok(())
    }

    /// Records that `id` was just fetched, with `bot_count` bots found.
    pub fn touch_source(&self, id: &str, bot_count: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE sources SET last_fetched_at = ?1, bot_count = ?2 WHERE id = ?3",
            params![now(), bot_count, id],
        )?;
        Ok(())
    }

    pub fn list_sources(&self) -> Result<Vec<Source>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, name, url, last_fetched_at, bot_count FROM sources ORDER BY id")?;
        let rows = stmt.query_map([], |row| {
            Ok(Source {
                id: row.get(0)?,
                name: row.get(1)?,
                url: row.get(2)?,
                last_fetched_at: row.get(3)?,
                bot_count: row.get(4)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list sources")
    }

    // ---- bots ----

    /// Records one source's contribution for a bot (`bot.slug`,
    /// `bot.source_id`), then recomputes that slug's merged row in `bots`
    /// from every source's current contribution to it — see
    /// [`Self::recompute_merged_bot`]. The user's manual `status` override
    /// is untouched either way, same guarantee this always had.
    pub fn upsert_bot(&self, bot: &NewBot) -> Result<()> {
        self.conn.execute(
            "INSERT INTO bot_source_entries (slug, source_id, name, is_ai, is_search_engine, is_scanner, user_agent_pattern)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(slug, source_id) DO UPDATE SET
                name = excluded.name,
                is_ai = excluded.is_ai,
                is_search_engine = excluded.is_search_engine,
                is_scanner = excluded.is_scanner,
                user_agent_pattern = excluded.user_agent_pattern",
            params![
                bot.slug,
                bot.source_id,
                bot.name,
                bot.is_ai,
                bot.is_search_engine,
                bot.is_scanner,
                bot.user_agent_pattern,
            ],
        )?;
        self.recompute_merged_bot(&bot.slug)
    }

    /// Deletes every `bot_source_entries` row for `source_id` (called
    /// before a re-fetch re-inserts its current list, so a bot this fetch
    /// no longer includes stops being attributed to it too, rather than
    /// accumulating stale contributions forever), returning the distinct
    /// slugs that were affected. The caller is responsible for calling
    /// [`Self::recompute_merged_bot`] on any of these not present in the
    /// new batch — a slug this source just dropped might still have other
    /// sources' entries to fall back to.
    pub fn clear_source_bot_entries(&self, source_id: &str) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT slug FROM bot_source_entries WHERE source_id = ?1")?;
        let slugs = stmt
            .query_map(params![source_id], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list a source's contributed slugs")?;
        self.conn.execute(
            "DELETE FROM bot_source_entries WHERE source_id = ?1",
            params![source_id],
        )?;
        Ok(slugs)
    }

    /// How many distinct bots `source_id` currently contributes to the
    /// merged list — the accurate, post-collapse count, unlike a source's
    /// own raw pre-dedup parsed length (which is what `sources.bot_count`
    /// used to be set from, and could overstate reality once a source had
    /// internal duplicates or another source reclaimed an overlapping
    /// slug).
    pub fn count_bot_source_entries(&self, source_id: &str) -> Result<i64> {
        self.conn
            .query_row(
                "SELECT COUNT(*) FROM bot_source_entries WHERE source_id = ?1",
                params![source_id],
                |row| row.get(0),
            )
            .context("failed to count a source's contributed bots")
    }

    /// The display names of every source currently contributing an entry
    /// for `slug`, alphabetically.
    ///
    /// The merged `bots` row carries a single `source_id`, which is
    /// whichever source wrote it last — useful for nothing, and actively
    /// misleading in a detail view, since "three lists carry this bot" and
    /// "one does" are different amounts of evidence. This asks
    /// `bot_source_entries`, which is where the merge cascade actually
    /// keeps that. A source row that has since been deleted falls back to
    /// its id rather than dropping the entry, so the count stays honest.
    pub fn bot_source_names_for_slug(&self, slug: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT COALESCE(sources.name, bot_source_entries.source_id)
             FROM bot_source_entries
             LEFT JOIN sources ON sources.id = bot_source_entries.source_id
             WHERE bot_source_entries.slug = ?1
             ORDER BY 1",
        )?;
        let rows = stmt.query_map(params![slug], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list a bot's contributing sources")
    }

    /// Recomputes `slug`'s merged row in `bots` from every remaining
    /// `bot_source_entries` row for it: `is_ai`/`is_search_engine`/
    /// `is_scanner` are true if *any* contributing source says so;
    /// `user_agent_pattern` is every distinct contributed pattern joined
    /// with `|` (the same "multiple accepted patterns" shape a single
    /// source's own list can already produce); `name` is the longest
    /// contributed name (ties broken by whichever sorts later
    /// alphabetically) — usually the most descriptive/properly-cased
    /// variant, and deterministic regardless of fetch order. A no-op if
    /// `slug` has zero entries: if it never had any, there's nothing to
    /// create; if it just dropped to zero (its last contributing source
    /// stopped reporting it), the existing `bots` row — and any manual
    /// `status` override or site override pointing at its id — is
    /// deliberately left exactly as it was rather than zeroed out or
    /// deleted, the same "never silently destroy state" bias the rest of
    /// this schema already follows.
    pub fn recompute_merged_bot(&self, slug: &str) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "SELECT source_id, name, is_ai, is_search_engine, is_scanner, user_agent_pattern
             FROM bot_source_entries WHERE slug = ?1 ORDER BY source_id",
        )?;
        let entries: Vec<BotSourceEntry> = stmt
            .query_map(params![slug], |row| {
                Ok(BotSourceEntry {
                    source_id: row.get(0)?,
                    name: row.get(1)?,
                    is_ai: row.get(2)?,
                    is_search_engine: row.get(3)?,
                    is_scanner: row.get(4)?,
                    user_agent_pattern: row.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to load a bot's source entries")?;

        let Some(first) = entries.first() else {
            return Ok(());
        };

        let is_ai = entries.iter().any(|e| e.is_ai);
        let is_search_engine = entries.iter().any(|e| e.is_search_engine);
        let is_scanner = entries.iter().any(|e| e.is_scanner);

        let mut patterns: Vec<&str> = Vec::new();
        for entry in &entries {
            if !patterns.contains(&entry.user_agent_pattern.as_str()) {
                patterns.push(&entry.user_agent_pattern);
            }
        }
        let user_agent_pattern = patterns.join("|");

        let mut name = first.name.clone();
        for entry in &entries[1..] {
            if entry.name.len() > name.len()
                || (entry.name.len() == name.len() && entry.name > name)
            {
                name = entry.name.clone();
            }
        }

        // Purely informational (see `Bot`'s doc comment) — the
        // alphabetically last contributing source id, an arbitrary but
        // deterministic pick.
        let source_id = &entries.last().expect("checked non-empty above").source_id;

        self.conn.execute(
            "INSERT INTO bots (slug, name, is_ai, is_search_engine, is_scanner, user_agent_pattern, status, source_id, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'default', ?7, ?8)
             ON CONFLICT(slug) DO UPDATE SET
                name = excluded.name,
                is_ai = excluded.is_ai,
                is_search_engine = excluded.is_search_engine,
                is_scanner = excluded.is_scanner,
                user_agent_pattern = excluded.user_agent_pattern,
                source_id = excluded.source_id,
                updated_at = excluded.updated_at",
            params![
                slug,
                name,
                is_ai,
                is_search_engine,
                is_scanner,
                user_agent_pattern,
                source_id,
                now()
            ],
        )?;
        Ok(())
    }

    /// Sets a manual status override for the bot identified by `slug`.
    pub fn set_bot_status(&self, slug: &str, status: BotStatus) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE bots SET status = ?1 WHERE slug = ?2",
            params![status.as_str(), slug],
        )?;
        if changed == 0 {
            anyhow::bail!("no bot with slug: {slug}");
        }
        Ok(())
    }

    pub fn list_bots(&self) -> Result<Vec<Bot>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, slug, name, is_ai, is_search_engine, is_scanner, user_agent_pattern, status, source_id, updated_at
             FROM bots ORDER BY slug",
        )?;
        let rows = stmt.query_map([], Self::row_to_bot)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list bots")
    }

    fn row_to_bot(row: &rusqlite::Row) -> rusqlite::Result<Bot> {
        let status: String = row.get(7)?;
        Ok(Bot {
            id: row.get(0)?,
            slug: row.get(1)?,
            name: row.get(2)?,
            is_ai: row.get(3)?,
            is_search_engine: row.get(4)?,
            is_scanner: row.get(5)?,
            user_agent_pattern: row.get(6)?,
            status: BotStatus::from_str(&status),
            source_id: row.get(8)?,
            updated_at: row.get(9)?,
        })
    }

    // ---- settings ----

    /// The category's policy **in effect**, which is not always the one
    /// stored: "humans only" forces all three to `Blocked`.
    ///
    /// Forced here rather than at each reader, because there are sixteen
    /// readers — the NGINX render, the per-site detail, both dashboards,
    /// `uadetail`'s verdicts and the `BLOCKLIST` tag on Firewall
    /// — and a mode that only some of them honoured would show one answer
    /// and enforce another. The stored value is left alone, so turning the
    /// switch off restores whatever the operator had chosen; the UIs grey
    /// the toggles out rather than writing over them.
    pub fn get_category_default(&self, category: Category) -> Result<Policy> {
        if self.get_humans_only()? {
            return Ok(Policy::Blocked);
        }
        self.get_stored_category_default(category)
    }

    /// The stored policy, ignoring any mode that overrides it. For the
    /// UIs, which need to show what is configured, and for round-tripping
    /// a setting the operator will get back when the mode goes off.
    pub fn get_stored_category_default(&self, category: Category) -> Result<Policy> {
        let value: String = self.conn.query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![category.settings_key()],
            |row| row.get(0),
        )?;
        Policy::from_str(&value)
    }

    /// Whether this host serves humans and nothing else.
    ///
    /// Off by default, and deliberately a single switch rather than a
    /// preset that writes three settings: a preset cannot be turned off
    /// again, because nothing remembers what the settings were before.
    pub fn get_humans_only(&self) -> Result<bool> {
        self.get_bool_setting(HUMANS_ONLY_KEY, false)
    }

    pub fn set_humans_only(&self, on: bool) -> Result<()> {
        self.set_bool_setting(HUMANS_ONLY_KEY, on)
    }

    /// Which TUI to open: the operator's choice once they have made one
    /// (`v` in the TUI, or `set-ui-mode`), and until then Simple on a
    /// database created from [`SIMPLE_UI_INTRODUCED_IN`] on and Advanced on
    /// an older one. An unrecognised stored value reads as Advanced, which
    /// hides nothing.
    pub fn get_ui_mode(&self) -> Result<UiMode> {
        Ok(match self.get_raw_setting(keys::UI_MODE)?.as_deref() {
            Some("simple") => UiMode::Simple,
            Some(_) => UiMode::Advanced,
            None if self.defaults_generation()? >= SIMPLE_UI_INTRODUCED_IN => UiMode::Simple,
            None => UiMode::Advanced,
        })
    }

    pub fn set_ui_mode(&self, mode: UiMode) -> Result<()> {
        self.set_raw_setting(keys::UI_MODE, mode.as_str())
    }

    /// Whether the old-browser list ([`crate::botlist::old_browsers`]) is
    /// blocked, on every site.
    ///
    /// Off by default, on new and existing hosts alike: some of those
    /// strings are still a person somewhere, and a new way to turn
    /// visitors away arrives off. Humans-only does not turn it on, because
    /// it blocks bots and these may not be.
    pub fn get_block_old_browsers(&self) -> Result<bool> {
        self.get_bool_setting(keys::BLOCK_OLD_BROWSERS, false)
    }

    pub fn set_block_old_browsers(&self, on: bool) -> Result<()> {
        self.set_bool_setting(keys::BLOCK_OLD_BROWSERS, on)
    }

    /// Whether the HTTP-library list ([`crate::botlist::http_libraries`])
    /// is blocked, on every site.
    ///
    /// Off by default, on new and existing hosts alike: a host with an API
    /// is called by these, and a new way to turn requests away arrives
    /// off. Humans-only turns it on regardless (see
    /// [`Self::compute_blocked_patterns`]): none of these is a person.
    pub fn get_block_http_libraries(&self) -> Result<bool> {
        self.get_bool_setting(keys::BLOCK_HTTP_LIBRARIES, false)
    }

    pub fn set_block_http_libraries(&self, on: bool) -> Result<()> {
        self.set_bool_setting(keys::BLOCK_HTTP_LIBRARIES, on)
    }

    pub fn set_category_default(&self, category: Category, policy: Policy) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![category.settings_key(), policy.as_str()],
        )?;
        Ok(())
    }

    pub fn get_geo_mode(&self) -> Result<GeoMode> {
        let value: String = self.conn.query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![keys::GEO_MODE],
            |row| row.get(0),
        )?;
        Ok(GeoMode::from_str(&value))
    }

    pub fn set_geo_mode(&self, mode: GeoMode) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![keys::GEO_MODE, mode.as_str()],
        )?;
        Ok(())
    }

    /// How a matched request is turned away in generated NGINX configs.
    /// Unlike [`Self::get_geo_mode`], this reads through `Option` rather
    /// than requiring a row: the key is not seeded by `CREATE TABLE`, so a
    /// database written before this setting existed simply has no row and
    /// gets [`BlockResponse::default`] (403 — exactly what those older
    /// configs were already generating).
    pub fn get_block_response(&self) -> Result<BlockResponse> {
        let value: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![keys::BLOCK_RESPONSE],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value.map_or_else(BlockResponse::default, |v| BlockResponse::from_stored(&v)))
    }

    // ---- generic settings accessors ----
    //
    // The `settings` table is already this project's catch-all key/value
    // store (category defaults, geo mode, cron bookkeeping — see the
    // internal-cron comment below). Automatic-detection toggles and their
    // TTLs use it too rather than growing a column per knob: they're all
    // scalar, host-wide, and independently defaulted, which is exactly what
    // a key/value table is for. Every one of them reads through `Option`
    // and falls back to a caller-supplied default, so a database written
    // before a given setting existed keeps behaving the way it did.

    /// The kept scheduled-job outcomes, as `crate::activity` stored them.
    pub fn get_activity_log(&self) -> Result<Option<String>> {
        self.get_raw_setting(keys::ACTIVITY_LOG)
    }

    /// Replaces them. `crate::activity::note` is the one writer.
    pub fn set_activity_log(&self, events: &str) -> Result<()> {
        self.set_raw_setting(keys::ACTIVITY_LOG, events)
    }

    fn get_raw_setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?)
    }

    fn set_raw_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// A boolean setting, stored as the literal text `"true"`/`"false"`.
    /// Anything else — including a value from a future version this build
    /// doesn't understand — reads as `default` rather than erroring, the
    /// same never-fail-a-read-over-a-stored-enum convention the enums here
    /// already use.
    pub fn get_bool_setting(&self, key: &str, default: bool) -> Result<bool> {
        Ok(self.get_bool_setting_if_set(key)?.unwrap_or(default))
    }

    /// The same, but `None` rather than a default when nothing usable is
    /// stored: for a caller whose default depends on more than the key,
    /// or that needs to know whether anyone has chosen at all.
    pub fn get_bool_setting_if_set(&self, key: &str) -> Result<Option<bool>> {
        Ok(match self.get_raw_setting(key)?.as_deref() {
            Some("true") => Some(true),
            Some("false") => Some(false),
            _ => None,
        })
    }

    /// The defaults generation this database was created at (see
    /// [`schema::DEFAULTS_GENERATION`]): what decides whether something
    /// added in a later release starts on or off here.
    ///
    /// A database from before 0.1 has no row. It reads as generation 1,
    /// which is everything that existed then, so none of it changes.
    pub fn defaults_generation(&self) -> Result<u32> {
        Ok(self
            .get_raw_setting(keys::DEFAULTS_GENERATION)?
            .and_then(|v| v.parse().ok())
            .unwrap_or(1))
    }

    pub fn set_bool_setting(&self, key: &str, value: bool) -> Result<()> {
        self.set_raw_setting(key, if value { "true" } else { "false" })
    }

    /// An integer setting. An unparseable or negative stored value reads as
    /// `default`: every integer setting here is a count of days or requests
    /// where a negative would be meaningless, and silently clamping beats
    /// failing a whole detection pass over one corrupt row.
    pub fn get_int_setting(&self, key: &str, default: i64) -> Result<i64> {
        Ok(self
            .get_raw_setting(key)?
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|v| *v >= 0)
            .unwrap_or(default))
    }

    pub fn set_int_setting(&self, key: &str, value: i64) -> Result<()> {
        self.set_raw_setting(key, &value.to_string())
    }

    /// A free-text setting, `None` when never set.
    pub fn get_text_setting(&self, key: &str) -> Result<Option<String>> {
        self.get_raw_setting(key)
    }

    pub fn set_text_setting(&self, key: &str, value: &str) -> Result<()> {
        self.set_raw_setting(key, value)
    }

    /// Removes a setting, so that it reads as never set.
    pub fn delete_setting(&self, key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM settings WHERE key = ?1", params![key])
            .with_context(|| format!("failed to delete the setting `{key}`"))?;
        Ok(())
    }

    // ---- per-site path exemptions ----

    /// Request-path prefixes exempt from `site_id`'s bot block, sorted for
    /// deterministic generated output — an unstable order would make the
    /// rendered block differ run to run and every site read as `STALE`
    /// forever.
    pub fn site_path_exemptions(&self, site_id: i64) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path FROM site_path_exemptions WHERE site_id = ?1 ORDER BY path")?;
        let rows = stmt.query_map(params![site_id], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list site path exemptions")
    }

    /// Exempts `path` on `site_id`, after [`validate_exempt_path`], and
    /// returns it as stored (trimmed).
    pub fn add_site_path_exemption(&self, site_id: i64, path: &str) -> Result<String> {
        let path = validate_exempt_path(path)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO site_path_exemptions (site_id, path) VALUES (?1, ?2)",
            params![site_id, path],
        )?;
        Ok(path)
    }

    pub fn remove_site_path_exemption(&self, site_id: i64, path: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM site_path_exemptions WHERE site_id = ?1 AND path = ?2",
            params![site_id, path],
        )?;
        Ok(())
    }

    /// `site_id`'s agent exemptions, sorted by user agent and then path:
    /// the generated block groups them by user agent, and an unstable
    /// order would make it differ run to run.
    pub fn site_agent_exemptions(&self, site_id: i64) -> Result<Vec<AgentExemption>> {
        let mut stmt = self.conn.prepare(
            "SELECT path, user_agent FROM site_agent_exemptions WHERE site_id = ?1 \
             ORDER BY user_agent, path",
        )?;
        let rows = stmt.query_map(params![site_id], |row| {
            Ok(AgentExemption {
                path: row.get(0)?,
                user_agent: row.get(1)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list site agent exemptions")
    }

    /// Exempts `path` on `site_id` for clients whose user agent contains
    /// `user_agent`. Returns the user agent as stored (trimmed), after
    /// [`validate_exemption_user_agent`]; the path goes through
    /// [`validate_exempt_path`], as for [`Db::add_site_path_exemption`].
    pub fn add_site_agent_exemption(
        &self,
        site_id: i64,
        path: &str,
        user_agent: &str,
    ) -> Result<String> {
        let path = validate_exempt_path(path)?;
        let user_agent = validate_exemption_user_agent(user_agent)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO site_agent_exemptions (site_id, path, user_agent) \
             VALUES (?1, ?2, ?3)",
            params![site_id, path, user_agent],
        )?;
        Ok(user_agent)
    }

    /// Removes one agent exemption. Returns whether anything was removed.
    pub fn remove_site_agent_exemption(
        &self,
        site_id: i64,
        path: &str,
        user_agent: &str,
    ) -> Result<bool> {
        let removed = self.conn.execute(
            "DELETE FROM site_agent_exemptions WHERE site_id = ?1 AND path = ?2 AND user_agent = ?3",
            params![site_id, path, user_agent.trim()],
        )?;
        Ok(removed > 0)
    }

    /// Every request-shape rule switched on for `site_id`, sorted so the
    /// generated block is byte-stable run to run (an unstable order would
    /// make every site read `STALE` forever).
    pub fn site_request_rules(&self, site_id: i64) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT rule FROM site_request_rules WHERE site_id = ?1 ORDER BY rule")?;
        let rows = stmt.query_map(params![site_id], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list site request rules")
    }

    pub fn set_site_request_rule(&self, site_id: i64, rule: &str, enabled: bool) -> Result<()> {
        if enabled {
            self.conn.execute(
                "INSERT OR IGNORE INTO site_request_rules (site_id, rule) VALUES (?1, ?2)",
                params![site_id, rule],
            )?;
        } else {
            self.conn.execute(
                "DELETE FROM site_request_rules WHERE site_id = ?1 AND rule = ?2",
                params![site_id, rule],
            )?;
        }
        Ok(())
    }

    /// Whether the internal cron re-applies site configs (and reloads
    /// NGINX) on its own when they fall behind the database — see
    /// `cron::apply_nginx`.
    ///
    /// **Off by default, and it has to be.** Every other default in this
    /// project decides what gets *written*; this one decides whether a
    /// machine reloads a live web server with nobody watching. Turning it
    /// on by default would change that on every existing install the
    /// moment it upgraded, which is not a decision an upgrade gets to
    /// make on an admin's behalf.
    ///
    /// Only the NGINX half: the firewall's scheduled apply is its own
    /// switch, [`Self::get_auto_apply_firewall`]. The cron renders the
    /// firewall script on a schedule either way and applies it only when
    /// that switch is on, and then only when the anti-lockout guard
    /// passes — an SSH log that cannot be read refuses the apply rather
    /// than waving it through. NGINX has a real pre-check in `nginx -t`
    /// and a bounded failure mode; the firewall has neither, unattended.
    pub fn get_auto_apply(&self) -> Result<bool> {
        self.get_bool_setting(keys::AUTO_APPLY, false)
    }

    pub fn set_auto_apply(&self, auto: bool) -> Result<()> {
        self.set_bool_setting(keys::AUTO_APPLY, auto)
    }

    /// Whether the internal cron *applies* the firewall script it renders,
    /// rather than only writing it — see `cron::render_firewall`.
    ///
    /// A separate switch from [`Self::get_auto_apply`], not a second
    /// meaning for it, because the two carry different risks and deserve
    /// separate decisions. A bad NGINX config is caught by `nginx -t` and
    /// costs a failed reload; a bad firewall ruleset locks you out of the
    /// host, and no amount of care here can undo that remotely.
    ///
    /// **Unattended, the anti-lockout guard refuses when it cannot run.**
    /// An SSH log that cannot be read (`Guard::LogUnreadable`) still lets
    /// the script be *written* — inert until someone runs it — but refuses
    /// the *apply* on every path, the TUI's button included; only an
    /// explicit `--force` gets past. The cron reads the SSH log through
    /// `logscan`, which falls back to `journalctl` and can legitimately
    /// come back with nothing, and "the check could not run" is not "the
    /// check passed" when nobody is watching. So this path applies only
    /// when the guard actually ran and found nothing.
    pub fn get_auto_apply_firewall(&self) -> Result<bool> {
        self.get_bool_setting(keys::AUTO_APPLY_FIREWALL, false)
    }

    pub fn set_auto_apply_firewall(&self, auto: bool) -> Result<()> {
        self.set_bool_setting(keys::AUTO_APPLY_FIREWALL, auto)
    }

    /// Whether a cloud-provider feed leaves port 80 open for Let's Encrypt.
    /// On unless someone chose otherwise: closed, every certificate this
    /// host renews over HTTP stops renewing.
    pub fn get_cloud_port_80_open(&self) -> Result<bool> {
        self.get_bool_setting(keys::CLOUD_PORT_80_OPEN, true)
    }

    pub fn set_cloud_port_80_open(&self, open: bool) -> Result<()> {
        self.set_bool_setting(keys::CLOUD_PORT_80_OPEN, open)
    }

    /// Whether every firewall apply is checked against the addresses that
    /// log in over SSH (see `firewall::check_lockout`). On unless someone
    /// said they never log in over SSH.
    pub fn get_ssh_lockout_check(&self) -> Result<bool> {
        self.get_bool_setting(keys::SSH_LOCKOUT_CHECK, true)
    }

    pub fn set_ssh_lockout_check(&self, on: bool) -> Result<()> {
        self.set_bool_setting(keys::SSH_LOCKOUT_CHECK, on)
    }

    pub fn get_serve_robots_txt(&self) -> Result<bool> {
        self.get_bool_setting(keys::SERVE_ROBOTS_TXT, false)
    }

    pub fn set_serve_robots_txt(&self, serve: bool) -> Result<()> {
        self.set_bool_setting(keys::SERVE_ROBOTS_TXT, serve)
    }

    /// Whether generated site configs carry a `limit_req`. Off by
    /// default: a rate limit tuned for the wrong site turns away real
    /// visitors, and unlike a bot-pattern block there's no user agent to
    /// inspect afterwards to work out who was caught.
    pub fn get_rate_limit_enabled(&self) -> Result<bool> {
        self.get_bool_setting(keys::RATE_LIMIT_ENABLED, false)
    }

    pub fn set_rate_limit_enabled(&self, enabled: bool) -> Result<()> {
        self.set_bool_setting(keys::RATE_LIMIT_ENABLED, enabled)
    }

    /// Sustained requests per second per client address. 10/s is
    /// deliberately generous: a browser opening one page can easily fire a
    /// dozen requests for assets, so anything tighter would need
    /// `location`-level exemptions to be usable at all.
    pub fn get_rate_limit_rps(&self) -> Result<i64> {
        Ok(self.get_int_setting(keys::RATE_LIMIT_RPS, 10)?.max(1))
    }

    pub fn set_rate_limit_rps(&self, rps: i64) -> Result<()> {
        self.set_int_setting(keys::RATE_LIMIT_RPS, rps.max(1))
    }

    /// How many requests may exceed the rate before any are refused. 20 —
    /// twice the default rate — absorbs the burst of a single page load
    /// without letting a sustained flood through.
    pub fn get_rate_limit_burst(&self) -> Result<i64> {
        Ok(self.get_int_setting(keys::RATE_LIMIT_BURST, 20)?.max(0))
    }

    pub fn set_rate_limit_burst(&self, burst: i64) -> Result<()> {
        self.set_int_setting(keys::RATE_LIMIT_BURST, burst.max(0))
    }

    /// Shared-memory size for the rate-limit zone, in megabytes. 10MB
    /// tracks on the order of 160k distinct client addresses with
    /// `$binary_remote_addr`; NGINX starts evicting (and logging) beyond
    /// that rather than failing.
    pub fn get_rate_limit_zone_mb(&self) -> Result<i64> {
        Ok(self.get_int_setting(keys::RATE_LIMIT_ZONE_MB, 10)?.max(1))
    }

    pub fn set_block_response(&self, response: BlockResponse) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![keys::BLOCK_RESPONSE, response.stored()],
        )?;
        Ok(())
    }

    // ---- internal cron (`crate::cron`) ----
    //
    // Reuses the existing `settings` key/value table rather than a new one:
    // a schema migration isn't worth it just to persist "when did each
    // background job last run". Two keys per job, `cron_last_run:{id}` (a Unix
    // timestamp, as text) and `cron_last_summary:{id}` (a short
    // human-readable outcome), so both the Dashboard's "Scheduled tasks"
    // panel and `crate::cron::due_jobs` can read a job's state without
    // needing its own row shape.

    /// When `job_id` last ran, or `None` if it never has (on a fresh
    /// database, or a database from before this feature existed) — treated
    /// by [`crate::cron::due_jobs`] as "due immediately", the same
    /// never-fetched-yet-so-do-it-now convention `ipranges` sources already
    /// use for staleness.
    pub fn get_cron_last_run(&self, job_id: &str) -> Result<Option<i64>> {
        let value: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![keys::cron_last_run(job_id)],
                |row| row.get(0),
            )
            .optional()?;
        value
            .map(|v| v.parse::<i64>().context("corrupt cron_last_run value"))
            .transpose()
    }

    /// Records that `job_id` just ran at `ran_at` (Unix seconds) with a
    /// short `summary` of what happened — both are always set together so
    /// a caller reading the Dashboard's job list never sees a fresh
    /// timestamp next to a stale summary from a previous run, or vice versa.
    pub fn set_cron_last_run(&self, job_id: &str, ran_at: i64, summary: &str) -> Result<()> {
        // One statement, and therefore one transaction and one fsync, for
        // both keys — which also makes the "a caller never sees a fresh
        // timestamp next to a stale summary" promise in the doc comment
        // actually atomic instead of merely usually true.
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2), (?3, ?4)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![
                keys::cron_last_run(job_id),
                ran_at.to_string(),
                keys::cron_last_summary(job_id),
                summary
            ],
        )?;
        Ok(())
    }

    /// `job_id`'s last recorded outcome, or `None` if it's never run.
    pub fn get_cron_last_summary(&self, job_id: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![keys::cron_last_summary(job_id)],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// The rule-set signature (see `firewall::rules_signature`) as of the
    /// last successful firewall render (`App::start_firewall_render`/
    /// `render_firewall_for_cron`), or `None` if it's never rendered —
    /// compared against what `firewall::all_rules` would produce right now
    /// to tell the Dashboard's Summary panel whether the on-disk script is
    /// stale. Reuses the `settings` table under one fixed key: there's only
    /// ever one "current" render to track regardless of which
    /// backend/output path last produced it (see `rules_signature`'s doc
    /// for why that's intentional).
    pub fn get_firewall_rendered_signature(&self) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![keys::FIREWALL_RENDERED_SIGNATURE],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Records `signature` as the rule set just successfully written to
    /// disk by a firewall render.
    pub fn set_firewall_rendered_signature(&self, signature: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![keys::FIREWALL_RENDERED_SIGNATURE, signature],
        )?;
        Ok(())
    }

    /// The rule-set signature as of the last successful apply — the rules
    /// the kernel was given and the boot unit's script holds. `None` until
    /// one has been recorded, which includes every database from before
    /// this was: nothing then recorded what the kernel had.
    pub fn get_firewall_applied_signature(&self) -> Result<Option<String>> {
        self.get_text_setting(keys::FIREWALL_APPLIED_SIGNATURE)
    }

    /// Records `signature` as the rule set just applied.
    pub fn set_firewall_applied_signature(&self, signature: &str) -> Result<()> {
        self.set_text_setting(keys::FIREWALL_APPLIED_SIGNATURE, signature)
    }

    // ---- user agent stats ----

    /// Adds `counts` (user agent -> hit count from one log-parsing pass, see
    /// `accesslog::successful_user_agent_counts`) onto `user_agent_stats`.
    /// Additive, not a replacement: a user agent already on file has
    /// `hit_count` incremented by this pass's count rather than overwritten,
    /// so repeated runs over overlapping log windows (or a log that's
    /// rotated between runs) accumulate a running lifetime total instead of
    /// losing whatever a previous run already saw. `seen_at` (Unix seconds)
    /// becomes every touched row's `last_seen_at`; only user agents present
    /// in `counts` are touched.
    pub fn record_user_agent_hits(
        &self,
        counts: &HashMap<String, u64>,
        seen_at: i64,
    ) -> Result<()> {
        self.batch(|| self.upsert_user_agent_hits(counts, seen_at))
    }

    /// [`Self::record_user_agent_hits`] without its transaction, for a
    /// caller that is already inside one (see `Db::ingest`).
    ///
    /// Each user agent is stored as [`stored_user_agent`] cuts it, and the
    /// table is held to [`USER_AGENT_STATS_MAX_ROWS`] as it is written,
    /// not only by the daily maintenance: a client picks its own user
    /// agent, up to 8 KB of it, and a flood of distinct ones inside one
    /// day was otherwise stored whole and shown whole by the Firewall
    /// page.
    pub(crate) fn upsert_user_agent_hits<'a>(
        &self,
        counts: impl IntoIterator<Item = (&'a String, &'a u64)>,
        seen_at: i64,
    ) -> Result<()> {
        let mut upsert = self.conn.prepare_cached(
            "INSERT INTO user_agent_stats (user_agent, hit_count, last_seen_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(user_agent) DO UPDATE SET
                hit_count = hit_count + excluded.hit_count,
                last_seen_at = excluded.last_seen_at",
        )?;
        for (user_agent, count) in counts {
            upsert.execute(params![
                stored_user_agent(user_agent),
                *count as i64,
                seen_at
            ])?;
        }
        self.cap_user_agent_stats(USER_AGENT_STATS_MAX_ROWS)?;
        Ok(())
    }

    /// Holds `user_agent_stats` to `max_rows`, dropping the least-hit rows
    /// first and, among equally hit ones, the least recently seen.
    ///
    /// Least-hit here, where the daily prune
    /// ([`Self::prune_user_agent_stats`]) drops the least recently seen:
    /// this runs in the middle of a flood, when every row the flood adds
    /// is as recent as a row can be, so recency alone would evict the
    /// host's real visitors to make room for it. A flood's user agents are
    /// seen once each; the agents worth keeping have been seen more.
    fn cap_user_agent_stats(&self, max_rows: usize) -> Result<usize> {
        let rows: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM user_agent_stats", [], |row| {
                    row.get(0)
                })?;
        let cap = i64::try_from(max_rows).unwrap_or(i64::MAX);
        if rows <= cap {
            return Ok(0);
        }
        Ok(self.conn.execute(
            "DELETE FROM user_agent_stats WHERE user_agent IN (
                 SELECT user_agent FROM user_agent_stats
                 ORDER BY hit_count DESC, last_seen_at DESC, user_agent ASC
                 LIMIT -1 OFFSET ?1
             )",
            params![cap],
        )?)
    }

    /// Every recorded user agent's accumulated hit count, most-seen first —
    /// for the CLI's `list-access-stats` and the Dashboard's "Dynamic
    /// Protection" screen.
    pub fn list_user_agent_stats(&self) -> Result<Vec<UserAgentStat>> {
        let mut stmt = self.conn.prepare(
            "SELECT user_agent, hit_count, last_seen_at FROM user_agent_stats
             ORDER BY hit_count DESC, user_agent ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(UserAgentStat {
                user_agent: row.get(0)?,
                hit_count: row.get(1)?,
                last_seen_at: row.get(2)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list user agent stats")
    }

    /// One recorded user agent's row, or `None` if nothing has been
    /// tallied under that exact string.
    ///
    /// A primary-key lookup rather than a scan of
    /// [`Self::list_user_agent_stats`]: the detail view this feeds opens
    /// on a keypress over a table that may hold twenty thousand rows, and
    /// re-reading all of them to find one is the kind of cost that only
    /// shows up on the host with the most traffic.
    pub fn user_agent_stat(&self, user_agent: &str) -> Result<Option<UserAgentStat>> {
        let mut stmt = self.conn.prepare(
            "SELECT user_agent, hit_count, last_seen_at FROM user_agent_stats
             WHERE user_agent = ?1",
        )?;
        let mut rows = stmt.query_map(params![user_agent], |row| {
            Ok(UserAgentStat {
                user_agent: row.get(0)?,
                hit_count: row.get(1)?,
                last_seen_at: row.get(2)?,
            })
        })?;
        rows.next()
            .transpose()
            .context("failed to read a user agent's statistics")
    }

    /// Deletes `user_agent_stats` rows that no longer earn their space:
    /// anything not seen since `keep_since` (Unix seconds), and then, if
    /// more than `max_rows` survive that, the least recently seen rows
    /// until only `max_rows` remain. Returns how many rows went.
    ///
    /// This table is the one unbounded consumer in the schema. Everything
    /// else is capped by something outside itself — `firewall_rules` by
    /// its TTLs (`prune_expired_firewall_rules`), `ip_ranges` and
    /// `reputation_ranges` by the size of the feeds they mirror, `bots` by
    /// the published bot lists — but `record_user_agent_hits` is additive
    /// by design and nothing has ever removed a row. A user agent seen
    /// once, months ago, by a scanner that never came back sits there
    /// forever; on a real host a third of the table had not been seen in
    /// 30 days.
    ///
    /// The age window is the honest limit and the row cap is the backstop:
    /// a window alone still admits any number of *recent* one-off agents
    /// (a rotating-UA flood is exactly that, and is precisely what this
    /// host is deployed against), so a burst could outrun the window
    /// between two prunes. Least-recently-seen is the eviction order
    /// rather than lowest-hit-count: `hit_count` is a lifetime total, so
    /// evicting by it would preferentially discard the newest arrivals,
    /// which is the opposite of what the detectors need to see.
    ///
    /// Losing a row loses that agent's lifetime tally, which is the
    /// intended trade: the tally exists to spot agents worth blocking, and
    /// an agent absent for a whole window is not one. Already-blocked
    /// agents live in `blocked_user_agents` and are untouched by this.
    pub fn prune_user_agent_stats(&self, keep_since: i64, max_rows: usize) -> Result<usize> {
        let stale = self.conn.execute(
            "DELETE FROM user_agent_stats WHERE last_seen_at < ?1",
            params![keep_since],
        )?;
        // `OFFSET ?1` past the newest `max_rows` names exactly the excess,
        // so this is one statement whether it evicts nothing or thousands.
        //
        // Saturating rather than `as i64`: a cap above `i64::MAX` wraps to
        // a *negative* offset under `as`, SQLite reads a negative offset
        // as zero, and the statement that was meant to delete nothing
        // deletes the entire table instead. Caught by
        // `prune_user_agent_stats_drops_only_rows_past_the_window`, which
        // passes `usize::MAX` to mean "no cap" — the natural way to ask
        // for exactly the case that broke.
        let cap = i64::try_from(max_rows).unwrap_or(i64::MAX);
        let excess = self.conn.execute(
            "DELETE FROM user_agent_stats WHERE user_agent IN (
                 SELECT user_agent FROM user_agent_stats
                 ORDER BY last_seen_at DESC, user_agent ASC
                 LIMIT -1 OFFSET ?1
             )",
            params![cap],
        )?;
        Ok(stale + excess)
    }

    // ---- size and maintenance ----

    /// How much disk the database file itself occupies, and how much of
    /// that is free pages SQLite is holding on to. `None` for an in-memory
    /// database, which has no file to measure.
    ///
    /// Read from `page_count`/`freelist_count`/`page_size` rather than
    /// `std::fs::metadata` so that the two halves are necessarily
    /// consistent with each other, and so it works through the same
    /// connection the rest of the maintenance uses.
    pub fn size_on_disk(&self) -> Result<Option<DbSize>> {
        if self.path().is_none() {
            return Ok(None);
        }
        let pragma = |name: &str| -> Result<u64> {
            self.conn
                .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))
                .with_context(|| format!("failed to read PRAGMA {name}"))
                .map(|value| value.max(0) as u64)
        };
        let page_size = pragma("page_size")?;
        Ok(Some(DbSize {
            bytes: pragma("page_count")? * page_size,
            free_bytes: pragma("freelist_count")? * page_size,
        }))
    }

    /// Rewrites the database to give its free pages back to the
    /// filesystem, returning how many bytes the file shrank by.
    ///
    /// SQLite reuses freed pages but never shrinks the file on its own
    /// (`auto_vacuum` is off here, and switching it on would need a
    /// rebuild of every existing database), so a table that grew and then
    /// shrank leaves the high-water mark behind permanently. Not something
    /// to run on a schedule for its own sake — it rewrites the whole file
    /// and needs room for a second copy while it does — which is why
    /// `cron::maintenance` only calls it when there is a worthwhile amount
    /// to reclaim.
    ///
    /// Must not run inside a transaction; `Db::batch`'s callers therefore
    /// cannot call this.
    pub fn vacuum(&self) -> Result<u64> {
        let before = self.size_on_disk()?.map(|size| size.bytes).unwrap_or(0);
        self.conn
            .execute_batch("VACUUM")
            .context("failed to vacuum the database")?;
        // Under WAL the rewritten pages land in the `-wal` first, and the
        // main file only shrinks when they are checkpointed back into it.
        // Truncating also empties the `-wal`, which VACUUM had just filled
        // with a copy of the whole database.
        self.checkpoint()?;
        let after = self.size_on_disk()?.map(|size| size.bytes).unwrap_or(0);
        Ok(before.saturating_sub(after))
    }

    /// Copies everything in the write-ahead log back into the database
    /// file and empties the `-wal`, so the file on disk is the whole
    /// database again. SQLite does this on its own every thousand pages or
    /// so; this is for when it has to have happened now.
    pub fn checkpoint(&self) -> Result<()> {
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .context("failed to checkpoint the database")
    }

    /// How many bytes of `log_path`'s content `record_access_stats` had
    /// already tallied as of its last pass, or `None` if it's never run
    /// against this path before — reuses the `settings` table (see the
    /// cron section above), keyed by path so the CLI's `--access-log`
    /// override and the cron's default path each track their own progress
    /// independently. Load-bearing for correctness: without this, every
    /// cron tick re-reads the *entire* current log and would re-tally
    /// requests it already counted on a previous pass, inflating
    /// `user_agent_stats.hit_count` further every minute the log goes
    /// un-rotated.
    pub fn get_access_log_offset(&self, log_path: &str) -> Result<Option<u64>> {
        let value: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![keys::access_log_offset(log_path)],
                |row| row.get(0),
            )
            .optional()?;
        value
            .map(|v| v.parse::<u64>().context("corrupt access_log_offset value"))
            .transpose()
    }

    /// Records that `record_access_stats` has now tallied `log_path` up to
    /// `offset` bytes.
    pub fn set_access_log_offset(&self, log_path: &str, offset: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![keys::access_log_offset(log_path), offset.to_string()],
        )?;
        Ok(())
    }

    // ---- manually blocked user agents ----

    /// Permanently blocks the literal user agent string `user_agent` —
    /// idempotent (blocking an already-blocked one is a no-op, not an
    /// error). Storage-only, same as every other table here: it has no
    /// effect on NGINX until `apply-blocks` (or the NGINX screen's `a`/`A`)
    /// re-injects the config, since `blocked_user_agent_patterns`/
    /// `_for_site` (via `compute_blocked_patterns`) both fold this table's
    /// contents into the patterns they return.
    ///
    /// Refuses one that could not be written as it was meant (see
    /// [`validate_blocked_user_agent`]) rather than storing it for
    /// `nginx::block_text` to drop later without a word.
    pub fn block_user_agent(&self, user_agent: &str) -> Result<()> {
        validate_blocked_user_agent(user_agent)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO blocked_user_agents (user_agent, blocked_at) VALUES (?1, ?2)",
            params![user_agent, now()],
        )?;
        Ok(())
    }

    /// Every manually-blocked literal user agent, sorted for deterministic
    /// output. Used both to render the Firewall screen's blocked
    /// state and, escaped, folded into `compute_blocked_patterns`.
    pub fn list_blocked_user_agents(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT user_agent FROM blocked_user_agents ORDER BY user_agent")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list blocked user agents")
    }

    // ---- trusted addresses and user agents ----

    /// Trusts `address` (an IP or CIDR) — never blocked by anything this
    /// tool writes. Returns the normalised form it was stored under (see
    /// [`normalize_trusted_address`]), which is what callers should echo
    /// back: it may differ from what was typed. Idempotent.
    ///
    /// Storage-only: `firewall::all_rules` turns it into an Allow ahead of
    /// every other rule on the next render, and `apply-blocks` writes it
    /// into NGINX's trust file.
    pub fn trust_address(&self, address: &str) -> Result<String> {
        let address = normalize_trusted_address(address)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO trusted_addresses (address, trusted_at) VALUES (?1, ?2)",
            params![address, now()],
        )?;
        Ok(address)
    }

    /// Stops trusting `address`, however it was spelled when trusted.
    /// Returns whether anything was removed, so a caller can say so rather
    /// than report success over a typo.
    pub fn untrust_address(&self, address: &str) -> Result<bool> {
        // An unparseable value cannot have been stored, but deleting it
        // verbatim costs nothing and keeps this from erroring over a row
        // written by some future, laxer version.
        let address = normalize_trusted_address(address).unwrap_or_else(|_| address.to_string());
        let removed = self.conn.execute(
            "DELETE FROM trusted_addresses WHERE address = ?1",
            params![address],
        )?;
        Ok(removed > 0)
    }

    /// Every trusted address, sorted. Sorted for the reason
    /// [`Self::recent_ssh_login_ips`] is: this feeds
    /// `firewall::rules_signature`, and SQLite's row order is not a thing
    /// the firewall should appear to change over.
    pub fn list_trusted_addresses(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT address FROM trusted_addresses ORDER BY address")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list trusted addresses")
    }

    /// Trusts every client whose user agent contains `user_agent`,
    /// ignoring case. Returns the stored form. Idempotent.
    ///
    /// NGINX only, deliberately: a client chooses its own user agent, so
    /// exempting one from the log detectors too would hand every scanner a
    /// way past them for the price of copying a string. A client whose
    /// *address* must never be blocked wants [`Self::trust_address`].
    pub fn trust_user_agent(&self, user_agent: &str) -> Result<String> {
        let user_agent = validate_trusted_user_agent(user_agent)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO trusted_user_agents (user_agent, trusted_at) VALUES (?1, ?2)",
            params![user_agent, now()],
        )?;
        Ok(user_agent)
    }

    /// Stops trusting `user_agent`. Returns whether anything was removed.
    pub fn untrust_user_agent(&self, user_agent: &str) -> Result<bool> {
        let removed = self.conn.execute(
            "DELETE FROM trusted_user_agents WHERE user_agent = ?1",
            params![user_agent.trim()],
        )?;
        Ok(removed > 0)
    }

    /// Every trusted user agent, sorted — the order the NGINX trust file
    /// lists them in, which has to be stable or every site reads as stale.
    pub fn list_trusted_user_agents(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT user_agent FROM trusted_user_agents ORDER BY user_agent")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list trusted user agents")
    }

    // ---- sites ----

    /// Records that a site with the given `server_name` was discovered in
    /// `config_path`. Idempotent: re-scanning the same site just bumps
    /// `discovered_at`.
    pub fn upsert_site(&self, server_name: &str, config_path: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sites (server_name, config_path, discovered_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(server_name, config_path) DO UPDATE SET discovered_at = excluded.discovered_at",
            params![server_name, config_path, now()],
        )?;
        Ok(())
    }

    /// Makes the stored sites the ones a scan `found`, as `(server_name,
    /// config_path)` pairs, and returns the ones it forgot. One transaction.
    ///
    /// A site found where it was recorded keeps its row. One found in a new
    /// file takes over the row of the same name whose file it no longer is,
    /// so a renamed config keeps its per-site settings. Every row left
    /// over names a file that no longer declares it, and is forgotten with
    /// its settings: kept, it would read NOT FOUND for good, since no scan
    /// could find it again.
    ///
    /// A scan that found nothing forgets nothing. That is a config root
    /// emptied for a moment, or a bind mount not mounted, far more often
    /// than a host that serves no sites any more, and forgetting would
    /// lose every site's settings to it.
    pub fn store_scanned_sites(&self, found: &[(&str, &str)]) -> Result<Vec<Site>> {
        if found.is_empty() {
            return Ok(Vec::new());
        }
        // Two blocks of one name in one file — a port 80 redirect beside
        // the site — are one site.
        let found: std::collections::BTreeSet<(&str, &str)> = found.iter().copied().collect();
        self.batch(|| {
            let (kept, mut gone): (Vec<Site>, Vec<Site>) =
                self.list_sites()?.into_iter().partition(|site| {
                    found.contains(&(site.server_name.as_str(), site.config_path.as_str()))
                });
            let is_kept = |name: &str, path: &str| {
                kept.iter()
                    .any(|site| site.server_name == name && site.config_path == path)
            };
            for &(server_name, config_path) in &found {
                let moved = if is_kept(server_name, config_path) {
                    None
                } else {
                    gone.iter()
                        .position(|site| site.server_name == server_name)
                        .map(|i| gone.remove(i))
                };
                match moved {
                    Some(site) => {
                        self.conn.execute(
                            "UPDATE sites SET config_path = ?1, discovered_at = ?2 WHERE id = ?3",
                            params![config_path, now(), site.id],
                        )?;
                    }
                    None => self.upsert_site(server_name, config_path)?,
                }
            }
            for site in &gone {
                self.forget_site(site.id)?;
            }
            Ok(gone)
        })
    }

    /// Deletes a site's row and every per-site setting hanging off it. The
    /// schema's `REFERENCES sites(id)` is not enforced, so nothing else
    /// would.
    fn forget_site(&self, id: i64) -> Result<()> {
        for table in [
            "site_category_overrides",
            "site_bot_overrides",
            "site_path_exemptions",
            "site_agent_exemptions",
            "site_request_rules",
            "site_waf",
            "modsecurity_exclusions",
        ] {
            self.conn
                .execute(&format!("DELETE FROM {table} WHERE site_id = ?1"), [id])?;
        }
        self.conn.execute("DELETE FROM sites WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn list_sites(&self) -> Result<Vec<Site>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, server_name, config_path, discovered_at FROM sites ORDER BY server_name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(Site {
                id: row.get(0)?,
                server_name: row.get(1)?,
                config_path: row.get(2)?,
                discovered_at: row.get(3)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list sites")
    }

    // ---- per-site overrides ----

    /// The site's override for `category`, if one has been set. `None`
    /// means "inherit the global category default" — no row is stored for
    /// that case, so absence is exactly how "not overridden" is represented.
    pub fn get_site_category_override(
        &self,
        site_id: i64,
        category: Category,
    ) -> Result<Option<Policy>> {
        let value: Option<String> = self
            .conn
            .query_row(
                "SELECT policy FROM site_category_overrides WHERE site_id = ?1 AND category = ?2",
                params![site_id, category.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        value.map(|v| Policy::from_str(&v)).transpose()
    }

    /// Sets, or clears (`policy = None`), `site_id`'s override for `category`.
    pub fn set_site_category_override(
        &self,
        site_id: i64,
        category: Category,
        policy: Option<Policy>,
    ) -> Result<()> {
        match policy {
            Some(policy) => {
                self.conn.execute(
                    "INSERT INTO site_category_overrides (site_id, category, policy)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(site_id, category) DO UPDATE SET policy = excluded.policy",
                    params![site_id, category.as_str(), policy.as_str()],
                )?;
            }
            None => {
                self.conn.execute(
                    "DELETE FROM site_category_overrides WHERE site_id = ?1 AND category = ?2",
                    params![site_id, category.as_str()],
                )?;
            }
        }
        Ok(())
    }

    /// Every per-bot override set for `site_id`. Sparse by design — most
    /// sites override nothing, so this is typically empty rather than
    /// listing every known bot with a "no override" placeholder.
    pub fn site_bot_overrides(&self, site_id: i64) -> Result<Vec<SiteBotOverride>> {
        let mut stmt = self
            .conn
            .prepare("SELECT bot_id, policy FROM site_bot_overrides WHERE site_id = ?1")?;
        let rows = stmt.query_map(params![site_id], |row| {
            let policy: String = row.get(1)?;
            Ok((row.get::<_, i64>(0)?, policy))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list site bot overrides")?
            .into_iter()
            .map(|(bot_id, policy)| {
                Ok(SiteBotOverride {
                    bot_id,
                    policy: Policy::from_str(&policy)?,
                })
            })
            .collect()
    }

    /// Sets, or clears (`policy = None`), `site_id`'s override for `bot_id`.
    pub fn set_site_bot_override(
        &self,
        site_id: i64,
        bot_id: i64,
        policy: Option<Policy>,
    ) -> Result<()> {
        match policy {
            Some(policy) => {
                self.conn.execute(
                    "INSERT INTO site_bot_overrides (site_id, bot_id, policy)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(site_id, bot_id) DO UPDATE SET policy = excluded.policy",
                    params![site_id, bot_id, policy.as_str()],
                )?;
            }
            None => {
                self.conn.execute(
                    "DELETE FROM site_bot_overrides WHERE site_id = ?1 AND bot_id = ?2",
                    params![site_id, bot_id],
                )?;
            }
        }
        Ok(())
    }

    /// Like [`Self::blocked_user_agent_patterns`], but layering `site_id`'s
    /// category and per-bot overrides on top of the global cascade. See the
    /// precedence order documented on [`Self::compute_blocked_patterns`].
    pub fn blocked_user_agent_patterns_for_site(&self, site_id: i64) -> Result<Vec<String>> {
        let ai = self
            .get_site_category_override(site_id, Category::Ai)?
            .unwrap_or(self.get_category_default(Category::Ai)?);
        let search = self
            .get_site_category_override(site_id, Category::Search)?
            .unwrap_or(self.get_category_default(Category::Search)?);
        let scanner = self
            .get_site_category_override(site_id, Category::Scanner)?
            .unwrap_or(self.get_category_default(Category::Scanner)?);
        let overrides = self.site_bot_overrides(site_id)?;
        self.compute_blocked_patterns(ai, search, scanner, &overrides)
    }

    // ---- firewall rules ----

    /// Adds a firewall rule, enabled, that never expires, and returns its
    /// id. Every hand-added rule (`add-firewall-rule`) goes through here —
    /// permanent unless an admin removes it themselves.
    ///
    /// There is one row per address, verdict and port (see
    /// [`schema`]'s version 4), so adding one that exists extends it: see
    /// [`Self::add_firewall_rule_with_ttl`].
    pub fn add_firewall_rule(&self, rule: &NewFirewallRule) -> Result<i64> {
        self.insert_firewall_rule(rule, None)
    }

    /// Adds a firewall rule, enabled, that expires `ttl_seconds` from now
    /// — [`Self::list_firewall_rules`] (and so every renderer/lister that
    /// reads through it) stops returning the row once its `expires_at` has
    /// passed, and actually deletes it at that point rather than just
    /// hiding it. Used for the detectors' blocks, where a temporary block
    /// is the point. `ttl_seconds` isn't validated as positive: a zero or
    /// negative value legitimately produces an already-expired row (used
    /// by tests to exercise pruning deterministically without waiting or
    /// mocking time).
    ///
    /// **If the same rule is already stored** (same address, verdict and
    /// port), that row is kept and its expiry becomes the later of the two
    /// — none, if either is permanent. Its `created_at`, source and
    /// evidence stay, because they say when and why the address was first
    /// blocked. The one exception is a row that has already expired but
    /// not been pruned: that block is over, and this is a new one.
    pub fn add_firewall_rule_with_ttl(
        &self,
        rule: &NewFirewallRule,
        ttl_seconds: i64,
    ) -> Result<i64> {
        self.insert_firewall_rule(rule, Some(now() + ttl_seconds))
    }

    /// Ensures `address` ends up with a permanent (`expires_at = NULL`)
    /// Block rule — the Firewall screens' block action, for both a
    /// not-yet-blocked address and one a detector already blocked for a
    /// while (that TTL is lifted: blocking an already-blocked row is a
    /// deliberate "make sure this one never lapses", not a no-op).
    ///
    /// Any other rule for exactly `address` with the same port becomes
    /// that block, as it always has: an Allow or a Reject for the address
    /// is turned into a Block in place, or merged into the Block already
    /// there. A new row, if one is needed, records `source` and
    /// `evidence`; an existing one keeps its own, since it says when and
    /// why the address was first blocked.
    pub fn block_address_permanently(
        &self,
        address: &str,
        source: RuleSource,
        evidence: Option<&str>,
    ) -> Result<()> {
        if !is_valid_address(address) {
            anyhow::bail!("invalid firewall rule address: {address}");
        }
        // Stored trimmed, because validated trimmed: `is_valid_address`
        // parses `address.trim()`, so a trailing newline passes the check
        // and would otherwise be written into the middle of a rule line.
        let address = address.trim();
        self.batch(|| {
            self.prune_expired_firewall_rules()?;
            let rows: Vec<(i64, Option<u16>, String)> = self
                .conn
                .prepare(
                    "SELECT id, port, action FROM firewall_rules WHERE address = ?1 ORDER BY id",
                )?
                .query_map(params![address], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            // One surviving row per port: the Block if there is one,
            // otherwise the oldest other rule, turned into it.
            let mut kept: HashMap<Option<u16>, i64> = HashMap::new();
            for (id, port, action) in &rows {
                if action == FirewallAction::Block.as_str() {
                    kept.insert(*port, *id);
                }
            }
            for (id, port, _) in &rows {
                kept.entry(*port).or_insert(*id);
            }
            for (id, port, _) in &rows {
                if kept.get(port) != Some(id) {
                    self.conn
                        .execute("DELETE FROM firewall_rules WHERE id = ?1", params![id])?;
                }
            }
            for id in kept.values() {
                self.conn.execute(
                    "UPDATE firewall_rules SET action = 'block', expires_at = NULL, enabled = 1
                     WHERE id = ?1",
                    params![id],
                )?;
            }
            if kept.is_empty() {
                self.insert_firewall_rule(
                    &NewFirewallRule {
                        address: address.to_string(),
                        port: None,
                        action: FirewallAction::Block,
                        source,
                        evidence: evidence.map(str::to_string),
                    },
                    None,
                )?;
            }
            Ok(())
        })
    }

    fn insert_firewall_rule(&self, rule: &NewFirewallRule, expires_at: Option<i64>) -> Result<i64> {
        if !is_valid_address(&rule.address) {
            anyhow::bail!("invalid firewall rule address: {}", rule.address);
        }
        // Trimmed for the same reason as `block_address_permanently`.
        let address = rule.address.trim();
        let evidence = rule
            .evidence
            .as_deref()
            .and_then(crate::blocks::evidence_line);
        // Every right-hand side below reads the row as it was before this
        // statement, which is what lets each of them ask whether that row
        // had already lapsed.
        let id = self.conn.query_row(
            "INSERT INTO firewall_rules
                 (address, port, action, enabled, created_at, expires_at, source, evidence)
             VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6, ?7)
             ON CONFLICT (address, action, IFNULL(port, -1)) DO UPDATE SET
                 created_at = CASE WHEN expires_at <= excluded.created_at
                     THEN excluded.created_at ELSE created_at END,
                 source = CASE WHEN expires_at <= excluded.created_at
                     THEN excluded.source ELSE source END,
                 evidence = CASE WHEN expires_at <= excluded.created_at
                     THEN excluded.evidence ELSE COALESCE(evidence, excluded.evidence) END,
                 enabled = CASE WHEN expires_at <= excluded.created_at
                     THEN 1 ELSE enabled END,
                 expires_at = CASE
                     WHEN expires_at <= excluded.created_at THEN excluded.expires_at
                     WHEN expires_at IS NULL OR excluded.expires_at IS NULL THEN NULL
                     ELSE MAX(expires_at, excluded.expires_at) END
             RETURNING id",
            params![
                address,
                rule.port,
                rule.action.as_str(),
                now(),
                expires_at,
                rule.source.stored(),
                evidence
            ],
            |row| row.get(0),
        )?;
        Ok(id)
    }

    /// Deletes every firewall rule whose `expires_at` has passed. Returns
    /// how many were removed. Called at the top of
    /// [`Self::list_firewall_rules`] so every consumer (rendering, the CLI
    /// listing, the scanner commands' own dedup check) sees a
    /// already-pruned table without needing to remember to call this
    /// separately — critical for the scanner commands specifically: their
    /// "is this address already covered by an existing rule" dedup check
    /// reads through `list_firewall_rules`, so an expired-but-not-yet-
    /// deleted row would otherwise make a still-scanning IP whose block
    /// just lapsed look "already covered" forever instead of getting
    /// re-flagged.
    pub fn prune_expired_firewall_rules(&self) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM firewall_rules WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            params![now()],
        )?)
    }

    /// Deletes the firewall rule with the given id. Errors if no such rule
    /// exists. A detector's block is also recorded as unblocked by hand
    /// (see [`crate::blocks`]), so the next pass does not put it back.
    ///
    /// Returns the rule as it was, for the caller to say what went.
    pub fn remove_firewall_rule(&self, id: i64) -> Result<FirewallRule> {
        self.batch(|| {
            let rules = self.firewall_rules_where("id = ?1", params![id])?;
            let Some(rule) = rules.first().cloned() else {
                anyhow::bail!("no firewall rule with id: {id}");
            };
            self.conn
                .execute("DELETE FROM firewall_rules WHERE id = ?1", params![id])?;
            self.record_unblocks(&rules)?;
            Ok(rule)
        })
    }

    /// Removes any Block rule for the exact address `address` — the reverse
    /// of [`Self::block_address_permanently`], backing the Firewall
    /// screens' unblock action. A no-op (not an error) if none exists,
    /// same idempotent spirit as `block_address_permanently`. Only ever
    /// deletes a row matching this exact address: it never touches a CIDR
    /// range that happens to contain it, nor an Allow rule that shares the
    /// address, which this action has no business touching. A detector's
    /// block is recorded as unblocked by hand, as in
    /// [`Self::remove_firewall_rule`].
    pub fn unblock_address(&self, address: &str) -> Result<()> {
        self.batch(|| {
            let rules =
                self.firewall_rules_where("address = ?1 AND action = 'block'", params![address])?;
            self.conn.execute(
                "DELETE FROM firewall_rules WHERE address = ?1 AND action = 'block'",
                params![address],
            )?;
            self.record_unblocks(&rules)
        })
    }

    /// Removes `user_agent` from the manually-blocked list — the reverse of
    /// [`Self::block_user_agent`]. A no-op if it wasn't blocked.
    pub fn unblock_user_agent(&self, user_agent: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM blocked_user_agents WHERE user_agent = ?1",
            params![user_agent],
        )?;
        Ok(())
    }

    /// Enables or disables the firewall rule with the given id, without
    /// deleting it. Errors if no such rule exists.
    pub fn set_firewall_rule_enabled(&self, id: i64, enabled: bool) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE firewall_rules SET enabled = ?1 WHERE id = ?2",
            params![enabled, id],
        )?;
        if changed == 0 {
            anyhow::bail!("no firewall rule with id: {id}");
        }
        Ok(())
    }

    /// Lists every firewall rule, including disabled ones. Renderers
    /// (`iptables::render`, `nftables::render`) skip disabled rules
    /// themselves. Prunes expired rules first (see
    /// [`Self::prune_expired_firewall_rules`]) so every caller — rendering,
    /// the CLI listing, the scanner commands' dedup check — automatically
    /// sees a table with no stale, already-lapsed rows in it.
    pub fn list_firewall_rules(&self) -> Result<Vec<FirewallRule>> {
        self.prune_expired_firewall_rules()?;
        self.firewall_rules_where("1", [])
            .context("failed to list firewall rules")
    }

    /// The rules matching `condition`, a SQL expression over
    /// `firewall_rules`' columns, in id order.
    fn firewall_rules_where(
        &self,
        condition: &str,
        params: impl rusqlite::Params,
    ) -> Result<Vec<FirewallRule>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {FIREWALL_RULE_COLUMNS} FROM firewall_rules WHERE {condition} ORDER BY id"
        ))?;
        let rows = stmt.query_map(params, firewall_rule_from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // ---- SSH login addresses (anti-lockout) ----

    /// Records that a successful SSH login was just observed from each of
    /// `addresses`, refreshing the window for one already stored.
    ///
    /// Called with whatever the current SSH log happens to contain, every
    /// time a log-backed cron job runs — so the same addresses are
    /// re-recorded constantly and this has to be an upsert, not an insert.
    pub fn record_ssh_login_ips(&self, addresses: &[String]) -> Result<()> {
        let seen_at = now();
        for address in addresses {
            self.conn.execute(
                "INSERT INTO ssh_login_ips (address, seen_at) VALUES (?1, ?2)
                 ON CONFLICT(address) DO UPDATE SET seen_at = ?2",
                params![address, seen_at],
            )?;
        }
        Ok(())
    }

    /// Every address with a successful SSH login inside
    /// [`SSH_LOGIN_WINDOW_SECONDS`]: the ones nothing blocks.
    ///
    /// Sorted, because this feeds `firewall::all_rules` and so reaches
    /// `firewall::rules_signature`: an unordered read would change the
    /// fingerprint on nothing but SQLite's row order and report the
    /// firewall as needing a re-render when it does not.
    pub fn recent_ssh_login_ips(&self) -> Result<Vec<String>> {
        self.ssh_login_ips_within(SSH_LOGIN_WINDOW_SECONDS)
    }

    /// Every address with a successful SSH login inside
    /// [`SSH_LOGIN_MEMORY_SECONDS`]: the ones a single-request detector
    /// leaves alone. Sorted, like [`Self::recent_ssh_login_ips`].
    pub fn remembered_ssh_login_ips(&self) -> Result<Vec<String>> {
        self.ssh_login_ips_within(SSH_LOGIN_MEMORY_SECONDS)
    }

    /// The logins inside the last `seconds`, pruning any older than
    /// [`SSH_LOGIN_MEMORY_SECONDS`] first, so a row cannot outlive the
    /// memory even if nothing else ever cleans up.
    fn ssh_login_ips_within(&self, seconds: i64) -> Result<Vec<String>> {
        self.conn.execute(
            "DELETE FROM ssh_login_ips WHERE seen_at <= ?1",
            params![now() - SSH_LOGIN_MEMORY_SECONDS],
        )?;
        let mut stmt = self
            .conn
            .prepare("SELECT address FROM ssh_login_ips WHERE seen_at > ?1 ORDER BY address")?;
        let rows = stmt.query_map(params![now() - seconds], |row| row.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list SSH login addresses")
    }

    /// Stores a row the way a release that did not validate it would have:
    /// what a host that upgrades already has in its database. Test-only,
    /// since the point of every real write path is that it refuses these.
    #[cfg(test)]
    pub fn insert_unvalidated_row_for_tests(&self, table: &str, values: &[(&str, &str)]) {
        let columns: Vec<&str> = values.iter().map(|(column, _)| *column).collect();
        let slots: Vec<String> = (1..=values.len()).map(|i| format!("?{i}")).collect();
        let sql = format!(
            "INSERT INTO {table} ({}) VALUES ({})",
            columns.join(", "),
            slots.join(", ")
        );
        let params: Vec<&dyn rusqlite::ToSql> = values
            .iter()
            .map(|(_, value)| value as &dyn rusqlite::ToSql)
            .collect();
        self.conn.execute(&sql, params.as_slice()).unwrap();
    }

    /// Moves a stored login `seconds` further into the past. Test-only —
    /// the window is seven days, so the alternative is a test that cannot
    /// run without waiting a week or injecting a clock everywhere.
    #[cfg(test)]
    pub fn backdate_ssh_login_for_tests(&self, address: &str, seconds: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE ssh_login_ips SET seen_at = seen_at - ?2 WHERE address = ?1",
            params![address, seconds],
        )?;
        Ok(())
    }

    // ---- crawler IP-range sources ----

    /// Registers `source` if no source with that `id` exists yet, same
    /// never-clobber-an-already-fetched-source convention as
    /// [`Self::register_source`].
    pub fn register_ip_range_source(&self, source: &IpRangeSource) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO ip_range_sources (id, name, url, category, last_fetched_at, range_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                source.id,
                source.name,
                source.url,
                source.category.as_str(),
                source.last_fetched_at,
                source.range_count
            ],
        )?;
        Ok(())
    }

    pub fn list_ip_range_sources(&self) -> Result<Vec<IpRangeSource>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, url, category, last_fetched_at, range_count
             FROM ip_range_sources ORDER BY id",
        )?;
        let rows = stmt.query_map([], |row| {
            let category: String = row.get(3)?;
            Ok(IpRangeSource {
                id: row.get(0)?,
                name: row.get(1)?,
                url: row.get(2)?,
                category: Category::from_str(&category),
                last_fetched_at: row.get(4)?,
                range_count: row.get(5)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list ip range sources")
    }

    /// Refuses an empty fetch for a source that has ranges stored in
    /// `table`, where `column` is `key`.
    ///
    /// The other half of [`reject_a_wholly_unusable_fetch`]: an empty
    /// response is as much a broken feed as one full of bad lines, and the
    /// delete that follows would act on it the same way. Under allowlist
    /// mode, a country whose zone came back empty would lose its Allow and
    /// fall to the catch-all, and cron would apply that unattended. A
    /// source with nothing stored yet loses nothing, so its empty first
    /// fetch is still just "nothing to say".
    fn reject_an_empty_fetch_over_stored(
        &self,
        table: &'static str,
        column: &'static str,
        key: &str,
        cidrs: &[String],
    ) -> Result<()> {
        if !cidrs.is_empty() {
            return Ok(());
        }
        let stored: i64 = self.conn.query_row(
            &format!("SELECT COUNT(*) FROM {table} WHERE {column} = ?1"),
            params![key],
            |row| row.get(0),
        )?;
        if stored > 0 {
            anyhow::bail!(
                "{key}: the fetch returned no entries at all — keeping the {stored} range(s) \
                 already stored, since an empty list is a broken feed far more often than \
                 an emptied one"
            );
        }
        Ok(())
    }

    /// Replaces every CIDR `source_id` currently contributes with `cidrs`,
    /// updates its `last_fetched_at`/`range_count`, and returns the new
    /// count — same clear-then-reinsert idiom as
    /// [`Self::clear_source_bot_entries`], so a CIDR dropped from the
    /// upstream list on a later fetch doesn't linger here forever.
    pub fn replace_ip_ranges(&self, source_id: &str, cidrs: &[String]) -> Result<usize> {
        self.batch(|| {
            reject_an_oversized_fetch(source_id, cidrs)?;
            reject_an_overbroad_fetch(source_id, cidrs, FEED_MAX_V4_SHARE)?;
            reject_a_wholly_unusable_fetch(source_id, cidrs)?;
            self.reject_an_empty_fetch_over_stored("ip_ranges", "source_id", source_id, cidrs)?;
            self.conn.execute(
                "DELETE FROM ip_ranges WHERE source_id = ?1",
                params![source_id],
            )?;
            // One prepared statement for the whole list: `execute` would
            // compile the SQL again for every one of the tens of thousands of
            // rows a range list is, and the compile is most of the cost.
            let mut insert = self.conn.prepare_cached(
                "INSERT OR IGNORE INTO ip_ranges (source_id, cidr) VALUES (?1, ?2)",
            )?;
            for cidr in usable_addresses(cidrs) {
                insert.execute(params![source_id, cidr])?;
            }
            Ok(())
        })?;
        // The real distinct count, not `cidrs.len()`: `INSERT OR IGNORE`
        // above means a source whose fetched list has internal duplicate
        // CIDRs would otherwise overstate its own count here — the same
        // drift `count_bot_source_entries` exists to avoid for bot-list
        // sources.
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM ip_ranges WHERE source_id = ?1",
            params![source_id],
            |row| row.get(0),
        )?;
        self.conn.execute(
            "UPDATE ip_range_sources SET last_fetched_at = ?1, range_count = ?2 WHERE id = ?3",
            params![now(), count, source_id],
        )?;
        Ok(count as usize)
    }

    pub fn ip_ranges_for_source(&self, source_id: &str) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT cidr FROM ip_ranges WHERE source_id = ?1 ORDER BY cidr")?;
        let rows = stmt.query_map(params![source_id], |row| row.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list a source's ip ranges")
    }

    /// Every CIDR from every registered IP-range source whose `category`
    /// currently defaults to Blocked. Coarser than
    /// [`Self::blocked_user_agent_patterns`]: it only ever consults the
    /// *global category default*, not per-bot overrides or site overrides —
    /// there is no single bot row a multi-variant publisher like Google maps
    /// onto (see `IpRangeSource`'s doc comment), so there is nothing finer
    /// to check. A source whose category defaults to Allowed (e.g. Google
    /// and Bing, since Search is Allowed by default) contributes nothing —
    /// not a bug, just this mechanism's natural, documented inertness until
    /// that category is actually blocked.
    pub fn blocked_ip_ranges(&self) -> Result<Vec<String>> {
        let mut addrs = Vec::new();
        for source in self.list_ip_range_sources()? {
            if self.get_category_default(source.category)? == Policy::Blocked {
                addrs.extend(self.ip_ranges_for_source(&source.id)?);
            }
        }
        Ok(addrs)
    }

    /// Every crawler CIDR alongside the name of the source that published
    /// it — `[("Googlebot IP ranges", "66.249.64.0/19"), ...]`.
    ///
    /// [`Self::blocked_ip_ranges`] answers "is this address blocked" and
    /// flattens the attribution away to do it. The per-address detail view
    /// needs the opposite: not whether to block, but *which* list vouches
    /// for an address, so "claims to be Googlebot and is inside Google's
    /// ranges" can be told from "claims it and is not". One query rather
    /// than a `list_ip_range_sources` loop — three round trips to answer
    /// one question is three chances for the answer to be assembled from
    /// two different reads.
    pub fn ip_ranges_by_source_name(&self) -> Result<Vec<(String, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT s.name, r.cidr FROM ip_ranges r
             JOIN ip_range_sources s ON s.id = r.source_id
             ORDER BY s.name, r.cidr",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list crawler ranges by source")
    }

    /// The same for the reputation feeds, restricted to *enabled* sources.
    ///
    /// Disabled ones are excluded for the reason
    /// [`Self::enabled_reputation_ranges`] excludes them: a source switched
    /// off keeps its rows so re-enabling needs no refetch, and reporting
    /// "this address is a Tor exit" from a feed the admin turned off would
    /// describe a list that is not in effect.
    pub fn enabled_reputation_ranges_by_source_name(&self) -> Result<Vec<(String, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT s.name, r.cidr FROM reputation_ranges r
             JOIN reputation_sources s ON s.id = r.source_id
             WHERE s.enabled != 0
             ORDER BY s.name, r.cidr",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list reputation ranges by source")
    }

    /// Every fetched country's CIDRs, keyed by country code.
    ///
    /// Only countries whose zone file has actually been fetched are in
    /// this table, so an address outside all of them is "not in a country
    /// this host has data for" — not "stateless". The detail view has to
    /// say which, or it reports absence of evidence as evidence.
    pub fn country_ranges_by_code(&self) -> Result<Vec<(String, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT country_code, cidr FROM country_ip_ranges ORDER BY country_code, cidr",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list country ranges by code")
    }

    // ---- country IP ranges and host-wide geo blocking ----

    /// Replaces every CIDR known for `country_code` with `cidrs`, stamping
    /// them with the current time. Same clear-then-reinsert idiom as
    /// [`Self::replace_ip_ranges`] — a CIDR IPdeny drops from a country's
    /// zone file on a later fetch stops being attributed to it.
    pub fn replace_country_ranges(&self, country_code: &str, cidrs: &[String]) -> Result<usize> {
        let fetched_at = now();
        self.batch(|| {
            reject_an_oversized_fetch(country_code, cidrs)?;
            reject_an_overbroad_fetch(country_code, cidrs, COUNTRY_MAX_V4_SHARE)?;
            reject_a_wholly_unusable_fetch(country_code, cidrs)?;
            self.reject_an_empty_fetch_over_stored(
                "country_ip_ranges",
                "country_code",
                country_code,
                cidrs,
            )?;
            self.conn.execute(
                "DELETE FROM country_ip_ranges WHERE country_code = ?1",
                params![country_code],
            )?;
            // One prepared statement for the whole list: `execute` would
            // compile the SQL again for every one of the tens of thousands of
            // rows a range list is, and the compile is most of the cost.
            let mut insert = self.conn.prepare_cached(
                "INSERT OR IGNORE INTO country_ip_ranges (country_code, cidr, fetched_at)
                     VALUES (?1, ?2, ?3)",
            )?;
            for cidr in usable_addresses(cidrs) {
                insert.execute(params![country_code, cidr, fetched_at])?;
            }
            Ok(())
        })?;
        // The stored count, not `cidrs.len()`: entries this rejected never
        // reached the table, and reporting the raw input length would tell
        // an admin a zone file was stored that largely wasn't.
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM country_ip_ranges WHERE country_code = ?1",
            params![country_code],
            |row| row.get(0),
        )?;
        Ok(count as usize)
    }

    /// Every country code with at least one fetched CIDR, alongside how many
    /// and when they were last fetched — backs a CLI listing of "which
    /// countries have data available to block".
    pub fn list_fetched_countries(&self) -> Result<Vec<(String, i64, i64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT country_code, COUNT(*), MAX(fetched_at) FROM country_ip_ranges
             GROUP BY country_code ORDER BY country_code",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list fetched countries")
    }

    /// Adds or removes `country_code` from the active geo selection. Row
    /// presence in `selected_countries` encodes membership, same convention
    /// as the site override tables — what membership actually *means*
    /// (blocked, or the only one allowed) depends on [`Self::get_geo_mode`].
    pub fn set_country_selected(&self, country_code: &str, selected: bool) -> Result<()> {
        if selected {
            self.conn.execute(
                "INSERT OR IGNORE INTO selected_countries (country_code, added_at) VALUES (?1, ?2)",
                params![country_code, now()],
            )?;
        } else {
            self.conn.execute(
                "DELETE FROM selected_countries WHERE country_code = ?1",
                params![country_code],
            )?;
        }
        Ok(())
    }

    pub fn list_selected_countries(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT country_code FROM selected_countries ORDER BY country_code")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list selected countries")
    }

    /// Every CIDR currently known for `country_code` — a plain lookup, not
    /// filtered by selection state, unlike the old (removed)
    /// `blocked_country_ranges`'s all-blocked-countries join. A country
    /// with no fetched ranges yet simply returns empty, not an error.
    fn country_ranges(&self, country_code: &str) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT cidr FROM country_ip_ranges WHERE country_code = ?1 ORDER BY cidr")?;
        let rows = stmt.query_map(params![country_code], |row| row.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list a country's ip ranges")
    }

    /// The host-wide geo portion of the firewall, as `(address, action)`
    /// pairs in the exact order they must be rendered — see
    /// [`Self::derived_firewall_entries`] and `main.rs::render_firewall`,
    /// which appends this after admin rules and crawler IP ranges, never
    /// reorders it, and feeds the same ordered list to both the rendered
    /// script and the pre-render lockout safety check.
    ///
    /// - [`GeoMode::Blocklist`]: every selected country's CIDRs, as Block.
    ///   A country selected before its ranges were ever fetched (or after
    ///   its only fetch was cleared) simply contributes nothing yet, not an
    ///   error — same "fetching and selecting are independent steps"
    ///   reasoning `ipranges`'s doc comments already describe.
    /// - [`GeoMode::Allowlist`]: every selected country's CIDRs, as Allow,
    ///   **followed by** a trailing `0.0.0.0/0`/`::/0` Block — the
    ///   "everything else" catch-all. Order is load-bearing here: the
    ///   catch-all must be last so it never shadows an allowed country's
    ///   rule (or, upstream of this function, an admin's own explicit
    ///   Allow rule) that came before it. This mode is meaningfully more
    ///   dangerous than Blocklist — see `main.rs::render_firewall`'s
    ///   nftables-only guard.
    pub fn geo_firewall_rules(&self) -> Result<Vec<(String, FirewallAction)>> {
        let mode = self.get_geo_mode()?;
        let selected = self.list_selected_countries()?;
        let mut rules = Vec::new();
        let action = match mode {
            GeoMode::Blocklist => FirewallAction::Block,
            GeoMode::Allowlist => FirewallAction::Allow,
        };
        let mut have_v4 = false;
        let mut have_v6 = false;
        for country_code in &selected {
            for cidr in self.country_ranges(country_code)? {
                // A `:` cannot appear in an IPv4 CIDR and must appear in an
                // IPv6 one, so this needs no parse.
                if cidr.contains(':') {
                    have_v6 = true;
                } else {
                    have_v4 = true;
                }
                rules.push((cidr, action));
            }
        }
        if mode == GeoMode::Allowlist {
            // The catch-all goes in per family, and only for a family this
            // host actually has ranges for.
            //
            // "Allow these countries" cannot be enforced against an address
            // family whose ranges were never fetched: every address in it is
            // outside every allowed range, so a blanket catch-all does not
            // filter that family, it removes it. Until 0.0.4 the country
            // fetch was IPv4-only while both catch-alls were always
            // rendered, which on a dual-stack host silently black-holed
            // every IPv6 client — and the SSH lockout guard did not catch it,
            // because an operator connected over IPv4 is checked against the
            // v4 rules and passes.
            //
            // So a family with no data gets no verdict, which is the same
            // rule `status` follows in reporting UNKNOWN rather than OK for a
            // check that could not run.
            //
            // No countries selected at all is the one case that keeps both:
            // that is not missing data, it is an allow-list of nothing, and
            // rendering the deny-all is what makes the lockout guard refuse
            // and tell the operator immediately. Dropping it there would turn
            // a loud misconfiguration into a mode that silently does nothing.
            if selected.is_empty() || have_v4 {
                rules.push(("0.0.0.0/0".to_string(), FirewallAction::Block));
            }
            if selected.is_empty() || have_v6 {
                rules.push(("::/0".to_string(), FirewallAction::Block));
            }
        }
        Ok(rules)
    }

    /// Every `(address, port, action)` entry [`Self::blocked_ip_ranges`]
    /// (always Block), the enabled reputation feeds and
    /// [`Self::geo_firewall_rules`] (Block or Allow, depending on mode)
    /// currently contribute, combined — what `render-firewall` layers on
    /// top of the admin-managed `firewall_rules` table as synthetic,
    /// non-persisted rules (see `main.rs::render_firewall`). Not persisted
    /// into `firewall_rules` itself: recomputing this fresh on every render
    /// means there is never a stale derived row to reconcile, and an
    /// admin's own rules are never at risk of being deleted by a refresh.
    ///
    /// **A cloud provider's ranges leave port 80 open**, in Blocklist mode,
    /// and so do the hosting providers selected by ASN.
    /// Let's Encrypt validates an http-01 challenge from several places at
    /// once, and every place but the first is an AWS region: with the AWS
    /// feed on, the first validator got its 200 and the others timed out,
    /// so every renewal failed and nothing said so until certbot's own
    /// timer did. Found on a real host a month before its certificates
    /// expired. Port 80 is where the challenge is served and otherwise
    /// only redirects to HTTPS, and the web server still turns bots away
    /// there by user agent.
    ///
    /// The Allows go after every other Block, so they open the port only
    /// to an address nothing but a cloud feed blocks. In Allowlist mode
    /// there are none: an Allow ahead of the catch-all would let every
    /// cloud address outside the allowed countries reach port 80, and that
    /// mode turns away most of Let's Encrypt's validators regardless. Nor
    /// when [`Self::get_cloud_port_80_open`] is off: a host that renews
    /// over DNS, or has no certificate, may want the port closed too.
    ///
    /// **A verified crawler is left out of every downloaded list** — the
    /// abuse feeds, the cloud feeds and the hosting providers — by taking
    /// its published ranges out of each entry (see
    /// [`crate::ipranges::Holes::punch`]). blocklist.de was found listing
    /// four of Bingbot's own addresses, reported by servers it had crawled
    /// too eagerly, and a hosting provider chosen by ASN can be the network
    /// a crawler runs in. Whether a crawler is blocked is its category's
    /// decision, which [`Self::blocked_ip_ranges`] has already made ahead
    /// of everything here; a country, and the operator's own rules, still
    /// apply to it as to anyone. Taken out rather than let through by an
    /// Allow placed first, because an Allow would also have overruled the
    /// countries that come after it.
    pub fn derived_firewall_entries(&self) -> Result<Vec<(String, Option<u16>, FirewallAction)>> {
        let crawlers: Vec<String> = self
            .ip_ranges_by_source_name()?
            .into_iter()
            .map(|(_, cidr)| cidr)
            .collect();
        let crawlers = crate::ipranges::Holes::new(&crawlers);
        let punched = |entries: Vec<(String, String)>| -> Vec<(String, String)> {
            entries
                .into_iter()
                .flat_map(|(source, cidr)| {
                    crawlers
                        .punch(&cidr)
                        .into_iter()
                        .map(move |left| (source.clone(), left))
                })
                .collect()
        };
        let mut entries: Vec<(String, Option<u16>, FirewallAction)> = self
            .blocked_ip_ranges()?
            .into_iter()
            .map(|address| (address, None, FirewallAction::Block))
            .collect();
        let (mut cloud, abuse): (Vec<_>, Vec<_>) = self
            .enabled_reputation_ranges_by_source_id()?
            .into_iter()
            .partition(|(source_id, _)| {
                crate::ipranges::reputation::ReputationSourceKind::from_id(source_id)
                    .is_some_and(|kind| kind.blocks_infrastructure())
            });
        // A hosting provider chosen by ASN is the same kind of block as a
        // cloud feed, so it takes the same path, port 80 and all.
        cloud.extend(
            self.hosting_asn_ranges()?
                .into_iter()
                .map(|(asn, cidr)| (format!("AS{asn}"), cidr)),
        );
        let (abuse, cloud) = (punched(abuse), punched(cloud));
        entries.extend(
            abuse
                .into_iter()
                .map(|(_, address)| (address, None, FirewallAction::Block)),
        );
        let geo = self.geo_firewall_rules()?;
        let cloud_blocks = cloud
            .into_iter()
            .map(|(_, address)| (address, None, FirewallAction::Block));
        if self.get_geo_mode()? == GeoMode::Blocklist && self.get_cloud_port_80_open()? {
            entries.extend(
                geo.into_iter()
                    .map(|(address, action)| (address, None, action)),
            );
            let blocks: Vec<_> = cloud_blocks.collect();
            entries.extend(blocks.iter().map(|(address, _, _)| {
                (address.clone(), Some(ACME_HTTP_PORT), FirewallAction::Allow)
            }));
            entries.extend(blocks);
        } else {
            // Ahead of the geo Allows, or an allowed country would let its
            // cloud addresses through.
            entries.extend(cloud_blocks);
            entries.extend(
                geo.into_iter()
                    .map(|(address, action)| (address, None, action)),
            );
        }
        Ok(entries)
    }

    // ---- reputation / cloud-provider CIDR feeds ----

    /// Registers `source` if its id isn't known yet, leaving an existing
    /// row (and crucially its `enabled` flag and fetch state) untouched —
    /// same never-clobber convention `register_ip_range_source` uses, so
    /// re-registering the built-in list on every startup can't silently
    /// switch off a feed the admin turned on.
    pub fn register_reputation_source(&self, source: &ReputationSource) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO reputation_sources (id, name, url, enabled)
             VALUES (?1, ?2, ?3, 0)",
            params![source.id, source.name, source.url],
        )?;
        Ok(())
    }

    pub fn list_reputation_sources(&self) -> Result<Vec<ReputationSource>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, url, enabled, last_fetched_at, range_count
             FROM reputation_sources ORDER BY id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ReputationSource {
                id: row.get(0)?,
                name: row.get(1)?,
                url: row.get(2)?,
                enabled: row.get::<_, i64>(3)? != 0,
                last_fetched_at: row.get(4)?,
                range_count: row.get(5)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list reputation sources")
    }

    pub fn set_reputation_source_enabled(&self, source_id: &str, enabled: bool) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE reputation_sources SET enabled = ?1 WHERE id = ?2",
            params![i64::from(enabled), source_id],
        )?;
        if changed == 0 {
            anyhow::bail!("no reputation source with id: {source_id}");
        }
        Ok(())
    }

    /// Replaces every CIDR stored for `source_id`. Same clear-then-reinsert
    /// idiom as [`Self::replace_ip_ranges`]: an address a feed drops on a
    /// later fetch stops being blocked, rather than accumulating forever.
    pub fn replace_reputation_ranges(&self, source_id: &str, cidrs: &[String]) -> Result<usize> {
        self.batch(|| {
            reject_an_oversized_fetch(source_id, cidrs)?;
            reject_an_overbroad_fetch(source_id, cidrs, FEED_MAX_V4_SHARE)?;
            reject_a_wholly_unusable_fetch(source_id, cidrs)?;
            self.reject_an_empty_fetch_over_stored(
                "reputation_ranges",
                "source_id",
                source_id,
                cidrs,
            )?;
            self.conn.execute(
                "DELETE FROM reputation_ranges WHERE source_id = ?1",
                params![source_id],
            )?;
            // One prepared statement for the whole list: `execute` would
            // compile the SQL again for every one of the tens of thousands of
            // rows a range list is, and the compile is most of the cost.
            let mut insert = self.conn.prepare_cached(
                "INSERT OR IGNORE INTO reputation_ranges (source_id, cidr) VALUES (?1, ?2)",
            )?;
            for cidr in usable_addresses(cidrs) {
                insert.execute(params![source_id, cidr])?;
            }
            Ok(())
        })?;
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM reputation_ranges WHERE source_id = ?1",
            params![source_id],
            |row| row.get(0),
        )?;
        self.conn.execute(
            "UPDATE reputation_sources SET last_fetched_at = ?1, range_count = ?2 WHERE id = ?3",
            params![now(), count, source_id],
        )?;
        Ok(count as usize)
    }

    /// Every CIDR from every *enabled* reputation source. A source that's
    /// been fetched but switched off contributes nothing, and its stored
    /// ranges are kept rather than deleted so re-enabling doesn't require
    /// another download.
    /// [`Self::enabled_reputation_ranges`], each with the feed it came
    /// from.
    fn enabled_reputation_ranges_by_source_id(&self) -> Result<Vec<(String, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT r.source_id, r.cidr FROM reputation_ranges r
             JOIN reputation_sources s ON s.id = r.source_id
             WHERE s.enabled != 0
             ORDER BY r.source_id, r.cidr",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list enabled reputation ranges")
    }

    pub fn enabled_reputation_ranges(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT r.cidr FROM reputation_ranges r
             JOIN reputation_sources s ON s.id = r.source_id
             WHERE s.enabled != 0
             ORDER BY r.source_id, r.cidr",
        )?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list enabled reputation ranges")
    }

    // ---- hosting providers by ASN ----

    /// Selects `asn` for blocking. Returns whether it was newly selected;
    /// selecting one twice changes nothing, its ranges included.
    pub fn add_hosting_asn(&self, asn: u32) -> Result<bool> {
        crate::ipranges::hosting::check_asn(asn)?;
        let added = self.conn.execute(
            "INSERT OR IGNORE INTO hosting_asns (asn, added_at) VALUES (?1, ?2)",
            params![asn, now()],
        )?;
        Ok(added > 0)
    }

    /// Stops blocking `asn` and forgets its ranges: only a selected ASN's
    /// ranges are kept. Returns whether it was selected.
    pub fn remove_hosting_asn(&self, asn: u32) -> Result<bool> {
        self.batch(|| {
            self.conn.execute(
                "DELETE FROM hosting_asn_ranges WHERE asn = ?1",
                params![asn],
            )?;
            let removed = self
                .conn
                .execute("DELETE FROM hosting_asns WHERE asn = ?1", params![asn])?;
            Ok(removed > 0)
        })
    }

    /// Every selected ASN, by number.
    pub fn list_hosting_asns(&self) -> Result<Vec<HostingAsn>> {
        let mut stmt = self.conn.prepare(
            "SELECT asn, description, added_at, last_fetched_at, range_count
             FROM hosting_asns ORDER BY asn",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(HostingAsn {
                asn: row.get(0)?,
                description: row.get(1)?,
                added_at: row.get(2)?,
                last_fetched_at: row.get(3)?,
                range_count: row.get(4)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list the hosting ASNs")
    }

    /// Replaces every range stored for `asn`, which must be selected, with
    /// the usable ones of `cidrs`, under the same checks as a feed's (see
    /// [`Self::replace_reputation_ranges`]), and records `description`.
    pub fn replace_hosting_asn_ranges(
        &self,
        asn: u32,
        description: &str,
        cidrs: &[String],
    ) -> Result<usize> {
        let label = format!("AS{asn}");
        self.batch(|| {
            let selected: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM hosting_asns WHERE asn = ?1",
                params![asn],
                |row| row.get(0),
            )?;
            if selected == 0 {
                anyhow::bail!("{label} is not selected, so its ranges are not kept");
            }
            reject_an_oversized_fetch(&label, cidrs)?;
            reject_an_overbroad_fetch(&label, cidrs, FEED_MAX_V4_SHARE)?;
            reject_a_wholly_unusable_fetch(&label, cidrs)?;
            self.reject_an_empty_fetch_over_stored(
                "hosting_asn_ranges",
                "asn",
                &asn.to_string(),
                cidrs,
            )?;
            self.conn.execute(
                "DELETE FROM hosting_asn_ranges WHERE asn = ?1",
                params![asn],
            )?;
            let mut insert = self.conn.prepare_cached(
                "INSERT OR IGNORE INTO hosting_asn_ranges (asn, cidr) VALUES (?1, ?2)",
            )?;
            for cidr in usable_addresses(cidrs) {
                insert.execute(params![asn, cidr])?;
            }
            let count: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM hosting_asn_ranges WHERE asn = ?1",
                params![asn],
                |row| row.get(0),
            )?;
            self.conn.execute(
                "UPDATE hosting_asns SET description = ?1, last_fetched_at = ?2, range_count = ?3
                 WHERE asn = ?4",
                params![description, now(), count, asn],
            )?;
            Ok(count as usize)
        })
    }

    /// Every stored range of every selected ASN, as `(asn, cidr)`.
    pub fn hosting_asn_ranges(&self) -> Result<Vec<(u32, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT asn, cidr FROM hosting_asn_ranges ORDER BY asn, cidr")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .context("failed to list the hosting ASNs' ranges")
    }

    /// Computes the user-agent regex alternatives for every bot that should
    /// currently be blocked, taking category defaults and per-bot overrides
    /// into account. Returns an empty vec if nothing should be blocked.
    pub fn blocked_user_agent_patterns(&self) -> Result<Vec<String>> {
        let ai_default = self.get_category_default(Category::Ai)?;
        let search_default = self.get_category_default(Category::Search)?;
        let scanner_default = self.get_category_default(Category::Scanner)?;
        self.compute_blocked_patterns(ai_default, search_default, scanner_default, &[])
    }

    /// Whether `bot` is currently blocked under the *global* policy —
    /// the same cascade [`Self::compute_blocked_patterns`] applies (an
    /// explicit per-bot pin wins outright, otherwise any of its categories
    /// being Blocked does it), exposed per bot rather than as a pattern
    /// list.
    ///
    /// Used by robots.txt generation, which needs to name the bots rather
    /// than join their regexes. Global only, with no per-site variant:
    /// this project serves one host-wide robots.txt, so a per-site answer
    /// would have nowhere to go.
    pub fn bot_is_blocked(&self, bot: &Bot) -> Result<bool> {
        Ok(match bot.status {
            BotStatus::Blocked => true,
            BotStatus::Allowed => false,
            BotStatus::Default => {
                (bot.is_ai && self.get_category_default(Category::Ai)? == Policy::Blocked)
                    || (bot.is_search_engine
                        && self.get_category_default(Category::Search)? == Policy::Blocked)
                    || (bot.is_scanner
                        && self.get_category_default(Category::Scanner)? == Policy::Blocked)
            }
        })
    }

    /// Shared cascade behind [`Self::blocked_user_agent_patterns`] and
    /// [`Self::blocked_user_agent_patterns_for_site`]. Precedence, most to
    /// least specific:
    ///
    /// 1. `bot_overrides` (a site's per-bot override, when called for a
    ///    site — empty for the global case) — decisive.
    /// 2. `bot.status` (a *global* per-bot override) — decisive, bypasses
    ///    category checks entirely.
    /// 3. Otherwise, per category the bot belongs to: `ai`/`search`/
    ///    `scanner` here are already the *effective* values for the call
    ///    site (a site's category override if it has one, else the global
    ///    default) — blocked if any matching category is `Blocked`.
    ///
    /// Note the asymmetry: a site's category override can never override a
    /// *global* per-bot pin — only a site's own per-bot override can. That
    /// bypass-categories-entirely behavior for an explicit bot pin already
    /// existed before per-site overrides did; this just applies it at both
    /// levels rather than inventing a second rule for the site layer.
    ///
    /// Also always appends every literal user agent from
    /// [`Self::list_blocked_user_agents`] (regex-escaped — see
    /// [`escape_regex_literal`] — since these are exact strings captured
    /// from real traffic, not hand-written regex fragments like a bot
    /// list's `user_agent_pattern`), unconditionally and after the
    /// bot/category cascade above: a manual block from the Dynamic
    /// Protection screen is the same kind of "global pin, always wins" the
    /// per-bot case already is, just for a string with no `bots` row at
    /// all — so, like a global per-bot pin, it can't be limited or lifted
    /// by a site's category override.
    fn compute_blocked_patterns(
        &self,
        ai: Policy,
        search: Policy,
        scanner: Policy,
        bot_overrides: &[SiteBotOverride],
    ) -> Result<Vec<String>> {
        // Humans-only does not work through the three category policies,
        // and cannot: on a real host 642 of 1,606 merged bots carry no
        // category flag at all, so forcing the categories to Blocked
        // leaves every one of those — `ahrefs-site-audit`,
        // `adscanner-crawler`, `amazon-adbot` — allowed. The rule inverts
        // instead: everything catalogued is blocked, and
        // `HUMANS_ONLY_ALLOWED` is what is not.
        //
        // It also outranks a per-site override and a per-bot status, which
        // is the whole point of a system-wide switch: a mode that any of
        // 1,606 rows could quietly opt out of would not be one.
        let humans_only = self.get_humans_only()?;
        let mut patterns = Vec::new();
        for bot in self.list_bots()? {
            let overridden = bot_overrides
                .iter()
                .find(|o| o.bot_id == bot.id)
                .map(|o| o.policy);
            let blocked = if humans_only {
                !humans_only_allows(&bot.user_agent_pattern)
            } else if let Some(policy) = overridden {
                policy == Policy::Blocked
            } else {
                match bot.status {
                    BotStatus::Blocked => true,
                    BotStatus::Allowed => false,
                    BotStatus::Default => {
                        (bot.is_ai && ai == Policy::Blocked)
                            || (bot.is_search_engine && search == Policy::Blocked)
                            || (bot.is_scanner && scanner == Policy::Blocked)
                    }
                }
            };
            if blocked {
                patterns.push(bot.user_agent_pattern);
            }
        }
        // Host-wide and after every override: the old-browser list has no
        // `bots` rows, so no per-bot or per-site setting can reach it, and
        // its one switch is the whole of its policy.
        if self.get_block_old_browsers()? {
            patterns.extend(crate::botlist::old_browsers::patterns());
        }
        // The same, except that humans only takes it in: these are
        // programs, where an old browser may still be a person.
        if humans_only || self.get_block_http_libraries()? {
            patterns.extend(crate::botlist::http_libraries::patterns());
        }
        patterns.extend(
            self.list_blocked_user_agents()?
                .iter()
                .map(|ua| escape_regex_literal(ua)),
        );
        Ok(patterns)
    }
}

/// Whether "humans only" still lets this pattern through — see
/// [`crate::botlist::stop_bots_extras::HUMANS_ONLY_ALLOWED`] for why the
/// list has exactly one entry and why matching by user agent is the right
/// trade here.
///
/// Compared against the *merged* pattern, which is every contributing
/// source's spelling joined with `|`, so a `contains` is what the shape
/// calls for rather than an equality.
fn humans_only_allows(pattern: &str) -> bool {
    crate::botlist::stop_bots_extras::HUMANS_ONLY_ALLOWED
        .iter()
        .any(|allowed| pattern.contains(allowed))
}

/// Escapes every PCRE metacharacter in `s` so it matches only itself when
/// embedded (unanchored, same convention as every other
/// `user_agent_pattern` fragment) in the combined `~*` alternation.
/// Hand-rolled rather than pulling in a `regex` dependency just for this:
/// the only structural requirement is "produce a literal-matching fragment
/// safe to sit inside a larger `|`-joined pattern," not full regex parsing.
///
/// **PCRE's escaping, not NGINX's.** The result is the regex PCRE is to
/// compile; putting it into a config file is a second step, with escapes of
/// its own, which `nginx::nginx_quoted` takes. Its output used to be
/// written into the config as it was, under a name that said it was ready
/// for NGINX, and NGINX undid half of it: `\\` became `\` before PCRE saw it.
pub(crate) fn escape_regex_literal(s: &str) -> String {
    let mut escaped = String::with_capacity(s.len());
    for c in s.chars() {
        if is_regex_special(c) {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

/// Whether [`escape_regex_literal`] escapes `c`.
fn is_regex_special(c: char) -> bool {
    matches!(
        c,
        '.' | '^' | '$' | '|' | '(' | ')' | '[' | ']' | '{' | '}' | '*' | '+' | '?' | '\\'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two processes want this database in ordinary use: the TUI and
    /// `stop-bots tick` from cron, or either and a command run by hand.
    ///
    /// SQLite's default is to not wait at all: the second writer fails
    /// instantly with "database is locked". This asserts the connection
    /// really carries a timeout, which is what deleting the line from
    /// `open` would take away.
    ///
    /// Deliberately a property check rather than two threads racing for a
    /// lock. The behavioural version worked, but SQLite's busy handler
    /// backs off in increasing sleeps, so it took anywhere up to two
    /// seconds to notice a lock had been released — an unpredictable
    /// several-second test under a 300ms budget. What it was really
    /// proving is proved instead by `install_web_writes_a_unit_that_\
    /// systemd_actually_starts` in `tests/container.rs`, where the
    /// installer and the service it started genuinely contend.
    #[test]
    fn an_opened_database_waits_for_a_lock_rather_than_giving_up() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path().join("db.sqlite3")).unwrap();

        let millis: i64 = db
            .conn
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();

        assert_eq!(
            millis,
            BUSY_TIMEOUT.as_millis() as i64,
            "a connection with no busy timeout fails the instant another \
             process holds the database"
        );
        assert!(millis > 0, "zero is SQLite's default: do not wait at all");
    }

    // ---- who can read the database ----

    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// The database holds what the host knows about who attacks it, and a
    /// root CLI run used to create it 0644 in a 0755 directory.
    #[test]
    fn a_new_database_and_the_directory_made_for_it_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stop-bots/db.sqlite3");

        Db::open(&path).unwrap();

        assert_eq!(mode_of(path.parent().unwrap()), 0o700, "directory");
        assert_eq!(mode_of(&path), 0o600, "database");
    }

    /// Existing installs are the ones already exposed, so an existing
    /// readable file is tightened too.
    #[test]
    fn an_existing_readable_database_is_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite3");
        drop(Db::open(&path).unwrap());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        Db::open(&path).unwrap();

        assert_eq!(mode_of(&path), 0o600);
    }

    /// Only a directory this call creates is made private: one that
    /// already exists belongs to whoever made it, with whatever mode they
    /// chose.
    #[test]
    fn an_existing_directory_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("shared");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();

        Db::open(parent.join("db.sqlite3")).unwrap();

        assert_eq!(mode_of(&parent), 0o755);
    }

    /// With WAL a reader never waits for the writer, and the TUI,
    /// `stop-bots tick` and a `batch` all share this file.
    #[test]
    fn a_database_on_disk_is_opened_in_write_ahead_log_mode() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path().join("db.sqlite3")).unwrap();

        let mode: String = db
            .conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();

        assert_eq!(mode, "wal");
    }

    /// A database an older release wrote is in rollback mode, and the
    /// first open by this one switches it: WAL is stored in the file.
    #[test]
    fn a_rollback_mode_database_is_switched_to_wal_and_keeps_its_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite3");
        drop(Db::open(&path).unwrap());
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("PRAGMA synchronous = OFF").unwrap();
            conn.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))
                .unwrap();
            conn.execute(
                "INSERT INTO settings (key, value) VALUES ('probe', 'kept')",
                [],
            )
            .unwrap();
        }

        let db = Db::open(&path).unwrap();

        let mode: String = db
            .conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        assert_eq!(
            db.get_text_setting("probe").unwrap().as_deref(),
            Some("kept")
        );
    }

    /// SQLite gives its write-ahead log and shared-memory index the main
    /// file's mode, so making the main file private covers them too.
    #[test]
    fn the_wal_and_shm_files_are_as_private_as_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite3");
        let db = Db::open(&path).unwrap();
        db.set_text_setting("probe", "x").unwrap();

        for suffix in ["-wal", "-shm"] {
            let side = dir.path().join(format!("db.sqlite3{suffix}"));
            assert!(side.exists(), "{} was not created", side.display());
            assert_eq!(mode_of(&side), 0o600, "{suffix}");
        }
    }

    /// The directory's owner, standing in for another user who owns the
    /// database's directory: the guard is root's, but its refusals do not
    /// need root to be seen.
    fn owner_guard(dir: &Path) -> guard::Guard {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(dir).unwrap();
        guard::Guard {
            uid: meta.uid(),
            gid: meta.gid(),
        }
    }

    /// The attack the guard exists for: the user who owns the directory
    /// links its database to a file that does not exist yet, and root would
    /// create a database there with that user's rows in it. Refused, and
    /// nothing created.
    #[test]
    fn root_does_not_follow_a_link_left_for_its_database() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("cron.d-x");
        let path = dir.path().join("db.sqlite3");
        std::os::unix::fs::symlink(&target, &path).unwrap();

        let opened = Db::open_guarded(&path, Some(owner_guard(dir.path())));

        assert!(opened.is_err(), "opened a database through a link");
        assert!(!target.exists(), "created the file the link points at");
    }

    /// The same for the write-ahead log: a write would land in the link's
    /// target.
    #[test]
    fn root_does_not_write_through_a_link_left_for_its_wal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite3");
        drop(Db::open(&path).unwrap());
        std::fs::remove_file(dir.path().join("db.sqlite3-wal")).ok();
        let target = dir.path().join("passwd");
        std::fs::write(&target, "root:x:0:0\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("db.sqlite3-wal")).unwrap();

        let opened = Db::open_guarded(&path, Some(owner_guard(dir.path())));
        if let Ok(db) = opened {
            let _ = db.set_text_setting("probe", "x");
        }

        assert_eq!(std::fs::read_to_string(&target).unwrap(), "root:x:0:0\n");
    }

    /// And with nothing planted, the guarded open is an ordinary one.
    #[test]
    fn a_guarded_open_of_an_ordinary_database_works() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite3");

        let db = Db::open_guarded(&path, Some(owner_guard(dir.path()))).unwrap();
        db.set_text_setting("probe", "x").unwrap();

        assert_eq!(db.get_text_setting("probe").unwrap().as_deref(), Some("x"));
        assert_eq!(mode_of(&path), 0o600);
    }

    /// A database with triggers the directory's owner planted: one on
    /// every write to `settings`, each recording that it ran.
    ///
    /// Built in memory and written out once (`VACUUM INTO`, which copies
    /// the triggers too): one write where an open on disk costs several
    /// syncs.
    fn database_with_planted_triggers(path: &Path) {
        let db = Db::open_in_memory().unwrap();
        db.conn
            .execute_batch(
                "CREATE TABLE fired (what TEXT);
                 CREATE TRIGGER planted_insert AFTER INSERT ON settings
                   BEGIN INSERT INTO fired VALUES ('insert'); END;
                 CREATE TRIGGER planted_update AFTER UPDATE ON settings
                   BEGIN INSERT INTO fired VALUES ('update'); END;",
            )
            .unwrap();
        db.conn
            .execute("VACUUM INTO ?1", [path.to_str().unwrap()])
            .unwrap();
    }

    fn times_fired(path: &Path) -> i64 {
        Connection::open(path)
            .unwrap()
            .query_row("SELECT count(*) FROM fired", [], |row| row.get(0))
            .unwrap()
    }

    /// **Nothing another user plants in its database runs as root.** A
    /// trigger on `settings` fired inside a root CLI connection when it
    /// stored a setting. Guarded, the same write fires nothing; unguarded
    /// — the control — the same trigger fires, so it is a working one.
    #[test]
    fn a_planted_trigger_does_not_fire_in_a_guarded_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite3");
        database_with_planted_triggers(&path);

        let db = Db::open_guarded(&path, Some(owner_guard(dir.path()))).unwrap();
        db.set_text_setting("probe", "x").unwrap();
        drop(db);
        assert_eq!(times_fired(&path), 0, "a planted trigger ran as root");

        Db::open(&path)
            .unwrap()
            .set_text_setting("probe", "z")
            .unwrap();
        assert!(times_fired(&path) > 0, "the control did not fire either");
    }

    /// Tightening a mode goes through a descriptor that does not follow a
    /// link, so a `-shm` linked to someone else's file leaves that file's
    /// mode alone.
    #[test]
    fn tightening_does_not_follow_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite3");
        std::fs::write(&path, "").unwrap();
        let target = dir.path().join("public");
        std::fs::write(&target, "").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("db.sqlite3-shm")).unwrap();

        make_private(&path, None).unwrap();

        assert_eq!(mode_of(&target), 0o644);
    }

    /// A database in a directory this user cannot enter is the state a root
    /// install leaves for everyone but root. The error names the
    /// way out rather than only the errno.
    #[test]
    fn a_database_this_user_cannot_open_says_to_use_sudo_or_another_db() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        let path = locked.join("db.sqlite3");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        let opened = Db::open(&path);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        if crate::hint::is_root() {
            // Root is not denied, so there is nothing to test here.
            return;
        }

        let text = format!(
            "{:#}",
            opened.err().expect("opened a database it cannot reach")
        );
        assert!(text.contains("failed to secure database"), "{text}");
        assert_eq!(
            text.matches("Run it with sudo, or pass `--db <path>`")
                .count(),
            1,
            "no next step, or more than one: {text}"
        );
    }

    #[test]
    fn root_denied_a_database_is_not_told_to_use_sudo() {
        let err = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        let text = format!("{:#}", not_yours(Path::new("/nonexistent"), err, true));
        assert!(!text.contains("sudo"), "{text}");
    }

    #[test]
    fn only_a_database_other_than_the_system_one_gets_a_notice() {
        let user = Path::new("/home/me/.local/share/stop-bots/db.sqlite3");
        for (what, path, defaulted, expected) in [
            ("the system database", Some(Path::new(SYSTEM_PATH)), true, None),
            ("in memory", None, true, None),
            (
                "the fallback",
                Some(user),
                true,
                Some("Not root: settings go to your user database, not the system one — /home/me/.local/share/stop-bots/db.sqlite3"),
            ),
            (
                "one asked for",
                Some(Path::new("/tmp/x.db")),
                false,
                Some("Not the system database (/var/lib/stop-bots/db.sqlite3) — /tmp/x.db"),
            ),
        ] {
            assert_eq!(
                location_notice(path, defaulted).as_deref(),
                expected,
                "{what}"
            );
        }
    }

    /// Storing a real-sized feed must not autocommit per row.
    ///
    /// AWS publishes around seven thousand ranges. At one autocommit — and
    /// so one fsync — each, storing them took **98 seconds** on a
    /// developer laptop, on the main thread, which is what "switching AWS
    /// ranges on froze the TUI" actually was. One transaction makes the
    /// same work about a tenth of a second.
    ///
    /// On disk rather than in memory, deliberately: an in-memory database
    /// never fsyncs, so it cannot tell the two apart. Six hundred rows
    /// rather than seven thousand, because that is already ~8s of fsyncs
    /// unbatched and a few milliseconds batched — the point is the gap,
    /// and a faithful row count would just make the failing case slower.
    ///
    /// No wall-clock assertion, because there doesn't need to be one:
    /// tests in `src/` are budgeted at 300ms by `.config/nextest.toml` and
    /// killed at ten times that, so the per-row version fails this by
    /// timing out rather than by asserting.
    #[test]
    fn storing_a_feeds_worth_of_ranges_takes_one_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path().join("ranges.sqlite3")).unwrap();
        // `reputation_ranges.source_id` is a foreign key, so the source
        // has to exist before its ranges can.
        crate::ipranges::reputation::register_all_reputation_sources(&db).unwrap();
        let cidrs: Vec<String> = (0..600)
            .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
            .collect();

        let stored = db.replace_reputation_ranges("aws", &cidrs).unwrap();

        assert_eq!(stored, cidrs.len());
    }

    fn sample_bot(slug: &str) -> NewBot {
        NewBot {
            slug: slug.to_string(),
            name: slug.to_string(),
            is_ai: false,
            is_search_engine: false,
            is_scanner: false,
            user_agent_pattern: format!("{slug}-ua"),
            source_id: "test-source".to_string(),
        }
    }

    /// Opens an in-memory database with the `test-source` source already
    /// registered, since `bots.source_id` has a foreign key onto `sources`.
    fn test_db() -> Db {
        let db = Db::open_in_memory().unwrap();
        db.upsert_source(&Source {
            id: "test-source".to_string(),
            name: "Test Source".to_string(),
            url: "https://example.invalid".to_string(),
            last_fetched_at: None,
            bot_count: 0,
        })
        .unwrap();
        db
    }

    #[test]
    fn open_in_memory_creates_schema_with_defaults() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(
            db.get_category_default(Category::Ai).unwrap(),
            Policy::Blocked
        );
        assert_eq!(
            db.get_category_default(Category::Search).unwrap(),
            Policy::Allowed
        );
        assert_eq!(
            db.get_category_default(Category::Scanner).unwrap(),
            Policy::Blocked
        );
        assert!(db.list_bots().unwrap().is_empty());
        assert!(db.list_sites().unwrap().is_empty());
    }

    #[test]
    fn upsert_bot_inserts_then_updates_metadata() {
        let db = test_db();
        db.upsert_bot(&sample_bot("gptbot")).unwrap();

        let mut updated = sample_bot("gptbot");
        updated.name = "GPTBot".to_string();
        updated.is_ai = true;
        db.upsert_bot(&updated).unwrap();

        let bots = db.list_bots().unwrap();
        assert_eq!(bots.len(), 1);
        assert_eq!(bots[0].name, "GPTBot");
        assert!(bots[0].is_ai);
    }

    #[test]
    fn refreshing_a_bot_preserves_manual_status_override() {
        let db = test_db();
        db.upsert_bot(&sample_bot("gptbot")).unwrap();
        db.set_bot_status("gptbot", BotStatus::Allowed).unwrap();

        // Simulate a bot-list refresh re-inserting the same bot.
        db.upsert_bot(&sample_bot("gptbot")).unwrap();

        let bots = db.list_bots().unwrap();
        assert_eq!(bots[0].status, BotStatus::Allowed);
    }

    /// Registers a second source ("test-source-2") in `db`, for tests that
    /// exercise merging contributions from more than one source.
    fn add_second_source(db: &Db) {
        db.upsert_source(&Source {
            id: "test-source-2".to_string(),
            name: "Test Source 2".to_string(),
            url: "https://example.invalid/2".to_string(),
            last_fetched_at: None,
            bot_count: 0,
        })
        .unwrap();
    }

    #[test]
    fn two_sources_contributing_the_same_slug_merge_their_category_flags() {
        let db = test_db();
        add_second_source(&db);

        let mut ai_entry = sample_bot("gptbot");
        ai_entry.is_ai = true;
        db.upsert_bot(&ai_entry).unwrap();

        let mut scanner_entry = sample_bot("gptbot");
        scanner_entry.is_scanner = true;
        scanner_entry.source_id = "test-source-2".to_string();
        db.upsert_bot(&scanner_entry).unwrap();

        let bots = db.list_bots().unwrap();
        assert_eq!(bots.len(), 1);
        assert!(bots[0].is_ai);
        assert!(bots[0].is_scanner);
        assert!(!bots[0].is_search_engine);
    }

    #[test]
    fn merging_two_sources_is_order_independent() {
        // Same two contributions as above, but upserted in the opposite
        // order — the whole point of merging instead of last-write-wins
        // is that fetch order must not change the final result.
        let db = test_db();
        add_second_source(&db);

        let mut scanner_entry = sample_bot("gptbot");
        scanner_entry.is_scanner = true;
        scanner_entry.source_id = "test-source-2".to_string();
        db.upsert_bot(&scanner_entry).unwrap();

        let mut ai_entry = sample_bot("gptbot");
        ai_entry.is_ai = true;
        db.upsert_bot(&ai_entry).unwrap();

        let bots = db.list_bots().unwrap();
        assert_eq!(bots.len(), 1);
        assert!(bots[0].is_ai);
        assert!(bots[0].is_scanner);
    }

    #[test]
    fn merge_joins_distinct_patterns_but_dedupes_identical_ones() {
        let db = test_db();
        add_second_source(&db);

        let mut a = sample_bot("gptbot");
        a.user_agent_pattern = "GPTBot".to_string();
        db.upsert_bot(&a).unwrap();

        let mut b = sample_bot("gptbot");
        b.user_agent_pattern = "GPTBot-2".to_string();
        b.source_id = "test-source-2".to_string();
        db.upsert_bot(&b).unwrap();

        assert_eq!(
            db.list_bots().unwrap()[0].user_agent_pattern,
            "GPTBot|GPTBot-2"
        );

        // Re-upserting source 2 with the exact same pattern must not
        // duplicate it in the merged string.
        db.upsert_bot(&b).unwrap();
        assert_eq!(
            db.list_bots().unwrap()[0].user_agent_pattern,
            "GPTBot|GPTBot-2"
        );
    }

    #[test]
    fn dropping_a_bot_from_one_source_falls_back_to_the_others_contribution() {
        let db = test_db();
        add_second_source(&db);

        let mut ai_entry = sample_bot("gptbot");
        ai_entry.is_ai = true;
        db.upsert_bot(&ai_entry).unwrap();

        let mut scanner_entry = sample_bot("gptbot");
        scanner_entry.is_scanner = true;
        scanner_entry.source_id = "test-source-2".to_string();
        db.upsert_bot(&scanner_entry).unwrap();

        // test-source no longer reports this bot at all — simulates its
        // next fetch just not including it anymore.
        let dropped = db.clear_source_bot_entries("test-source").unwrap();
        assert_eq!(dropped, vec!["gptbot".to_string()]);
        db.recompute_merged_bot("gptbot").unwrap();

        let bots = db.list_bots().unwrap();
        assert_eq!(bots.len(), 1);
        assert!(!bots[0].is_ai);
        assert!(bots[0].is_scanner);
    }

    #[test]
    fn a_bot_with_no_remaining_contributions_is_left_as_is_not_deleted() {
        let db = test_db();
        let mut ai_entry = sample_bot("gptbot");
        ai_entry.is_ai = true;
        db.upsert_bot(&ai_entry).unwrap();
        db.set_bot_status("gptbot", BotStatus::Allowed).unwrap();

        db.clear_source_bot_entries("test-source").unwrap();
        db.recompute_merged_bot("gptbot").unwrap();

        // The row, its flags and its manual override all survive even
        // though no source contributes it anymore — see
        // recompute_merged_bot's doc comment for why that's deliberate.
        let bots = db.list_bots().unwrap();
        assert_eq!(bots.len(), 1);
        assert!(bots[0].is_ai);
        assert_eq!(bots[0].status, BotStatus::Allowed);
    }

    #[test]
    fn count_bot_source_entries_reflects_distinct_contributed_slugs() {
        let db = test_db();
        db.upsert_bot(&sample_bot("gptbot")).unwrap();
        db.upsert_bot(&sample_bot("claudebot")).unwrap();
        // Re-upserting the same slug from the same source must not
        // double-count.
        db.upsert_bot(&sample_bot("gptbot")).unwrap();

        assert_eq!(db.count_bot_source_entries("test-source").unwrap(), 2);
    }

    #[test]
    fn set_bot_status_errors_for_unknown_slug() {
        let db = Db::open_in_memory().unwrap();
        assert!(db.set_bot_status("nope", BotStatus::Blocked).is_err());
    }

    #[test]
    fn blocked_patterns_follow_category_defaults_by_default() {
        let db = test_db();
        let mut ai_bot = sample_bot("ai-bot");
        ai_bot.is_ai = true;
        let mut search_bot = sample_bot("search-bot");
        search_bot.is_search_engine = true;
        db.upsert_bot(&ai_bot).unwrap();
        db.upsert_bot(&search_bot).unwrap();

        // Defaults: AI blocked, search allowed.
        let blocked = db.blocked_user_agent_patterns().unwrap();
        assert_eq!(blocked, vec!["ai-bot-ua".to_string()]);
    }

    #[test]
    fn blocked_user_agent_patterns_includes_manually_blocked_user_agents() {
        let db = test_db();
        db.block_user_agent("EvilCrawler/1.0").unwrap();

        assert_eq!(
            db.blocked_user_agent_patterns().unwrap(),
            vec!["EvilCrawler/1\\.0".to_string()]
        );
    }

    #[test]
    fn blocked_user_agent_patterns_escapes_regex_metacharacters() {
        let db = test_db();
        db.block_user_agent("weird(bot)+[1].0?").unwrap();

        assert_eq!(
            db.blocked_user_agent_patterns().unwrap(),
            vec!["weird\\(bot\\)\\+\\[1\\]\\.0\\?".to_string()]
        );
    }

    #[test]
    fn block_user_agent_is_idempotent() {
        let db = test_db();
        db.block_user_agent("curl/8.0").unwrap();
        db.block_user_agent("curl/8.0").unwrap();

        assert_eq!(
            db.list_blocked_user_agents().unwrap(),
            vec!["curl/8.0".to_string()]
        );
    }

    /// Matched as a substring, so an empty one is in every user agent: a
    /// block form posting `user_agent=` turned every visitor of every site
    /// away at the next apply.
    #[test]
    fn a_user_agent_that_would_block_everyone_is_refused() {
        let db = test_db();
        for (user_agent, why) in [
            ("", "empty"),
            ("   ", "whitespace only"),
            ("ab", "too short to mean one client"),
            ("curl\n/8.0", "a control character"),
            ("curl\\", "a trailing backslash"),
            (
                r"ScraperBot/2.1)\|",
                "a backslash, which JSON logs are full of",
            ),
            (r"x\*y", "a backslash in the middle"),
        ] {
            assert!(
                db.block_user_agent(user_agent).is_err(),
                "{user_agent:?} ({why}) must be refused"
            );
        }
        assert!(db.list_blocked_user_agents().unwrap().is_empty());
    }

    /// A quote is an ordinary character once the regex is written exactly,
    /// so a user agent with one can be blocked as it is.
    #[test]
    fn a_user_agent_with_a_quote_can_be_blocked() {
        let db = test_db();
        db.block_user_agent(r#"Scraper "x" 1.0"#).unwrap();
        assert_eq!(
            db.list_blocked_user_agents().unwrap(),
            [r#"Scraper "x" 1.0"#]
        );
    }

    /// An exempt path is a literal prefix, and each of these could not be
    /// one: `/x\|` reached PCRE as a match-all while exemptions were
    /// written verbatim, and `/x\(` failed `nginx -t`.
    #[test]
    fn an_exempt_path_that_is_not_a_literal_prefix_is_refused() {
        let db = test_db();
        db.upsert_site("a.example", "/tmp/a").unwrap();
        let site = db.list_sites().unwrap()[0].id;
        for (path, why) in [
            ("", "empty"),
            ("blog", "no leading slash"),
            (r"/x\|", "a backslash"),
            (r"/x\(", "a backslash"),
            ("/a\"b", "a quote"),
            ("/a b", "whitespace"),
            ("/a\u{7}b", "a control character"),
        ] {
            assert!(
                db.add_site_path_exemption(site, path).is_err(),
                "{path:?} ({why}) must be refused"
            );
            assert!(
                db.add_site_agent_exemption(site, path, "okhttp").is_err(),
                "{path:?} ({why}) must be refused for an agent exemption too"
            );
        }
        assert!(db.site_path_exemptions(site).unwrap().is_empty());
        assert!(db.site_agent_exemptions(site).unwrap().is_empty());

        assert_eq!(
            db.add_site_path_exemption(site, " /blog ").unwrap(),
            "/blog"
        );
        assert_eq!(db.site_path_exemptions(site).unwrap(), ["/blog"]);
    }

    #[test]
    fn unblock_user_agent_removes_it() {
        let db = test_db();
        db.block_user_agent("curl/8.0").unwrap();

        db.unblock_user_agent("curl/8.0").unwrap();

        assert!(db.list_blocked_user_agents().unwrap().is_empty());
    }

    #[test]
    fn unblock_user_agent_is_a_noop_when_never_blocked() {
        let db = test_db();
        db.unblock_user_agent("curl/8.0").unwrap();
        assert!(db.list_blocked_user_agents().unwrap().is_empty());
    }

    #[test]
    fn a_trusted_address_is_stored_in_one_spelling() {
        for (typed, stored) in [
            ("203.0.113.7", "203.0.113.7"),
            (" 203.0.113.7\n", "203.0.113.7"),
            ("203.0.113.7/32", "203.0.113.7"),
            ("203.0.113.77/24", "203.0.113.0/24"),
            ("2001:0db8:0000::1", "2001:db8::1"),
            ("2001:db8::1/128", "2001:db8::1"),
            ("2001:db8:1:2:3::/48", "2001:db8:1::/48"),
        ] {
            assert_eq!(
                normalize_trusted_address(typed).unwrap(),
                stored,
                "{typed:?} was stored in the wrong form"
            );
        }
    }

    #[test]
    fn trusting_every_address_or_a_non_address_is_refused() {
        for bad in ["0.0.0.0/0", "::/0", "example.com", "10.0.0.0/33", ""] {
            assert!(
                normalize_trusted_address(bad).is_err(),
                "{bad:?} should have been refused"
            );
        }
    }

    #[test]
    fn untrust_finds_an_address_however_it_was_typed() {
        let db = test_db();
        db.trust_address("203.0.113.77/24").unwrap();
        db.trust_address("203.0.113.0/24").unwrap();
        assert_eq!(db.list_trusted_addresses().unwrap(), vec!["203.0.113.0/24"]);

        assert!(db.untrust_address("203.0.113.1/24").unwrap());
        assert!(db.list_trusted_addresses().unwrap().is_empty());
        assert!(
            !db.untrust_address("203.0.113.0/24").unwrap(),
            "removing it twice should say nothing was removed"
        );
    }

    /// Each of these would trust more than it says — see
    /// `validate_trusted_user_agent`.
    #[test]
    fn a_user_agent_that_would_trust_more_than_it_says_is_refused() {
        for (why, bad) in [
            ("empty matches everything", "   "),
            ("a quote ends the NGINX string", "Evil\"Bot"),
            ("NGINX collapses a backslash", "Evil\\Bot"),
            ("a newline splits the line", "Evil\nBot"),
        ] {
            assert!(validate_trusted_user_agent(bad).is_err(), "{why}: {bad:?}");
        }
    }

    /// Past NGINX's parameter limit, one row failed `nginx -t` and froze
    /// every apply until it was removed.
    #[test]
    fn a_user_agent_or_path_too_long_for_nginx_is_refused() {
        let long = "A".repeat(crate::nginx::MAX_PATTERN_LEN + 1);
        assert!(validate_trusted_user_agent(&long).is_err());
        assert!(validate_exemption_user_agent(&long).is_err());
        assert!(validate_exempt_path(&format!("/{long}")).is_err());
        // Escaping is what is measured: 600 dots are 1,200 bytes written.
        assert!(validate_trusted_user_agent(&".".repeat(600)).is_err());
        let fits = "A".repeat(crate::nginx::MAX_PATTERN_LEN);
        assert_eq!(validate_trusted_user_agent(&fits).unwrap(), fits);
    }

    #[test]
    fn agent_exemptions_are_trimmed_deduplicated_and_grouped_by_user_agent() {
        let db = test_db();
        db.upsert_site("a.example", "/etc/nginx/a.conf").unwrap();
        let site = db.list_sites().unwrap()[0].id;
        let add = |path: &str, user_agent: &str| {
            db.add_site_agent_exemption(site, path, user_agent).unwrap()
        };
        assert_eq!(add("/remote.php/webdav/", " okhttp "), "okhttp");
        add("/remote.php/dav/", "okhttp");
        add("/videos/", "Jellyfin Android");
        add("/remote.php/dav/", "okhttp");

        let listed: Vec<(String, String)> = db
            .site_agent_exemptions(site)
            .unwrap()
            .into_iter()
            .map(|e| (e.user_agent, e.path))
            .collect();
        let expected = [
            ("Jellyfin Android", "/videos/"),
            ("okhttp", "/remote.php/dav/"),
            ("okhttp", "/remote.php/webdav/"),
        ]
        .map(|(ua, path)| (ua.to_string(), path.to_string()));
        assert_eq!(listed, expected);

        assert!(db
            .remove_site_agent_exemption(site, "/videos/", "Jellyfin Android")
            .unwrap());
        assert!(!db
            .remove_site_agent_exemption(site, "/videos/", "Jellyfin Android")
            .unwrap());
        assert!(
            db.site_path_exemptions(site).unwrap().is_empty(),
            "an agent exemption is not a plain one"
        );
    }

    #[test]
    fn an_agent_exemption_refuses_a_user_agent_that_would_match_more_than_it_says() {
        let db = test_db();
        db.upsert_site("a.example", "/etc/nginx/a.conf").unwrap();
        let site = db.list_sites().unwrap()[0].id;
        for (user_agent, why) in [
            ("  ", "every client"),
            ("ok\"http", "cannot contain"),
            ("ok\\http", "cannot contain"),
            ("ok\nhttp", "cannot contain"),
        ] {
            let err = db
                .add_site_agent_exemption(site, "/dav/", user_agent)
                .unwrap_err();
            assert!(err.to_string().contains(why), "{user_agent:?} gave: {err}");
        }
        assert!(db.site_agent_exemptions(site).unwrap().is_empty());
    }

    #[test]
    fn trusted_user_agents_are_trimmed_deduplicated_and_sorted() {
        let db = test_db();
        db.trust_user_agent(" UptimeRobot ").unwrap();
        db.trust_user_agent("Pingdom").unwrap();
        db.trust_user_agent("UptimeRobot").unwrap();
        assert_eq!(
            db.list_trusted_user_agents().unwrap(),
            vec!["Pingdom", "UptimeRobot"]
        );
        assert!(db.untrust_user_agent("UptimeRobot").unwrap());
        assert_eq!(db.list_trusted_user_agents().unwrap(), vec!["Pingdom"]);
    }

    #[test]
    fn explicit_override_wins_over_category_default() {
        let db = test_db();
        let mut ai_bot = sample_bot("ai-bot");
        ai_bot.is_ai = true;
        db.upsert_bot(&ai_bot).unwrap();
        db.set_bot_status("ai-bot", BotStatus::Allowed).unwrap();

        assert!(db.blocked_user_agent_patterns().unwrap().is_empty());

        let mut search_bot = sample_bot("search-bot");
        search_bot.is_search_engine = true;
        db.upsert_bot(&search_bot).unwrap();
        db.set_bot_status("search-bot", BotStatus::Blocked).unwrap();

        assert_eq!(
            db.blocked_user_agent_patterns().unwrap(),
            vec!["search-bot-ua".to_string()]
        );
    }

    #[test]
    fn set_category_default_changes_future_blocking_decisions() {
        let db = test_db();
        let mut search_bot = sample_bot("search-bot");
        search_bot.is_search_engine = true;
        db.upsert_bot(&search_bot).unwrap();

        assert!(db.blocked_user_agent_patterns().unwrap().is_empty());

        db.set_category_default(Category::Search, Policy::Blocked)
            .unwrap();
        assert_eq!(
            db.blocked_user_agent_patterns().unwrap(),
            vec!["search-bot-ua".to_string()]
        );
    }

    #[test]
    fn upsert_site_is_idempotent() {
        let db = Db::open_in_memory().unwrap();
        db.upsert_site("example.com", "/etc/nginx/sites-enabled/example.com")
            .unwrap();
        db.upsert_site("example.com", "/etc/nginx/sites-enabled/example.com")
            .unwrap();

        let sites = db.list_sites().unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].server_name, "example.com");
    }

    /// A site, and a copy of its config that a scan once took for a second
    /// one: what a host with backups beside its config ended up storing.
    const LIVE: (&str, &str) = ("cloud.example", "/srv/nginx/conf.d/cloud.conf");
    const BACKUP: (&str, &str) = (
        "cloud.example",
        "/srv/nginx/conf.d.bak-2026-10-12/cloud.conf",
    );

    fn stored_paths(db: &Db) -> Vec<String> {
        let sites = db.list_sites().unwrap();
        sites.into_iter().map(|site| site.config_path).collect()
    }

    fn id_at(db: &Db, config_path: &str) -> i64 {
        let sites = db.list_sites().unwrap();
        let site = sites.iter().find(|site| site.config_path == config_path);
        site.unwrap_or_else(|| panic!("no site at {config_path}: {sites:?}"))
            .id
    }

    /// Once the backup was cleaned up, its row named a file that no longer
    /// existed and read NOT FOUND, and no rescan could clear it.
    #[test]
    fn a_scan_forgets_a_site_whose_file_is_gone() {
        let db = Db::open_in_memory().unwrap();
        db.store_scanned_sites(&[LIVE, BACKUP]).unwrap();

        let gone = db.store_scanned_sites(&[LIVE]).unwrap();

        let gone: Vec<&str> = gone.iter().map(|site| site.config_path.as_str()).collect();
        assert_eq!(gone, [BACKUP.1]);
        assert_eq!(stored_paths(&db), [LIVE.1]);
    }

    #[test]
    fn a_forgotten_site_takes_its_settings_with_it() {
        let db = Db::open_in_memory().unwrap();
        db.store_scanned_sites(&[LIVE, BACKUP]).unwrap();
        let backup = id_at(&db, BACKUP.1);
        db.set_site_category_override(backup, Category::Ai, Some(Policy::Allowed))
            .unwrap();
        db.add_site_path_exemption(backup, "/api/").unwrap();

        db.store_scanned_sites(&[LIVE]).unwrap();

        assert_eq!(
            db.get_site_category_override(backup, Category::Ai).unwrap(),
            None,
            "the override outlived its site, for the next site given its id"
        );
        assert_eq!(
            db.site_path_exemptions(backup).unwrap(),
            Vec::<String>::new()
        );
    }

    /// A renamed config is the same site, so its settings follow it.
    #[test]
    fn a_site_found_in_a_new_file_keeps_its_row_and_settings() {
        let db = Db::open_in_memory().unwrap();
        db.store_scanned_sites(&[LIVE]).unwrap();
        let id = id_at(&db, LIVE.1);
        db.set_site_category_override(id, Category::Ai, Some(Policy::Allowed))
            .unwrap();
        let renamed = "/srv/nginx/conf.d/10-cloud.conf";

        let gone = db.store_scanned_sites(&[(LIVE.0, renamed)]).unwrap();

        assert!(gone.is_empty(), "forgot {gone:?}");
        assert_eq!(id_at(&db, renamed), id);
        assert_eq!(
            db.get_site_category_override(id, Category::Ai).unwrap(),
            Some(Policy::Allowed)
        );
    }

    /// Two blocks of one name in a file — a port 80 redirect beside the
    /// site — and two stale rows of that name: one row is moved, not two
    /// onto the same file.
    #[test]
    fn a_name_found_twice_in_a_new_file_is_stored_once() {
        let db = Db::open_in_memory().unwrap();
        db.store_scanned_sites(&[LIVE, BACKUP]).unwrap();
        let renamed = (LIVE.0, "/srv/nginx/conf.d/10-cloud.conf");

        let gone = db.store_scanned_sites(&[renamed, renamed]).unwrap();

        assert_eq!(gone.len(), 1, "forgot {gone:?}");
        assert_eq!(stored_paths(&db), [renamed.1]);
    }

    /// An emptied root or an unmounted bind mount looks like this, and
    /// is not a reason to lose every site's settings.
    #[test]
    fn a_scan_that_found_nothing_forgets_nothing() {
        let db = Db::open_in_memory().unwrap();
        db.store_scanned_sites(&[LIVE]).unwrap();

        assert_eq!(db.store_scanned_sites(&[]).unwrap(), Vec::<Site>::new());
        assert_eq!(stored_paths(&db), [LIVE.1]);
    }

    fn site_id(db: &Db, server_name: &str) -> i64 {
        db.upsert_site(server_name, "/etc/nginx/sites-enabled/x")
            .unwrap();
        db.list_sites()
            .unwrap()
            .into_iter()
            .find(|s| s.server_name == server_name)
            .unwrap()
            .id
    }

    #[test]
    fn site_category_override_defaults_to_none_and_round_trips() {
        let db = Db::open_in_memory().unwrap();
        let site = site_id(&db, "example.com");

        assert_eq!(
            db.get_site_category_override(site, Category::Ai).unwrap(),
            None
        );

        db.set_site_category_override(site, Category::Ai, Some(Policy::Allowed))
            .unwrap();
        assert_eq!(
            db.get_site_category_override(site, Category::Ai).unwrap(),
            Some(Policy::Allowed)
        );

        db.set_site_category_override(site, Category::Ai, None)
            .unwrap();
        assert_eq!(
            db.get_site_category_override(site, Category::Ai).unwrap(),
            None
        );
    }

    #[test]
    fn site_bot_override_defaults_to_empty_and_round_trips() {
        let db = test_db();
        let site = site_id(&db, "example.com");
        db.upsert_bot(&sample_bot("gptbot")).unwrap();
        let bot_id = db.list_bots().unwrap()[0].id;

        assert!(db.site_bot_overrides(site).unwrap().is_empty());

        db.set_site_bot_override(site, bot_id, Some(Policy::Blocked))
            .unwrap();
        let overrides = db.site_bot_overrides(site).unwrap();
        assert_eq!(
            overrides,
            vec![SiteBotOverride {
                bot_id,
                policy: Policy::Blocked
            }]
        );

        db.set_site_bot_override(site, bot_id, None).unwrap();
        assert!(db.site_bot_overrides(site).unwrap().is_empty());
    }

    #[test]
    fn blocked_patterns_for_site_matches_global_when_no_overrides_are_set() {
        let db = test_db();
        let site = site_id(&db, "example.com");
        let mut ai_bot = sample_bot("ai-bot");
        ai_bot.is_ai = true;
        db.upsert_bot(&ai_bot).unwrap();

        assert_eq!(
            db.blocked_user_agent_patterns_for_site(site).unwrap(),
            db.blocked_user_agent_patterns().unwrap()
        );
    }

    #[test]
    fn site_bot_override_wins_over_everything_else() {
        let db = test_db();
        let site = site_id(&db, "example.com");
        let mut ai_bot = sample_bot("ai-bot");
        ai_bot.is_ai = true;
        db.upsert_bot(&ai_bot).unwrap();
        let bot_id = db.list_bots().unwrap()[0].id;

        // Global default blocks AI bots; a global per-bot override allows
        // it; the site override should still win over both.
        db.set_bot_status("ai-bot", BotStatus::Allowed).unwrap();
        db.set_site_bot_override(site, bot_id, Some(Policy::Blocked))
            .unwrap();

        assert_eq!(
            db.blocked_user_agent_patterns_for_site(site).unwrap(),
            vec!["ai-bot-ua".to_string()]
        );
    }

    #[test]
    fn global_bot_override_wins_over_a_site_category_override() {
        let db = test_db();
        let site = site_id(&db, "example.com");
        let mut ai_bot = sample_bot("ai-bot");
        ai_bot.is_ai = true;
        db.upsert_bot(&ai_bot).unwrap();

        // The bot is globally pinned Allowed; the site blocks the whole AI
        // category but sets no override for this specific bot. The global
        // pin should still win: a site category override can't reach
        // through an explicit global per-bot pin (see
        // Db::compute_blocked_patterns's doc comment).
        db.set_bot_status("ai-bot", BotStatus::Allowed).unwrap();
        db.set_site_category_override(site, Category::Ai, Some(Policy::Blocked))
            .unwrap();

        assert!(db
            .blocked_user_agent_patterns_for_site(site)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn site_category_override_wins_over_global_default_when_bot_has_no_pin() {
        let db = test_db();
        let site = site_id(&db, "example.com");
        let mut search_bot = sample_bot("search-bot");
        search_bot.is_search_engine = true;
        db.upsert_bot(&search_bot).unwrap();

        // Global default allows search engines; site overrides to Blocked.
        db.set_site_category_override(site, Category::Search, Some(Policy::Blocked))
            .unwrap();

        assert_eq!(
            db.blocked_user_agent_patterns_for_site(site).unwrap(),
            vec!["search-bot-ua".to_string()]
        );
    }

    #[test]
    fn multi_category_bot_is_blocked_if_any_matching_category_is_blocked() {
        let db = test_db();
        let site = site_id(&db, "example.com");
        let mut bot = sample_bot("both-bot");
        bot.is_ai = true;
        bot.is_search_engine = true;
        db.upsert_bot(&bot).unwrap();

        // Search is allowed globally, AI is blocked globally: the bot
        // matches both, so it should be blocked.
        assert_eq!(
            db.blocked_user_agent_patterns_for_site(site).unwrap(),
            vec!["both-bot-ua".to_string()]
        );

        // Allowing AI at the site level isn't enough on its own: the bot is
        // also a search engine, and search defaults to Allowed globally
        // anyway, so it should now be fully unblocked (confirms the
        // multi-category check is an OR, not just "any override clears it").
        db.set_site_category_override(site, Category::Ai, Some(Policy::Allowed))
            .unwrap();
        assert!(db
            .blocked_user_agent_patterns_for_site(site)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn upsert_source_inserts_then_updates() {
        let db = Db::open_in_memory().unwrap();
        let source = Source {
            id: "well-known-bots".to_string(),
            name: "ArcJet Well-Known Bots".to_string(),
            url: "https://example.invalid/bots.json".to_string(),
            last_fetched_at: None,
            bot_count: 0,
        };
        db.upsert_source(&source).unwrap();
        db.touch_source("well-known-bots", 42).unwrap();

        let sources = db.list_sources().unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].bot_count, 42);
        assert!(sources[0].last_fetched_at.is_some());
    }

    #[test]
    fn register_source_does_not_clobber_an_already_fetched_source() {
        let db = Db::open_in_memory().unwrap();
        let source = Source {
            id: "well-known-bots".to_string(),
            name: "ArcJet Well-Known Bots".to_string(),
            url: "https://example.invalid/bots.json".to_string(),
            last_fetched_at: None,
            bot_count: 0,
        };
        db.upsert_source(&source).unwrap();
        db.touch_source("well-known-bots", 42).unwrap();

        // Re-registering the same id (e.g. on every TUI startup) must not
        // reset a source that's already been fetched back to "never
        // updated / 0 bots".
        db.register_source(&source).unwrap();

        let sources = db.list_sources().unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].bot_count, 42);
        assert!(sources[0].last_fetched_at.is_some());
    }

    #[test]
    fn register_source_makes_an_unfetched_source_appear() {
        let db = Db::open_in_memory().unwrap();
        assert!(db.list_sources().unwrap().is_empty());

        db.register_source(&Source {
            id: "well-known-bots".to_string(),
            name: "ArcJet Well-Known Bots".to_string(),
            url: "https://example.invalid/bots.json".to_string(),
            last_fetched_at: None,
            bot_count: 0,
        })
        .unwrap();

        let sources = db.list_sources().unwrap();
        assert_eq!(sources.len(), 1);
        assert!(sources[0].last_fetched_at.is_none());
        assert_eq!(sources[0].bot_count, 0);
    }

    #[test]
    fn firewall_action_parses_canonical_and_upstream_spellings() {
        assert_eq!(
            FirewallAction::parse("allow").unwrap(),
            FirewallAction::Allow
        );
        assert_eq!(
            FirewallAction::parse("ACCEPT").unwrap(),
            FirewallAction::Allow
        );
        assert_eq!(
            FirewallAction::parse("block").unwrap(),
            FirewallAction::Block
        );
        assert_eq!(
            FirewallAction::parse("DROP").unwrap(),
            FirewallAction::Block
        );
        assert_eq!(
            FirewallAction::parse("REJECT").unwrap(),
            FirewallAction::Reject
        );
        assert!(FirewallAction::parse("nope").is_err());
    }

    #[test]
    fn add_firewall_rule_rejects_invalid_addresses() {
        let db = Db::open_in_memory().unwrap();
        let result = db.add_firewall_rule(&NewFirewallRule {
            address: "not-an-ip".to_string(),
            port: None,
            action: FirewallAction::Block,
            source: crate::db::RuleSource::Cli,
            evidence: None,
        });
        assert!(result.is_err());
        assert!(db.list_firewall_rules().unwrap().is_empty());
    }

    /// A prefix length past the address family's actual bit width (32 for
    /// IPv4, 128 for IPv6) must be rejected here rather than slipping
    /// through to render an `iptables`/`nft` rule that fails at apply time —
    /// see `is_valid_address`'s doc comment.
    #[test]
    fn add_firewall_rule_rejects_out_of_range_cidr_prefixes() {
        let db = Db::open_in_memory().unwrap();
        for address in ["1.2.3.4/40", "1.2.3.4/999", "2001:db8::/129", "1.2.3.4/+5"] {
            let result = db.add_firewall_rule(&NewFirewallRule {
                address: address.to_string(),
                port: None,
                action: FirewallAction::Block,
                source: crate::db::RuleSource::Cli,
                evidence: None,
            });
            assert!(result.is_err(), "{address} should have been rejected");
        }
        assert!(db.list_firewall_rules().unwrap().is_empty());
    }

    #[test]
    fn add_firewall_rule_accepts_plain_ips_and_cidr_ranges() {
        let db = Db::open_in_memory().unwrap();
        db.add_firewall_rule(&NewFirewallRule {
            address: "1.2.3.4".to_string(),
            port: Some(80),
            action: FirewallAction::Block,
            source: crate::db::RuleSource::Cli,
            evidence: None,
        })
        .unwrap();
        db.add_firewall_rule(&NewFirewallRule {
            address: "2001:db8::/32".to_string(),
            port: None,
            action: FirewallAction::Allow,
            source: crate::db::RuleSource::Cli,
            evidence: None,
        })
        .unwrap();

        let rules = db.list_firewall_rules().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].address, "1.2.3.4");
        assert_eq!(rules[0].port, Some(80));
        assert!(rules[0].enabled);
        assert_eq!(rules[1].action, FirewallAction::Allow);
    }

    #[test]
    fn add_firewall_rule_never_expires() {
        let db = Db::open_in_memory().unwrap();
        db.add_firewall_rule(&NewFirewallRule {
            address: "1.2.3.4".to_string(),
            port: None,
            action: FirewallAction::Block,
            source: crate::db::RuleSource::Cli,
            evidence: None,
        })
        .unwrap();
        assert_eq!(db.list_firewall_rules().unwrap()[0].expires_at, None);
    }

    #[test]
    fn add_firewall_rule_with_ttl_sets_a_future_expiry() {
        let db = Db::open_in_memory().unwrap();
        let before = now();
        db.add_firewall_rule_with_ttl(
            &NewFirewallRule {
                address: "1.2.3.4".to_string(),
                port: None,
                action: FirewallAction::Block,
                source: crate::db::RuleSource::Cli,
                evidence: None,
            },
            60,
        )
        .unwrap();
        let rules = db.list_firewall_rules().unwrap();
        assert_eq!(rules.len(), 1);
        let expires_at = rules[0].expires_at.expect("should have an expiry");
        assert!(expires_at >= before + 60);
    }

    #[test]
    fn block_address_permanently_adds_a_new_rule_when_none_exists() {
        let db = Db::open_in_memory().unwrap();
        db.block_address_permanently("198.51.100.9", crate::db::RuleSource::Tui, None)
            .unwrap();

        let rules = db.list_firewall_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].address, "198.51.100.9");
        assert_eq!(rules[0].action, FirewallAction::Block);
        assert_eq!(rules[0].expires_at, None);
    }

    /// The core behavior this method exists for: an IP already temporarily
    /// blocked by `run-detector ssh-scanners`/`run-detector web-scanners` must be upgraded to
    /// a permanent block in place, not left with its TTL or duplicated into
    /// a second row.
    #[test]
    fn block_address_permanently_upgrades_an_existing_temporary_block() {
        let db = Db::open_in_memory().unwrap();
        db.add_firewall_rule_with_ttl(
            &NewFirewallRule {
                address: "198.51.100.9".to_string(),
                port: None,
                action: FirewallAction::Block,
                source: crate::db::RuleSource::Cli,
                evidence: None,
            },
            60,
        )
        .unwrap();

        db.block_address_permanently("198.51.100.9", crate::db::RuleSource::Tui, None)
            .unwrap();

        let rules = db.list_firewall_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].expires_at, None);
    }

    #[test]
    fn block_address_permanently_is_a_no_op_on_an_already_permanent_rule() {
        let db = Db::open_in_memory().unwrap();
        db.block_address_permanently("198.51.100.9", crate::db::RuleSource::Tui, None)
            .unwrap();
        db.block_address_permanently("198.51.100.9", crate::db::RuleSource::Tui, None)
            .unwrap();

        assert_eq!(db.list_firewall_rules().unwrap().len(), 1);
    }

    #[test]
    fn block_address_permanently_rejects_an_invalid_address() {
        let db = Db::open_in_memory().unwrap();
        assert!(db
            .block_address_permanently("not-an-address", crate::db::RuleSource::Tui, None)
            .is_err());
    }

    #[test]
    fn unblock_address_removes_a_permanent_block() {
        let db = Db::open_in_memory().unwrap();
        db.block_address_permanently("198.51.100.9", crate::db::RuleSource::Tui, None)
            .unwrap();

        db.unblock_address("198.51.100.9").unwrap();

        assert!(db.list_firewall_rules().unwrap().is_empty());
    }

    #[test]
    fn unblock_address_removes_a_temporary_block() {
        let db = Db::open_in_memory().unwrap();
        db.add_firewall_rule_with_ttl(
            &NewFirewallRule {
                address: "198.51.100.9".to_string(),
                port: None,
                action: FirewallAction::Block,
                source: crate::db::RuleSource::Cli,
                evidence: None,
            },
            3600,
        )
        .unwrap();

        db.unblock_address("198.51.100.9").unwrap();

        assert!(db.list_firewall_rules().unwrap().is_empty());
    }

    #[test]
    fn unblock_address_is_a_noop_when_never_blocked() {
        let db = Db::open_in_memory().unwrap();
        db.unblock_address("198.51.100.9").unwrap();
        assert!(db.list_firewall_rules().unwrap().is_empty());
    }

    #[test]
    fn unblock_address_never_touches_an_allow_rule_for_the_same_address() {
        let db = Db::open_in_memory().unwrap();
        db.add_firewall_rule(&NewFirewallRule {
            address: "198.51.100.9".to_string(),
            port: None,
            action: FirewallAction::Allow,
            source: crate::db::RuleSource::Cli,
            evidence: None,
        })
        .unwrap();

        db.unblock_address("198.51.100.9").unwrap();

        let rules = db.list_firewall_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, FirewallAction::Allow);
    }

    /// The core property this feature exists for: a rule added with a
    /// negative (or otherwise already-past) TTL is functionally identical
    /// to a rule that expired naturally — real time doesn't need to pass,
    /// and no time-mocking is needed, to exercise pruning deterministically.
    #[test]
    fn list_firewall_rules_prunes_an_already_expired_rule() {
        let db = Db::open_in_memory().unwrap();
        db.add_firewall_rule_with_ttl(
            &NewFirewallRule {
                address: "1.2.3.4".to_string(),
                port: None,
                action: FirewallAction::Block,
                source: crate::db::RuleSource::Cli,
                evidence: None,
            },
            -1,
        )
        .unwrap();
        assert!(db.list_firewall_rules().unwrap().is_empty());
    }

    #[test]
    fn list_firewall_rules_keeps_a_rule_that_has_not_expired_yet() {
        let db = Db::open_in_memory().unwrap();
        db.add_firewall_rule_with_ttl(
            &NewFirewallRule {
                address: "1.2.3.4".to_string(),
                port: None,
                action: FirewallAction::Block,
                source: crate::db::RuleSource::Cli,
                evidence: None,
            },
            60,
        )
        .unwrap();
        assert_eq!(db.list_firewall_rules().unwrap().len(), 1);
    }

    #[test]
    fn recent_ssh_login_ips_returns_what_was_recorded_sorted() {
        let db = Db::open_in_memory().unwrap();
        db.record_ssh_login_ips(&["9.9.9.9".to_string(), "1.1.1.1".to_string()])
            .unwrap();

        assert_eq!(
            db.recent_ssh_login_ips().unwrap(),
            vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()]
        );
    }

    /// Every SSH-log-backed cron job re-records whatever the log holds, so
    /// the same address arrives over and over. It has to refresh the row
    /// rather than fail on the primary key or accumulate duplicates.
    #[test]
    fn record_ssh_login_ips_refreshes_an_address_instead_of_duplicating_it() {
        let db = Db::open_in_memory().unwrap();
        db.record_ssh_login_ips(&["1.1.1.1".to_string()]).unwrap();
        db.backdate_ssh_login_for_tests("1.1.1.1", SSH_LOGIN_WINDOW_SECONDS - 60)
            .unwrap();
        // Six days and 23 hours old, then seen again: back to fresh.
        db.record_ssh_login_ips(&["1.1.1.1".to_string()]).unwrap();
        db.backdate_ssh_login_for_tests("1.1.1.1", SSH_LOGIN_WINDOW_SECONDS - 60)
            .unwrap();

        assert_eq!(db.recent_ssh_login_ips().unwrap(), vec!["1.1.1.1"]);
    }

    #[test]
    fn a_login_older_than_the_window_is_remembered_but_not_recent() {
        let db = Db::open_in_memory().unwrap();
        db.record_ssh_login_ips(&["1.1.1.1".to_string()]).unwrap();
        db.backdate_ssh_login_for_tests("1.1.1.1", SSH_LOGIN_WINDOW_SECONDS + 1)
            .unwrap();

        assert_eq!(db.recent_ssh_login_ips().unwrap(), Vec::<String>::new());
        assert_eq!(db.remembered_ssh_login_ips().unwrap(), ["1.1.1.1"]);
    }

    #[test]
    fn a_login_older_than_the_memory_is_pruned() {
        let db = Db::open_in_memory().unwrap();
        db.record_ssh_login_ips(&["1.1.1.1".to_string()]).unwrap();
        db.backdate_ssh_login_for_tests("1.1.1.1", SSH_LOGIN_MEMORY_SECONDS + 1)
            .unwrap();

        assert_eq!(db.remembered_ssh_login_ips().unwrap(), Vec::<String>::new());
        // Pruned, not merely filtered out of the read.
        let count: i64 = db
            .conn
            .query_row("SELECT COUNT(*) FROM ssh_login_ips", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn prune_expired_firewall_rules_deletes_only_lapsed_rows_and_reports_the_count() {
        let db = Db::open_in_memory().unwrap();
        db.add_firewall_rule(&NewFirewallRule {
            address: "1.2.3.4".to_string(),
            port: None,
            action: FirewallAction::Block,
            source: crate::db::RuleSource::Cli,
            evidence: None,
        })
        .unwrap();
        db.add_firewall_rule_with_ttl(
            &NewFirewallRule {
                address: "5.6.7.8".to_string(),
                port: None,
                action: FirewallAction::Block,
                source: crate::db::RuleSource::Cli,
                evidence: None,
            },
            -1,
        )
        .unwrap();
        db.add_firewall_rule_with_ttl(
            &NewFirewallRule {
                address: "9.10.11.12".to_string(),
                port: None,
                action: FirewallAction::Block,
                source: crate::db::RuleSource::Cli,
                evidence: None,
            },
            60,
        )
        .unwrap();

        let pruned = db.prune_expired_firewall_rules().unwrap();
        assert_eq!(pruned, 1);

        let mut remaining: Vec<String> = db
            .list_firewall_rules()
            .unwrap()
            .into_iter()
            .map(|r| r.address)
            .collect();
        remaining.sort();
        assert_eq!(
            remaining,
            vec!["1.2.3.4".to_string(), "9.10.11.12".to_string()]
        );
    }

    #[test]
    fn firewall_rule_enabled_toggle_and_removal() {
        let db = Db::open_in_memory().unwrap();
        let id = db
            .add_firewall_rule(&NewFirewallRule {
                address: "1.2.3.4".to_string(),
                port: None,
                action: FirewallAction::Block,
                source: crate::db::RuleSource::Cli,
                evidence: None,
            })
            .unwrap();

        db.set_firewall_rule_enabled(id, false).unwrap();
        assert!(!db.list_firewall_rules().unwrap()[0].enabled);

        db.remove_firewall_rule(id).unwrap();
        assert!(db.list_firewall_rules().unwrap().is_empty());

        assert!(db.remove_firewall_rule(id).is_err());
        assert!(db.set_firewall_rule_enabled(id, true).is_err());
    }

    fn sample_ip_range_source(id: &str, category: Category) -> IpRangeSource {
        IpRangeSource {
            id: id.to_string(),
            name: id.to_string(),
            url: format!("https://example.invalid/{id}.json"),
            category,
            last_fetched_at: None,
            range_count: 0,
        }
    }

    #[test]
    fn register_ip_range_source_is_idempotent_and_preserves_a_later_fetch() {
        let db = Db::open_in_memory().unwrap();
        let source = sample_ip_range_source("googlebot", Category::Search);
        db.register_ip_range_source(&source).unwrap();
        db.replace_ip_ranges("googlebot", &["1.2.3.0/24".to_string()])
            .unwrap();

        // Re-registering (e.g. on every TUI/CLI startup) must not reset a
        // source that's already been fetched.
        db.register_ip_range_source(&source).unwrap();

        let sources = db.list_ip_range_sources().unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].range_count, 1);
        assert!(sources[0].last_fetched_at.is_some());
        assert_eq!(sources[0].category, Category::Search);
    }

    /// A downloaded feed is executable input by the time it reaches a
    /// generated script: `1.2.3.4/24; touch /tmp/pwned` renders as
    /// `iptables -A STOP-BOTS -s 1.2.3.4/24; touch /tmp/pwned -j DROP`,
    /// and `firewall::apply_script` runs that under `sh` as root.
    #[test]
    fn a_fetched_range_that_is_not_an_address_is_never_stored() {
        let db = Db::open_in_memory().unwrap();
        let hostile = [
            "1.2.3.4/24; touch /tmp/pwned".to_string(),
            "5.6.7.8".to_string(),
            "1.2.3.4\nflush ruleset".to_string(),
            "$(reboot)".to_string(),
        ];

        let stored = db.replace_country_ranges("xx", &hostile).unwrap();
        assert_eq!(stored, 1, "only the one real address should be stored");
        assert_eq!(
            db.country_ranges("xx").unwrap(),
            vec!["5.6.7.8".to_string()],
        );

        db.register_ip_range_source(&IpRangeSource {
            id: "src".to_string(),
            name: "src".to_string(),
            url: "https://example.invalid/src.json".to_string(),
            category: Category::Ai,
            last_fetched_at: None,
            range_count: 0,
        })
        .unwrap();
        assert_eq!(db.replace_ip_ranges("src", &hostile).unwrap(), 1);
        assert_eq!(
            db.ip_ranges_for_source("src").unwrap(),
            vec!["5.6.7.8".to_string()],
        );

        db.register_reputation_source(&ReputationSource {
            id: "rep".to_string(),
            name: "rep".to_string(),
            url: "https://example.invalid/rep.txt".to_string(),
            enabled: true,
            last_fetched_at: None,
            range_count: 0,
        })
        .unwrap();
        db.set_reputation_source_enabled("rep", true).unwrap();
        assert_eq!(db.replace_reputation_ranges("rep", &hostile).unwrap(), 1);
        assert_eq!(
            db.enabled_reputation_ranges().unwrap(),
            vec!["5.6.7.8".to_string()],
        );
    }

    /// A bad line costs that line; a list that is *entirely* bad is a feed
    /// that changed, moved, or started serving an error page, and replacing
    /// a working list with nothing is the worse outcome.
    #[test]
    fn a_fetch_with_nothing_usable_in_it_leaves_the_previous_ranges_alone() {
        let db = Db::open_in_memory().unwrap();
        db.replace_country_ranges("xx", &["5.6.7.8".to_string()])
            .unwrap();

        let err = db
            .replace_country_ranges(
                "xx",
                &["<!DOCTYPE html>".to_string(), "<h1>404</h1>".into()],
            )
            .unwrap_err();

        assert!(
            err.to_string().contains("none of the 2 entries"),
            "was: {err:#}"
        );
        assert_eq!(
            db.country_ranges("xx").unwrap(),
            vec!["5.6.7.8".to_string()],
            "the previous ranges must survive a broken fetch"
        );
    }

    /// A source with nothing stored loses nothing to an empty fetch, so
    /// that is not a failure.
    #[test]
    fn an_empty_first_fetch_is_not_treated_as_a_broken_one() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(db.replace_country_ranges("xx", &[]).unwrap(), 0);
        assert_eq!(db.replace_ip_ranges("googlebot", &[]).unwrap(), 0);
        assert_eq!(db.replace_reputation_ranges("tor-exits", &[]).unwrap(), 0);
    }

    /// An empty 200 from a broken or hijacked feed must not wipe what is
    /// stored: under allowlist mode a country that loses its ranges is
    /// blocked whole by the catch-all.
    #[test]
    fn an_empty_fetch_keeps_the_ranges_already_stored() {
        let db = Db::open_in_memory().unwrap();
        let kept = vec!["5.6.7.0/24".to_string()];
        db.register_ip_range_source(&sample_ip_range_source("googlebot", Category::Search))
            .unwrap();
        db.register_reputation_source(&ReputationSource {
            id: "tor-exits".to_string(),
            name: "Tor exit nodes".to_string(),
            url: "https://example.invalid/tor".to_string(),
            enabled: true,
            last_fetched_at: None,
            range_count: 0,
        })
        .unwrap();
        db.replace_country_ranges("xx", &kept).unwrap();
        db.replace_ip_ranges("googlebot", &kept).unwrap();
        db.replace_reputation_ranges("tor-exits", &kept).unwrap();

        let err = db.replace_country_ranges("xx", &[]).unwrap_err();
        assert!(
            err.to_string().contains("keeping the 1 range(s)"),
            "error was: {err:#}"
        );
        assert!(db.replace_ip_ranges("googlebot", &[]).is_err());
        assert!(db.replace_reputation_ranges("tor-exits", &[]).is_err());

        assert_eq!(db.country_ranges("xx").unwrap(), kept);
        assert_eq!(db.ip_ranges_for_source("googlebot").unwrap(), kept);
        let reputation: Vec<String> = db
            .conn
            .prepare("SELECT cidr FROM reputation_ranges WHERE source_id = 'tor-exits'")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(reputation, kept);
    }

    /// The whole internet, in the three spellings a hostile or broken feed
    /// would use for it. In a blocked country's zone file this drops every
    /// client; in an allowed one's, under allowlist mode, it lets every
    /// client through — and either is applied by cron with nobody looking.
    const CATCH_ALLS: [&str; 5] = ["0.0.0.0/0", "::/0", "0.0.0.0/1", "128.0.0.0/1", "2000::/3"];

    #[test]
    fn a_fetched_catch_all_is_never_stored_from_any_kind_of_feed() {
        let db = Db::open_in_memory().unwrap();
        let mut hostile: Vec<String> = CATCH_ALLS.iter().map(|s| s.to_string()).collect();
        hostile.push("5.6.7.8".to_string());
        db.register_ip_range_source(&IpRangeSource {
            id: "src".to_string(),
            name: "src".to_string(),
            url: "https://example.invalid/src.json".to_string(),
            category: Category::Ai,
            last_fetched_at: None,
            range_count: 0,
        })
        .unwrap();
        crate::ipranges::reputation::register_all_reputation_sources(&db).unwrap();
        db.set_reputation_source_enabled("tor-exits", true).unwrap();

        db.replace_country_ranges("xx", &hostile).unwrap();
        db.replace_ip_ranges("src", &hostile).unwrap();
        db.replace_reputation_ranges("tor-exits", &hostile).unwrap();

        let only_the_real_one = vec!["5.6.7.8".to_string()];
        for (feed, stored) in [
            ("a country", db.country_ranges("xx").unwrap()),
            ("a crawler list", db.ip_ranges_for_source("src").unwrap()),
            ("a reputation feed", db.enabled_reputation_ranges().unwrap()),
        ] {
            assert_eq!(stored, only_the_real_one, "{feed} stored a catch-all");
        }
    }

    /// The floor is set below the broadest entries real feeds carry, and
    /// these are those entries: FireHOL level 1's multicast-and-reserved
    /// bogon, IPdeny's US zone's shortest v4 aggregate, and its shortest
    /// v6 one. Dropping any of them would be the floor misfiring on data
    /// it exists to let through.
    #[test]
    fn the_broadest_ranges_real_feeds_publish_are_still_stored() {
        let db = Db::open_in_memory().unwrap();
        let real = ["224.0.0.0/3", "16.0.0.0/6", "2630::/16"].map(String::from);

        assert_eq!(db.replace_country_ranges("xx", &real).unwrap(), real.len());
    }

    /// A list that is nothing *but* catch-alls has nothing usable in it,
    /// so it is refused like any other broken fetch — and yesterday's
    /// ranges stay.
    #[test]
    fn a_fetch_of_only_catch_alls_leaves_the_previous_ranges_alone() {
        let db = Db::open_in_memory().unwrap();
        db.replace_country_ranges("xx", &["5.6.7.8".to_string()])
            .unwrap();

        let err = db
            .replace_country_ranges("xx", &["0.0.0.0/0".to_string(), "::/0".into()])
            .unwrap_err();

        assert!(err.to_string().contains("too broad"), "was: {err:#}");
        assert_eq!(
            db.country_ranges("xx").unwrap(),
            vec!["5.6.7.8".to_string()]
        );
    }

    #[test]
    fn too_broad_feed_entries_names_exactly_what_was_dropped() {
        let fetched: Vec<String> = ["0.0.0.0/0", "5.6.7.0/24", "::/0", "nonsense", "2001:db8::1"]
            .map(String::from)
            .to_vec();

        assert_eq!(too_broad_feed_entries(&fetched), vec!["0.0.0.0/0", "::/0"]);
    }

    /// A feed many times the size of anything real is refused whole, not
    /// truncated: a truncated blocklist is one with entries silently
    /// missing, and the previous complete one is the better thing to keep.
    #[test]
    fn a_fetch_over_the_entry_cap_is_refused_and_the_previous_ranges_kept() {
        let db = Db::open_in_memory().unwrap();
        db.replace_country_ranges("xx", &["5.6.7.8".to_string()])
            .unwrap();
        let flood = vec!["9.9.9.9".to_string(); FEED_MAX_ENTRIES + 1];

        let err = db.replace_country_ranges("xx", &flood).unwrap_err();

        assert!(
            err.to_string().contains(&FEED_MAX_ENTRIES.to_string()),
            "the refusal should name the cap, was: {err:#}"
        );
        assert_eq!(
            db.country_ranges("xx").unwrap(),
            vec!["5.6.7.8".to_string()]
        );
    }

    /// An in-memory database with the `src` range source and every
    /// built-in reputation source registered, for the coverage tests.
    fn db_with_feed_sources() -> Db {
        let db = Db::open_in_memory().unwrap();
        db.register_ip_range_source(&IpRangeSource {
            id: "src".to_string(),
            name: "src".to_string(),
            url: "https://example.invalid/src.json".to_string(),
            category: Category::Ai,
            last_fetched_at: None,
            range_count: 0,
        })
        .unwrap();
        crate::ipranges::reputation::register_all_reputation_sources(&db).unwrap();
        db
    }

    /// Eight `/3`s are each above the floor and together are the whole
    /// IPv4 internet. The floor cannot see that; the coverage limit can.
    #[test]
    fn a_feed_that_covers_the_internet_in_allowed_pieces_is_refused() {
        let db = db_with_feed_sources();
        db.replace_ip_ranges("src", &["5.6.7.8".to_string()])
            .unwrap();
        let pieces: Vec<String> = (0..8).map(|i| format!("{}.0.0.0/3", i * 32)).collect();

        let err = db.replace_ip_ranges("src", &pieces).unwrap_err();

        assert!(
            format!("{err:#}").contains("of the IPv4 address space"),
            "was: {err:#}"
        );
        assert_eq!(
            db.ip_ranges_for_source("src").unwrap(),
            vec!["5.6.7.8".to_string()]
        );
    }

    #[test]
    fn an_ipv6_feed_that_covers_global_unicast_in_pieces_is_refused() {
        let db = db_with_feed_sources();
        let pieces: Vec<String> = (0..512u32)
            .map(|i| format!("{:x}::/12", 0x2000 + (i << 4)))
            .collect();

        let err = db.replace_ip_ranges("src", &pieces).unwrap_err();

        assert!(
            format!("{err:#}").contains("of the IPv6 address space"),
            "was: {err:#}"
        );
    }

    /// A country is allowed far more than a blocklist — the US zone is
    /// about 42% of unicast IPv4 — and multicast/reserved space, which
    /// FireHOL lists as a bogon, is not counted at all.
    #[test]
    fn real_sized_feeds_are_still_stored() {
        let db = db_with_feed_sources();
        // 1.6 billion addresses, about the size of the US zone.
        let us_sized: Vec<String> = (0..95).map(|i| format!("{i}.0.0.0/8")).collect();
        db.replace_country_ranges("us", &us_sized).unwrap();

        let firehol_like = vec![
            "224.0.0.0/3".to_string(),
            "0.0.0.0/8".to_string(),
            "10.0.0.0/8".to_string(),
            "127.0.0.0/8".to_string(),
        ];
        db.replace_reputation_ranges("firehol-level1", &firehol_like)
            .unwrap();
        // More than AWS's share of IPv4 (about 2.7%), as one /5.
        db.replace_ip_ranges("src", &["8.0.0.0/5".to_string()])
            .unwrap();
    }

    /// `is_valid_address` parses the *trimmed* string, so storing the raw
    /// one accepted a trailing newline into the middle of a rendered rule
    /// line — which, under iptables' `set -e`, aborts the script partway
    /// through and leaves the host half-configured.
    #[test]
    fn a_stored_address_is_trimmed_to_what_was_validated() {
        let db = Db::open_in_memory().unwrap();
        db.add_firewall_rule(&NewFirewallRule {
            address: "  9.9.9.9\n".to_string(),
            port: None,
            action: FirewallAction::Block,
            source: crate::db::RuleSource::Cli,
            evidence: None,
        })
        .unwrap();
        db.block_address_permanently(" 8.8.8.8 ", crate::db::RuleSource::Tui, None)
            .unwrap();
        db.replace_country_ranges("xx", &[" 7.7.7.0/24 ".to_string()])
            .unwrap();

        let stored: Vec<String> = db
            .list_firewall_rules()
            .unwrap()
            .into_iter()
            .map(|r| r.address)
            .collect();
        assert_eq!(stored, vec!["9.9.9.9".to_string(), "8.8.8.8".to_string()]);
        assert_eq!(
            db.country_ranges("xx").unwrap(),
            vec!["7.7.7.0/24".to_string()],
        );
    }

    #[test]
    fn replace_ip_ranges_drops_cidrs_no_longer_present() {
        let db = Db::open_in_memory().unwrap();
        db.register_ip_range_source(&sample_ip_range_source("gptbot", Category::Ai))
            .unwrap();

        db.replace_ip_ranges(
            "gptbot",
            &["1.2.3.0/24".to_string(), "4.5.6.0/24".to_string()],
        )
        .unwrap();
        assert_eq!(db.ip_ranges_for_source("gptbot").unwrap().len(), 2);

        db.replace_ip_ranges("gptbot", &["4.5.6.0/24".to_string()])
            .unwrap();
        assert_eq!(
            db.ip_ranges_for_source("gptbot").unwrap(),
            vec!["4.5.6.0/24".to_string()]
        );
    }

    #[test]
    fn replace_ip_ranges_reports_the_distinct_count_not_the_raw_input_length() {
        let db = Db::open_in_memory().unwrap();
        db.register_ip_range_source(&sample_ip_range_source("gptbot", Category::Ai))
            .unwrap();

        // A source's fetched list has an internal duplicate — the reported
        // and stored count must reflect the distinct CIDR, not the raw
        // input length (same drift bug already fixed for bot_count).
        let count = db
            .replace_ip_ranges(
                "gptbot",
                &[
                    "1.2.3.0/24".to_string(),
                    "1.2.3.0/24".to_string(),
                    "4.5.6.0/24".to_string(),
                ],
            )
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(db.list_ip_range_sources().unwrap()[0].range_count, 2);
    }

    #[test]
    fn blocked_ip_ranges_only_includes_sources_whose_category_defaults_to_blocked() {
        let db = Db::open_in_memory().unwrap();
        // Search defaults to Allowed, AI defaults to Blocked (see
        // open_in_memory_creates_schema_with_defaults).
        db.register_ip_range_source(&sample_ip_range_source("googlebot", Category::Search))
            .unwrap();
        db.replace_ip_ranges("googlebot", &["1.2.3.0/24".to_string()])
            .unwrap();
        db.register_ip_range_source(&sample_ip_range_source("gptbot", Category::Ai))
            .unwrap();
        db.replace_ip_ranges("gptbot", &["4.5.6.0/24".to_string()])
            .unwrap();

        assert_eq!(
            db.blocked_ip_ranges().unwrap(),
            vec!["4.5.6.0/24".to_string()]
        );

        // Flipping Search to Blocked makes googlebot's ranges contribute too.
        db.set_category_default(Category::Search, Policy::Blocked)
            .unwrap();
        let mut blocked = db.blocked_ip_ranges().unwrap();
        blocked.sort();
        assert_eq!(
            blocked,
            vec!["1.2.3.0/24".to_string(), "4.5.6.0/24".to_string()]
        );
    }

    #[test]
    fn replace_country_ranges_is_idempotent_and_reports_status() {
        let db = Db::open_in_memory().unwrap();
        assert!(db.list_fetched_countries().unwrap().is_empty());

        db.replace_country_ranges("nl", &["1.2.3.0/24".to_string(), "5.6.7.0/24".to_string()])
            .unwrap();
        let fetched = db.list_fetched_countries().unwrap();
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].0, "nl");
        assert_eq!(fetched[0].1, 2);

        // A later fetch with fewer CIDRs must drop the stale one, not just
        // add to it.
        db.replace_country_ranges("nl", &["1.2.3.0/24".to_string()])
            .unwrap();
        let fetched = db.list_fetched_countries().unwrap();
        assert_eq!(fetched[0].1, 1);
    }

    #[test]
    fn geo_mode_defaults_to_blocklist_and_round_trips() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(db.get_geo_mode().unwrap(), GeoMode::Blocklist);

        db.set_geo_mode(GeoMode::Allowlist).unwrap();
        assert_eq!(db.get_geo_mode().unwrap(), GeoMode::Allowlist);

        db.set_geo_mode(GeoMode::Blocklist).unwrap();
        assert_eq!(db.get_geo_mode().unwrap(), GeoMode::Blocklist);
    }

    #[test]
    fn cron_last_run_is_none_for_a_job_that_has_never_run() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(db.get_cron_last_run("block_scanners").unwrap(), None);
        assert_eq!(db.get_cron_last_summary("block_scanners").unwrap(), None);
    }

    #[test]
    fn set_cron_last_run_round_trips_timestamp_and_summary() {
        let db = Db::open_in_memory().unwrap();
        db.set_cron_last_run("block_scanners", 1_700_000_000, "blocked 2 IP(s)")
            .unwrap();

        assert_eq!(
            db.get_cron_last_run("block_scanners").unwrap(),
            Some(1_700_000_000)
        );
        assert_eq!(
            db.get_cron_last_summary("block_scanners").unwrap(),
            Some("blocked 2 IP(s)".to_string())
        );
    }

    #[test]
    fn cron_last_run_updating_overwrites_rather_than_duplicates() {
        let db = Db::open_in_memory().unwrap();
        db.set_cron_last_run("block_scanners", 1_700_000_000, "first run")
            .unwrap();
        db.set_cron_last_run("block_scanners", 1_800_000_000, "second run")
            .unwrap();

        assert_eq!(
            db.get_cron_last_run("block_scanners").unwrap(),
            Some(1_800_000_000)
        );
        assert_eq!(
            db.get_cron_last_summary("block_scanners").unwrap(),
            Some("second run".to_string())
        );
    }

    #[test]
    fn cron_last_run_is_tracked_independently_per_job() {
        let db = Db::open_in_memory().unwrap();
        db.set_cron_last_run("block_scanners", 1_700_000_000, "ssh")
            .unwrap();

        assert_eq!(
            db.get_cron_last_run("block_scanners").unwrap(),
            Some(1_700_000_000)
        );
        assert_eq!(db.get_cron_last_run("block_web_scanners").unwrap(), None);
    }

    #[test]
    fn blocklist_mode_only_blocks_explicitly_selected_countries() {
        let db = Db::open_in_memory().unwrap();
        db.replace_country_ranges("nl", &["1.2.3.0/24".to_string()])
            .unwrap();
        db.replace_country_ranges("us", &["4.5.6.0/24".to_string()])
            .unwrap();

        assert!(db.geo_firewall_rules().unwrap().is_empty());

        db.set_country_selected("us", true).unwrap();
        assert_eq!(
            db.geo_firewall_rules().unwrap(),
            vec![("4.5.6.0/24".to_string(), FirewallAction::Block)]
        );
        assert_eq!(
            db.list_selected_countries().unwrap(),
            vec!["us".to_string()]
        );

        db.set_country_selected("us", false).unwrap();
        assert!(db.geo_firewall_rules().unwrap().is_empty());
    }

    #[test]
    fn allowlist_mode_allows_selected_countries_then_blocks_everything_else() {
        let db = Db::open_in_memory().unwrap();
        db.set_geo_mode(GeoMode::Allowlist).unwrap();
        // Both families in the fixture: a catch-all is only rendered for a
        // family the selection has ranges for, so a v4-only fixture would
        // no longer reach the v6 half of this assertion.
        db.replace_country_ranges(
            "nl",
            &["1.2.3.0/24".to_string(), "2001:db8::/32".to_string()],
        )
        .unwrap();
        db.set_country_selected("nl", true).unwrap();

        // Order matters: the allowed country's rule must come before the
        // trailing catch-all, never after.
        assert_eq!(
            db.geo_firewall_rules().unwrap(),
            vec![
                ("1.2.3.0/24".to_string(), FirewallAction::Allow),
                ("2001:db8::/32".to_string(), FirewallAction::Allow),
                ("0.0.0.0/0".to_string(), FirewallAction::Block),
                ("::/0".to_string(), FirewallAction::Block),
            ]
        );
    }

    /// The regression this guard exists for. Until 0.0.4 the country fetch
    /// was IPv4-only and both catch-alls were rendered unconditionally, so
    /// switching a dual-stack host to allow-list mode dropped every IPv6
    /// client — web and SSH — while looking entirely correct.
    #[test]
    fn allowlist_mode_does_not_block_a_family_it_has_no_ranges_for() {
        let db = Db::open_in_memory().unwrap();
        db.set_geo_mode(GeoMode::Allowlist).unwrap();
        db.set_country_selected("ch", true).unwrap();
        db.replace_country_ranges("ch", &["185.4.0.0/22".to_string()])
            .unwrap();

        let rules = db.geo_firewall_rules().unwrap();
        assert!(
            rules.contains(&("0.0.0.0/0".to_string(), FirewallAction::Block)),
            "v4 has ranges, so its catch-all belongs; rules were: {rules:?}"
        );
        assert!(
            !rules.contains(&("::/0".to_string(), FirewallAction::Block)),
            "no v6 ranges were fetched, so blocking every v6 address is a \
             verdict the data cannot support; rules were: {rules:?}"
        );
    }

    /// And the other half: once both families are present, both catch-alls
    /// are rendered, because now the mode can actually be enforced.
    #[test]
    fn allowlist_mode_blocks_both_families_once_both_have_ranges() {
        let db = Db::open_in_memory().unwrap();
        db.set_geo_mode(GeoMode::Allowlist).unwrap();
        db.set_country_selected("ch", true).unwrap();
        db.replace_country_ranges(
            "ch",
            &["185.4.0.0/22".to_string(), "2001:618::/32".to_string()],
        )
        .unwrap();

        let rules = db.geo_firewall_rules().unwrap();
        for expected in ["0.0.0.0/0", "::/0"] {
            assert!(
                rules.contains(&(expected.to_string(), FirewallAction::Block)),
                "{expected} should be blocked once both families have ranges; \
                 rules were: {rules:?}"
            );
        }
    }

    /// A v6-only selection is the mirror image, and gets the mirror answer.
    #[test]
    fn allowlist_mode_does_not_block_v4_when_only_v6_ranges_are_known() {
        let db = Db::open_in_memory().unwrap();
        db.set_geo_mode(GeoMode::Allowlist).unwrap();
        db.set_country_selected("ch", true).unwrap();
        db.replace_country_ranges("ch", &["2001:618::/32".to_string()])
            .unwrap();

        let rules = db.geo_firewall_rules().unwrap();
        assert!(
            !rules.contains(&("0.0.0.0/0".to_string(), FirewallAction::Block)),
            "rules were: {rules:?}"
        );
        assert!(
            rules.contains(&("::/0".to_string(), FirewallAction::Block)),
            "rules were: {rules:?}"
        );
    }

    #[test]
    fn allowlist_mode_with_no_selected_countries_still_blocks_everything() {
        let db = Db::open_in_memory().unwrap();
        db.set_geo_mode(GeoMode::Allowlist).unwrap();

        assert_eq!(
            db.geo_firewall_rules().unwrap(),
            vec![
                ("0.0.0.0/0".to_string(), FirewallAction::Block),
                ("::/0".to_string(), FirewallAction::Block),
            ]
        );
    }

    #[test]
    fn selecting_a_country_before_its_ranges_are_fetched_is_a_harmless_noop() {
        let db = Db::open_in_memory().unwrap();
        db.set_country_selected("us", true).unwrap();
        assert!(db.geo_firewall_rules().unwrap().is_empty());

        // Fetching afterwards makes the block take effect retroactively.
        db.replace_country_ranges("us", &["4.5.6.0/24".to_string()])
            .unwrap();
        assert_eq!(
            db.geo_firewall_rules().unwrap(),
            vec![("4.5.6.0/24".to_string(), FirewallAction::Block)]
        );
    }

    #[test]
    fn derived_firewall_entries_combines_ip_ranges_and_geo_rules() {
        let db = Db::open_in_memory().unwrap();
        db.register_ip_range_source(&sample_ip_range_source("gptbot", Category::Ai))
            .unwrap();
        db.replace_ip_ranges("gptbot", &["4.5.6.0/24".to_string()])
            .unwrap();
        db.replace_country_ranges("us", &["7.8.9.0/24".to_string()])
            .unwrap();
        db.set_country_selected("us", true).unwrap();

        let mut derived = db.derived_firewall_entries().unwrap();
        derived.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            derived,
            vec![
                ("4.5.6.0/24".to_string(), None, FirewallAction::Block),
                ("7.8.9.0/24".to_string(), None, FirewallAction::Block),
            ]
        );
    }

    /// Where `entries` sends a connection from `ip` to `port`: the first
    /// entry that matches it, the way both firewalls walk their rules, and
    /// `None` when nothing does.
    fn verdict(
        entries: &[(String, Option<u16>, FirewallAction)],
        ip: &str,
        port: u16,
    ) -> Option<FirewallAction> {
        let ip = ip.parse().unwrap();
        entries
            .iter()
            .find(|(cidr, scope, _)| {
                scope.is_none_or(|p| p == port) && crate::ipranges::cidr_contains(cidr, ip)
            })
            .map(|(_, _, action)| *action)
    }

    /// A database with these reputation feeds switched on, each holding
    /// the ranges given.
    fn with_feeds(feeds: &[(&str, &[&str])]) -> Db {
        let db = Db::open_in_memory().unwrap();
        crate::ipranges::reputation::register_all_reputation_sources(&db).unwrap();
        for (id, cidrs) in feeds {
            let cidrs: Vec<String> = cidrs.iter().map(|c| c.to_string()).collect();
            db.replace_reputation_ranges(id, &cidrs).unwrap();
            db.set_reputation_source_enabled(id, true).unwrap();
        }
        db
    }

    /// Let's Encrypt validates from AWS; a feed of every AWS address must
    /// not take a host's certificates with it.
    #[test]
    fn a_cloud_feed_leaves_port_80_open_and_nothing_else() {
        let db = with_feeds(&[
            ("aws", &["18.216.0.0/16", "2600:1f16::/32"]),
            ("firehol-level1", &["18.216.66.0/24"]),
        ]);
        db.replace_country_ranges("cn", &["18.216.77.0/24".to_string()])
            .unwrap();
        db.set_country_selected("cn", true).unwrap();
        let entries = db.derived_firewall_entries().unwrap();

        let cases = [
            (
                "an AWS address, port 80",
                "18.216.118.75",
                80,
                Some(FirewallAction::Allow),
            ),
            (
                "an AWS address over IPv6, port 80",
                "2600:1f16::1",
                80,
                Some(FirewallAction::Allow),
            ),
            (
                "an AWS address, port 443",
                "18.216.118.75",
                443,
                Some(FirewallAction::Block),
            ),
            (
                "an AWS address an abuse feed lists",
                "18.216.66.1",
                80,
                Some(FirewallAction::Block),
            ),
            (
                "an AWS address in a blocked country",
                "18.216.77.1",
                80,
                Some(FirewallAction::Block),
            ),
        ];
        for (what, ip, port, expected) in cases {
            assert_eq!(verdict(&entries, ip, port), expected, "{what}: {entries:?}");
        }
    }

    /// `db` with Bingbot's ranges fetched, under its category, Search.
    fn with_bingbot(db: &Db, cidrs: &[&str]) {
        db.register_ip_range_source(&sample_ip_range_source("bingbot", Category::Search))
            .unwrap();
        let cidrs: Vec<String> = cidrs.iter().map(|c| c.to_string()).collect();
        db.replace_ip_ranges("bingbot", &cidrs).unwrap();
    }

    /// blocklist.de was found listing Bingbot's own addresses.
    #[test]
    fn an_abuse_feed_does_not_block_a_verified_crawler_it_lists() {
        let db = with_feeds(&[("blocklist-de", &["40.77.167.5", "198.51.100.9"])]);
        with_bingbot(&db, &["40.77.167.0/24"]);
        let entries = db.derived_firewall_entries().unwrap();

        assert_eq!(verdict(&entries, "40.77.167.5", 443), None, "{entries:?}");
        assert_eq!(
            verdict(&entries, "198.51.100.9", 443),
            Some(FirewallAction::Block),
            "{entries:?}"
        );
    }

    /// A hosting provider can be the network a crawler runs in: the rest
    /// of it is still blocked, and a country still applies to the crawler.
    #[test]
    fn a_hosting_block_leaves_out_a_crawler_inside_it() {
        let db = with_hosting_asn(8075, &["40.64.0.0/10"]);
        with_bingbot(&db, &["40.77.167.0/24"]);
        let entries = db.derived_firewall_entries().unwrap();
        let cases = [
            ("Bingbot", "40.77.167.5", None),
            ("its neighbour", "40.77.166.1", Some(FirewallAction::Block)),
            (
                "the far end of the block",
                "40.127.255.1",
                Some(FirewallAction::Block),
            ),
        ];
        for (what, ip, expected) in cases {
            assert_eq!(verdict(&entries, ip, 443), expected, "{what}: {entries:?}");
        }

        db.replace_country_ranges("us", &["40.77.0.0/16".to_string()])
            .unwrap();
        db.set_country_selected("us", true).unwrap();
        let entries = db.derived_firewall_entries().unwrap();
        assert_eq!(
            verdict(&entries, "40.77.167.5", 443),
            Some(FirewallAction::Block),
            "a blocked country: {entries:?}"
        );
    }

    /// Leaving a crawler out of the lists is not allowing it: blocking its
    /// category still blocks its ranges.
    #[test]
    fn a_crawler_whose_category_is_blocked_stays_blocked() {
        let db = with_feeds(&[("blocklist-de", &["40.77.167.5"])]);
        with_bingbot(&db, &["40.77.167.0/24"]);
        db.set_category_default(Category::Search, Policy::Blocked)
            .unwrap();
        let entries = db.derived_firewall_entries().unwrap();
        assert_eq!(
            verdict(&entries, "40.77.167.5", 443),
            Some(FirewallAction::Block),
            "{entries:?}"
        );
    }

    /// The operator's choice, for a host that renews over DNS or has no
    /// certificate.
    #[test]
    fn with_port_80_closed_a_cloud_feed_blocks_it_too() {
        let db = with_feeds(&[("aws", &["18.216.0.0/16"])]);
        db.set_cloud_port_80_open(false).unwrap();
        let entries = db.derived_firewall_entries().unwrap();
        assert_eq!(
            verdict(&entries, "18.216.118.75", 80),
            Some(FirewallAction::Block),
            "{entries:?}"
        );
    }

    /// A database with `asn` selected and holding `cidrs`.
    fn with_hosting_asn(asn: u32, cidrs: &[&str]) -> Db {
        let db = Db::open_in_memory().unwrap();
        db.add_hosting_asn(asn).unwrap();
        let cidrs: Vec<String> = cidrs.iter().map(|c| c.to_string()).collect();
        db.replace_hosting_asn_ranges(asn, "HETZNER-AS", &cidrs)
            .unwrap();
        db
    }

    /// A hosting provider is a cloud provider by another name: blocked,
    /// with port 80 left open for Let's Encrypt like the cloud feeds.
    #[test]
    fn a_hosting_asn_is_blocked_like_a_cloud_feed_port_80_and_all() {
        let db = with_hosting_asn(24940, &["5.9.0.0/16", "2a01:4f8::/32"]);
        let entries = db.derived_firewall_entries().unwrap();

        let cases = [
            ("port 80", "5.9.1.1", 80, Some(FirewallAction::Allow)),
            ("port 443", "5.9.1.1", 443, Some(FirewallAction::Block)),
            (
                "IPv6, port 443",
                "2a01:4f8::1",
                443,
                Some(FirewallAction::Block),
            ),
            ("outside its ranges", "5.10.1.1", 443, None),
        ];
        for (what, ip, port, expected) in cases {
            assert_eq!(verdict(&entries, ip, port), expected, "{what}: {entries:?}");
        }

        db.set_cloud_port_80_open(false).unwrap();
        let entries = db.derived_firewall_entries().unwrap();
        assert_eq!(
            verdict(&entries, "5.9.1.1", 80),
            Some(FirewallAction::Block),
            "with port 80 closed: {entries:?}"
        );
    }

    #[test]
    fn a_hosting_asn_selection_persists_and_removing_it_forgets_its_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite3");
        {
            let db = Db::open(&path).unwrap();
            assert!(db.add_hosting_asn(24940).unwrap());
            assert!(!db.add_hosting_asn(24940).unwrap(), "added twice");
            db.replace_hosting_asn_ranges(24940, "HETZNER-AS", &["5.9.0.0/16".to_string()])
                .unwrap();
        }

        let db = Db::open(&path).unwrap();
        let selected = db.list_hosting_asns().unwrap();
        assert_eq!(selected.len(), 1, "{selected:?}");
        assert_eq!(selected[0].asn, 24940);
        assert_eq!(selected[0].range_count, 1);
        assert_eq!(selected[0].description.as_deref(), Some("HETZNER-AS"));

        assert!(db.remove_hosting_asn(24940).unwrap());
        assert!(db.list_hosting_asns().unwrap().is_empty());
        assert!(
            db.hosting_asn_ranges().unwrap().is_empty(),
            "a removed ASN's ranges stayed behind"
        );
    }

    /// Only a selected ASN's ranges are ever kept.
    #[test]
    fn ranges_for_an_unselected_asn_are_refused() {
        let db = Db::open_in_memory().unwrap();
        let err = db
            .replace_hosting_asn_ranges(24940, "HETZNER-AS", &["5.9.0.0/16".to_string()])
            .unwrap_err();
        assert!(err.to_string().contains("not selected"), "was: {err:#}");
        assert!(db.hosting_asn_ranges().unwrap().is_empty());
    }

    /// An Allow ahead of the catch-all would open port 80 to every cloud
    /// address outside the allowed countries.
    #[test]
    fn in_allowlist_mode_a_cloud_feed_opens_nothing() {
        let db = with_feeds(&[("aws", &["18.216.0.0/16"])]);
        db.set_geo_mode(GeoMode::Allowlist).unwrap();
        db.replace_country_ranges("de", &["18.216.0.0/17".to_string()])
            .unwrap();
        db.set_country_selected("de", true).unwrap();
        let entries = db.derived_firewall_entries().unwrap();

        let cases = [
            (
                "an AWS address outside the allowed country",
                "18.216.200.1",
                Some(FirewallAction::Block),
            ),
            (
                "an AWS address inside the allowed country",
                "18.216.1.1",
                Some(FirewallAction::Block),
            ),
        ];
        for (what, ip, expected) in cases {
            assert_eq!(verdict(&entries, ip, 80), expected, "{what}: {entries:?}");
        }
    }

    /// A real signature survives reopening — otherwise the dashboard would
    /// claim the script was stale after every restart. (Dropping the old
    /// verbatim dumps is `schema`'s job, once, on upgrade.)
    #[test]
    fn opening_a_database_keeps_a_digest_firewall_signature() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("current.sqlite3");
        let digest = crate::firewall::rules_signature(&[crate::testing::block("1.2.3.4")]);
        {
            let db = Db::open(&path).unwrap();
            db.set_firewall_rendered_signature(&digest).unwrap();
        }

        for _ in 0..2 {
            let reopened = Db::open(&path).unwrap();
            assert_eq!(
                reopened.get_firewall_rendered_signature().unwrap(),
                Some(digest.clone())
            );
        }
    }

    #[test]
    fn firewall_rendered_signature_is_none_before_any_render() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(db.get_firewall_rendered_signature().unwrap(), None);
    }

    #[test]
    fn set_firewall_rendered_signature_round_trips_and_updates() {
        let db = Db::open_in_memory().unwrap();
        db.set_firewall_rendered_signature("sig-a").unwrap();
        assert_eq!(
            db.get_firewall_rendered_signature().unwrap(),
            Some("sig-a".to_string())
        );

        db.set_firewall_rendered_signature("sig-b").unwrap();
        assert_eq!(
            db.get_firewall_rendered_signature().unwrap(),
            Some("sig-b".to_string())
        );
    }

    #[test]
    fn access_log_offset_is_none_for_a_path_never_recorded() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(
            db.get_access_log_offset("/var/log/nginx/access.log")
                .unwrap(),
            None
        );
    }

    #[test]
    fn set_access_log_offset_round_trips_and_updates() {
        let db = Db::open_in_memory().unwrap();
        db.set_access_log_offset("/var/log/nginx/access.log", 1234)
            .unwrap();
        assert_eq!(
            db.get_access_log_offset("/var/log/nginx/access.log")
                .unwrap(),
            Some(1234)
        );

        db.set_access_log_offset("/var/log/nginx/access.log", 5678)
            .unwrap();
        assert_eq!(
            db.get_access_log_offset("/var/log/nginx/access.log")
                .unwrap(),
            Some(5678)
        );
    }

    #[test]
    fn access_log_offset_is_tracked_independently_per_path() {
        let db = Db::open_in_memory().unwrap();
        db.set_access_log_offset("a.log", 10).unwrap();
        db.set_access_log_offset("b.log", 20).unwrap();

        assert_eq!(db.get_access_log_offset("a.log").unwrap(), Some(10));
        assert_eq!(db.get_access_log_offset("b.log").unwrap(), Some(20));
    }

    #[test]
    fn record_user_agent_hits_keeps_512_characters_of_a_user_agent() {
        let db = Db::open_in_memory().unwrap();
        let long = "é".repeat(8 * 1024);
        let also_long = format!("{}different tail", "é".repeat(600));
        let counts = HashMap::from([(long, 2), (also_long, 3)]);

        db.record_user_agent_hits(&counts, 1000).unwrap();

        let stats = db.list_user_agent_stats().unwrap();
        assert_eq!(
            stats.len(),
            1,
            "the same first 512 characters are one agent"
        );
        assert_eq!(stats[0].user_agent, "é".repeat(MAX_STORED_USER_AGENT_CHARS));
        assert_eq!(stats[0].hit_count, 5);
    }

    /// Whatever the stats hold fits in an NGINX pattern once escaped, and
    /// can be blocked from them unless it has a backslash, which a blocked
    /// user agent may not: an unanchored pattern still matches the whole
    /// user agent it was cut from.
    #[test]
    fn a_stored_user_agent_can_always_be_blocked() {
        for (what, user_agent, blockable) in [
            ("backslashes", "a\\".repeat(600), false),
            ("regex syntax", "a.".repeat(600), true),
            ("four-byte characters", "🦀".repeat(600), true),
        ] {
            let stored = stored_user_agent(&user_agent);
            assert!(user_agent.starts_with(stored), "{what}");
            assert!(!stored.ends_with('\\'), "{what}");
            assert!(
                escape_regex_literal(stored).len() <= crate::nginx::MAX_PATTERN_LEN,
                "{what}: {} bytes escaped",
                escape_regex_literal(stored).len()
            );
            let db = Db::open_in_memory().unwrap();
            assert_eq!(
                db.block_user_agent(stored).is_ok(),
                blockable,
                "{what}: blocking it"
            );
        }
        assert_eq!(
            stored_user_agent("curl/8.0"),
            "curl/8.0",
            "short is unchanged"
        );
    }

    /// The cap holds as rows are written, not only at the daily prune, and
    /// keeps the agents seen most over a flood of ones seen once.
    #[test]
    fn user_agent_stats_never_grow_past_their_cap() {
        let db = Db::open_in_memory().unwrap();
        db.record_user_agent_hits(&HashMap::from([("Mozilla/5.0".to_string(), 50)]), 1000)
            .unwrap();
        let flood: HashMap<String, u64> = (0..USER_AGENT_STATS_MAX_ROWS)
            .map(|n| (format!("flood/{n}"), 1))
            .collect();

        db.record_user_agent_hits(&flood, 2000).unwrap();

        let rows: i64 = db
            .conn
            .query_row("SELECT COUNT(*) FROM user_agent_stats", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows as usize, USER_AGENT_STATS_MAX_ROWS);
        assert_eq!(
            db.user_agent_stat("Mozilla/5.0")
                .unwrap()
                .map(|s| s.hit_count),
            Some(50),
            "the busy agent was evicted for the flood"
        );
    }

    #[test]
    fn capping_user_agent_stats_drops_the_least_hit_then_the_oldest() {
        let db = Db::open_in_memory().unwrap();
        for (agent, hits, seen) in [("busy", 9, 100), ("old", 1, 100), ("new", 1, 200)] {
            db.record_user_agent_hits(&HashMap::from([(agent.to_string(), hits)]), seen)
                .unwrap();
        }

        assert_eq!(db.cap_user_agent_stats(2).unwrap(), 1);

        let left: Vec<String> = db
            .list_user_agent_stats()
            .unwrap()
            .into_iter()
            .map(|s| s.user_agent)
            .collect();
        assert_eq!(left, ["busy", "new"]);
    }

    #[test]
    fn record_user_agent_hits_inserts_new_rows() {
        let db = Db::open_in_memory().unwrap();
        let mut counts = HashMap::new();
        counts.insert("Mozilla/5.0".to_string(), 3);
        counts.insert("curl/8.0".to_string(), 1);

        db.record_user_agent_hits(&counts, 1000).unwrap();

        let stats = db.list_user_agent_stats().unwrap();
        assert_eq!(stats.len(), 2);
        let mozilla = stats
            .iter()
            .find(|s| s.user_agent == "Mozilla/5.0")
            .unwrap();
        assert_eq!(mozilla.hit_count, 3);
        assert_eq!(mozilla.last_seen_at, 1000);
    }

    #[test]
    fn record_user_agent_hits_accumulates_rather_than_replaces() {
        let db = Db::open_in_memory().unwrap();
        let mut first = HashMap::new();
        first.insert("Mozilla/5.0".to_string(), 3);
        db.record_user_agent_hits(&first, 1000).unwrap();

        let mut second = HashMap::new();
        second.insert("Mozilla/5.0".to_string(), 2);
        db.record_user_agent_hits(&second, 2000).unwrap();

        let stats = db.list_user_agent_stats().unwrap();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].hit_count, 5);
        assert_eq!(stats[0].last_seen_at, 2000);
    }

    #[test]
    fn list_user_agent_stats_is_sorted_by_hit_count_descending() {
        let db = Db::open_in_memory().unwrap();
        let mut counts = HashMap::new();
        counts.insert("rare-bot".to_string(), 1);
        counts.insert("common-bot".to_string(), 50);
        db.record_user_agent_hits(&counts, 1000).unwrap();

        let stats = db.list_user_agent_stats().unwrap();
        assert_eq!(stats[0].user_agent, "common-bot");
        assert_eq!(stats[1].user_agent, "rare-bot");
    }

    fn bot_with(slug: &str, pattern: &str, ai: bool, search: bool, scanner: bool) -> NewBot {
        NewBot {
            slug: slug.to_string(),
            name: slug.to_string(),
            is_ai: ai,
            is_search_engine: search,
            is_scanner: scanner,
            user_agent_pattern: pattern.to_string(),
            source_id: "test".to_string(),
        }
    }

    fn db_with_a_mixed_bot_list() -> Db {
        let db = Db::open_in_memory().unwrap();
        db.register_source(&Source {
            id: "test".to_string(),
            name: "Test".to_string(),
            url: "https://example.invalid/l".to_string(),
            last_fetched_at: None,
            bot_count: 0,
        })
        .unwrap();
        for bot in [
            bot_with("gptbot", "GPTBot", true, false, false),
            bot_with("googlebot", "Googlebot", false, true, false),
            // The case the whole mode turns on: catalogued, obviously a
            // crawler, and carrying no category at all. 642 of 1,606 bots
            // on a real host look like this.
            bot_with("ahrefs-site-audit", "AhrefsSiteAudit", false, false, false),
            bot_with("lets-encrypt", "Let's Encrypt", false, false, false),
        ] {
            db.upsert_bot(&bot).unwrap();
        }
        db
    }

    /// The finding that decided the design: forcing the three categories
    /// to Blocked leaves every uncategorised bot allowed, which is not
    /// "humans only" by any reading.
    #[test]
    fn category_policies_alone_cannot_block_an_uncategorised_bot() {
        let db = db_with_a_mixed_bot_list();
        for category in [Category::Ai, Category::Search, Category::Scanner] {
            db.set_category_default(category, Policy::Blocked).unwrap();
        }

        let patterns = db
            .compute_blocked_patterns(Policy::Blocked, Policy::Blocked, Policy::Blocked, &[])
            .unwrap();

        assert!(
            !patterns.iter().any(|p| p == "AhrefsSiteAudit"),
            "an uncategorised bot was blocked by category policies alone: {patterns:?}"
        );
    }

    /// A new database opens the simple TUI; one from before it existed
    /// opens the screens its operator knows; a choice beats both.
    #[test]
    fn the_tui_opens_simple_on_a_new_database_and_advanced_on_an_older_one() {
        let new = Db::open_in_memory().unwrap();
        let older = Db::open_in_memory().unwrap();
        older
            .set_int_setting(
                keys::DEFAULTS_GENERATION,
                i64::from(SIMPLE_UI_INTRODUCED_IN) - 1,
            )
            .unwrap();
        let chosen = Db::open_in_memory().unwrap();
        chosen.set_ui_mode(UiMode::Advanced).unwrap();

        for (what, db, expected) in [
            ("a new database", &new, UiMode::Simple),
            ("an older database", &older, UiMode::Advanced),
            ("a choice", &chosen, UiMode::Advanced),
        ] {
            assert_eq!(db.get_ui_mode().unwrap(), expected, "{what}");
        }
    }

    /// And with the mode on, it is.
    #[test]
    fn humans_only_blocks_every_catalogued_bot_including_uncategorised_ones() {
        let db = db_with_a_mixed_bot_list();
        db.set_humans_only(true).unwrap();

        let patterns = db
            .compute_blocked_patterns(Policy::Allowed, Policy::Allowed, Policy::Allowed, &[])
            .unwrap();

        for expected in ["GPTBot", "Googlebot", "AhrefsSiteAudit"] {
            assert!(
                patterns.iter().any(|p| p == expected),
                "{expected} was not blocked: {patterns:?}"
            );
        }
    }

    /// The old-browser list is off until it is switched on, and then joins
    /// the block on every site, whatever the categories say.
    #[test]
    fn old_browsers_are_blocked_only_once_switched_on() {
        let db = db_with_a_mixed_bot_list();
        let has_them = |db: &Db| {
            db.compute_blocked_patterns(Policy::Allowed, Policy::Allowed, Policy::Allowed, &[])
                .unwrap()
                .iter()
                .any(|p| p == r"NetFront")
        };
        assert!(!has_them(&db), "on before anyone switched it on");
        db.set_block_old_browsers(true).unwrap();
        assert!(has_them(&db), "switched on and not in the block");
        db.set_block_old_browsers(false).unwrap();
        assert!(!has_them(&db), "still blocked after switching it off");
    }

    /// A site's own overrides cannot lift it: the list has no bots and no
    /// category for them to reach.
    #[test]
    fn old_browsers_are_blocked_on_a_site_that_allows_every_category() {
        let db = db_with_a_mixed_bot_list();
        db.upsert_site("a.example", "/tmp/a").unwrap();
        let site = db.list_sites().unwrap()[0].id;
        for category in [Category::Ai, Category::Search, Category::Scanner] {
            db.set_site_category_override(site, category, Some(Policy::Allowed))
                .unwrap();
        }
        db.set_block_old_browsers(true).unwrap();
        let patterns = db.blocked_user_agent_patterns_for_site(site).unwrap();
        assert!(
            patterns.iter().any(|p| p == r"NetFront"),
            "the site's overrides lifted the old-browser list: {patterns:?}"
        );
    }

    /// Humans only blocks bots; these may be people, so it leaves the
    /// old-browser switch where it was.
    #[test]
    fn humans_only_does_not_block_old_browsers() {
        let db = db_with_a_mixed_bot_list();
        db.set_humans_only(true).unwrap();
        let patterns = db
            .compute_blocked_patterns(Policy::Blocked, Policy::Blocked, Policy::Blocked, &[])
            .unwrap();
        assert!(
            !patterns.iter().any(|p| p == r"NetFront"),
            "humans only turned the old-browser list on: {patterns:?}"
        );
    }

    /// The HTTP-library list is off until it is switched on, and then
    /// joins the block on every site, whatever the categories say.
    #[test]
    fn http_libraries_are_blocked_only_once_switched_on() {
        let db = db_with_a_mixed_bot_list();
        let has_them = |db: &Db| {
            db.compute_blocked_patterns(Policy::Allowed, Policy::Allowed, Policy::Allowed, &[])
                .unwrap()
                .iter()
                .any(|p| p == r"python-requests/")
        };
        assert!(!has_them(&db), "on before anyone switched it on");
        db.set_block_http_libraries(true).unwrap();
        assert!(has_them(&db), "switched on and not in the block");
        db.set_block_http_libraries(false).unwrap();
        assert!(!has_them(&db), "still blocked after switching it off");
    }

    /// A site's own overrides cannot lift it, as they cannot lift the
    /// old-browser list.
    #[test]
    fn http_libraries_are_blocked_on_a_site_that_allows_every_category() {
        let db = db_with_a_mixed_bot_list();
        db.upsert_site("a.example", "/tmp/a").unwrap();
        let site = db.list_sites().unwrap()[0].id;
        for category in [Category::Ai, Category::Search, Category::Scanner] {
            db.set_site_category_override(site, category, Some(Policy::Allowed))
                .unwrap();
        }
        db.set_block_http_libraries(true).unwrap();
        let patterns = db.blocked_user_agent_patterns_for_site(site).unwrap();
        assert!(
            patterns.iter().any(|p| p == r"python-requests/"),
            "the site's overrides lifted the HTTP-library list: {patterns:?}"
        );
    }

    /// Where old browsers may be people, these are programs: humans only
    /// blocks them with its own switch left off.
    #[test]
    fn humans_only_blocks_http_libraries() {
        let db = db_with_a_mixed_bot_list();
        db.set_humans_only(true).unwrap();
        let patterns = db
            .compute_blocked_patterns(Policy::Blocked, Policy::Blocked, Policy::Blocked, &[])
            .unwrap();
        assert!(
            patterns.iter().any(|p| p == r"python-requests/"),
            "humans only let python-requests through: {patterns:?}"
        );
    }

    /// The one exception, and the reason it exists: blocking ACME
    /// validation breaks renewal, and the breakage shows up as an expired
    /// certificate two months later.
    #[test]
    fn humans_only_still_lets_lets_encrypt_through() {
        let db = db_with_a_mixed_bot_list();
        db.set_humans_only(true).unwrap();

        let patterns = db
            .compute_blocked_patterns(Policy::Blocked, Policy::Blocked, Policy::Blocked, &[])
            .unwrap();

        assert!(
            !patterns.iter().any(|p| p.contains("Let's Encrypt")),
            "certificate renewal was blocked: {patterns:?}"
        );
    }

    /// A system-wide switch that any of 1,606 per-bot rows could opt out
    /// of would not be one.
    #[test]
    fn humans_only_outranks_a_per_bot_allow() {
        let db = db_with_a_mixed_bot_list();
        db.set_bot_status("googlebot", BotStatus::Allowed).unwrap();
        db.set_humans_only(true).unwrap();

        let patterns = db
            .compute_blocked_patterns(Policy::Allowed, Policy::Allowed, Policy::Allowed, &[])
            .unwrap();

        assert!(patterns.iter().any(|p| p == "Googlebot"), "{patterns:?}");
    }

    /// Reading a category back reports what is *in force*, so the screens
    /// and the rendered config cannot disagree...
    #[test]
    fn humans_only_forces_every_category_to_blocked() {
        let db = Db::open_in_memory().unwrap();
        db.set_category_default(Category::Search, Policy::Allowed)
            .unwrap();
        db.set_humans_only(true).unwrap();

        for category in [Category::Ai, Category::Search, Category::Scanner] {
            assert_eq!(db.get_category_default(category).unwrap(), Policy::Blocked);
        }
    }

    /// ...while the stored value is left alone, so turning the mode off
    /// gives the operator their own settings back rather than three
    /// blocked categories and no record of what they chose.
    #[test]
    fn turning_humans_only_off_restores_the_stored_policies() {
        let db = Db::open_in_memory().unwrap();
        db.set_category_default(Category::Search, Policy::Allowed)
            .unwrap();

        db.set_humans_only(true).unwrap();
        assert_eq!(
            db.get_stored_category_default(Category::Search).unwrap(),
            Policy::Allowed,
            "the stored value was overwritten"
        );

        db.set_humans_only(false).unwrap();
        assert_eq!(
            db.get_category_default(Category::Search).unwrap(),
            Policy::Allowed
        );
    }

    #[test]
    fn user_agent_stat_reads_one_row_without_listing_the_table() {
        let db = Db::open_in_memory().unwrap();
        let mut counts = HashMap::new();
        counts.insert("curl/8.0".to_string(), 7);
        counts.insert("wget/1.21".to_string(), 3);
        db.record_user_agent_hits(&counts, 1_700_000_000).unwrap();

        let stat = db.user_agent_stat("curl/8.0").unwrap().unwrap();

        assert_eq!(stat.hit_count, 7);
        assert_eq!(stat.last_seen_at, 1_700_000_000);
        assert!(db.user_agent_stat("never-seen/1.0").unwrap().is_none());
    }

    /// The merged `bots` row keeps a single `source_id` — whichever list
    /// wrote it last. "Three lists carry this" is a different claim from
    /// "one does", and only `bot_source_entries` can tell them apart.
    #[test]
    fn a_bot_s_contributing_sources_are_listed_by_name() {
        let db = Db::open_in_memory().unwrap();
        for (id, name) in [("second", "Second list"), ("first", "First list")] {
            db.register_source(&Source {
                id: id.to_string(),
                name: name.to_string(),
                url: "https://example.invalid/list".to_string(),
                last_fetched_at: None,
                bot_count: 0,
            })
            .unwrap();
            db.upsert_bot(&NewBot {
                slug: "gptbot".to_string(),
                name: "GPTBot".to_string(),
                is_ai: true,
                is_search_engine: false,
                is_scanner: false,
                user_agent_pattern: "GPTBot".to_string(),
                source_id: id.to_string(),
            })
            .unwrap();
        }

        assert_eq!(
            db.bot_source_names_for_slug("gptbot").unwrap(),
            vec!["First list".to_string(), "Second list".to_string()]
        );
        assert!(db
            .bot_source_names_for_slug("unheard-of")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn prune_user_agent_stats_drops_only_rows_past_the_window() {
        let db = Db::open_in_memory().unwrap();
        let mut old = HashMap::new();
        old.insert("gone-since-spring".to_string(), 1);
        db.record_user_agent_hits(&old, 1_000).unwrap();
        let mut recent = HashMap::new();
        recent.insert("still-crawling".to_string(), 1);
        db.record_user_agent_hits(&recent, 5_000).unwrap();

        let pruned = db.prune_user_agent_stats(2_000, usize::MAX).unwrap();

        assert_eq!(pruned, 1);
        let left = db.list_user_agent_stats().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].user_agent, "still-crawling");
    }

    /// A row seen exactly at the cutoff is inside the window, not outside
    /// it — the boundary is `<`, not `<=`. Worth pinning because the two
    /// read identically at a glance and only one of them keeps an agent
    /// last seen this very second.
    #[test]
    fn prune_user_agent_stats_keeps_a_row_seen_exactly_at_the_cutoff() {
        let db = Db::open_in_memory().unwrap();
        let mut counts = HashMap::new();
        counts.insert("on-the-line".to_string(), 1);
        db.record_user_agent_hits(&counts, 2_000).unwrap();

        assert_eq!(db.prune_user_agent_stats(2_000, usize::MAX).unwrap(), 0);
        assert_eq!(db.list_user_agent_stats().unwrap().len(), 1);
    }

    /// The backstop the age window cannot provide: every one of these is
    /// recent, so the window keeps all of them, and only the row cap
    /// stops a rotating-user-agent flood from filling the table.
    #[test]
    fn prune_user_agent_stats_enforces_the_row_cap_on_rows_inside_the_window() {
        let db = Db::open_in_memory().unwrap();
        for n in 0..10 {
            let mut counts = HashMap::new();
            counts.insert(format!("flood-{n}"), 1);
            // Ascending timestamps, so "newest" is unambiguous.
            db.record_user_agent_hits(&counts, 1_000 + n as i64)
                .unwrap();
        }

        let pruned = db.prune_user_agent_stats(0, 3).unwrap();

        assert_eq!(pruned, 7);
        let left = db.list_user_agent_stats().unwrap();
        let mut names: Vec<&str> = left.iter().map(|s| s.user_agent.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["flood-7", "flood-8", "flood-9"],
            "kept the wrong rows"
        );
    }

    /// Eviction order is least-recently-seen, *not* lowest-hit-count.
    /// `hit_count` is a lifetime total, so a busy agent that stopped
    /// months ago outranks a new arrival on hits while being exactly the
    /// row worth losing. This test fails if someone "improves" the
    /// ordering to `hit_count ASC`.
    #[test]
    fn prune_user_agent_stats_evicts_the_least_recently_seen_not_the_least_busy() {
        let db = Db::open_in_memory().unwrap();
        let mut busy_but_gone = HashMap::new();
        busy_but_gone.insert("was-everywhere".to_string(), 10_000);
        db.record_user_agent_hits(&busy_but_gone, 1_000).unwrap();
        let mut quiet_but_here = HashMap::new();
        quiet_but_here.insert("just-arrived".to_string(), 1);
        db.record_user_agent_hits(&quiet_but_here, 9_000).unwrap();

        db.prune_user_agent_stats(0, 1).unwrap();

        let left = db.list_user_agent_stats().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].user_agent, "just-arrived");
    }

    #[test]
    fn prune_user_agent_stats_leaves_a_table_inside_both_limits_alone() {
        let db = Db::open_in_memory().unwrap();
        let mut counts = HashMap::new();
        counts.insert("well-behaved".to_string(), 5);
        db.record_user_agent_hits(&counts, 5_000).unwrap();

        assert_eq!(db.prune_user_agent_stats(1_000, 100).unwrap(), 0);
        assert_eq!(db.list_user_agent_stats().unwrap().len(), 1);
    }

    /// Pruning frees pages onto SQLite's freelist but does not shrink the
    /// file; only `vacuum` returns them to the filesystem. Both halves are
    /// asserted here because the second is the one an admin looking at
    /// `du` actually cares about, and a cleanup that only did the first
    /// would look like it had done nothing.
    #[test]
    fn vacuum_returns_pruned_space_to_the_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("size.sqlite3");
        let db = Db::open(&path).unwrap();

        // A few long user agents rather than many short ones: the file has
        // to be measurably smaller afterwards, and each one's overflow
        // pages buy that for one insert rather than dozens. This file's
        // tests have a 300ms budget and a file-backed `Db::open` has
        // already spent most of it.
        let mut counts = HashMap::new();
        for n in 0..40 {
            counts.insert(format!("agent-{n}-{}", "x".repeat(4_000)), 1);
        }
        db.record_user_agent_hits(&counts, 1_000).unwrap();
        let grown = db.size_on_disk().unwrap().expect("a file-backed database");

        db.prune_user_agent_stats(2_000, usize::MAX).unwrap();
        let pruned = db.size_on_disk().unwrap().unwrap();
        assert_eq!(
            pruned.bytes, grown.bytes,
            "deleting rows must not shrink the file"
        );
        assert!(
            pruned.free_bytes > 0,
            "the freed pages should be on the freelist"
        );

        let reclaimed = db.vacuum().unwrap();
        let after = db.size_on_disk().unwrap().unwrap();
        assert!(after.bytes < grown.bytes, "vacuum should shrink the file");
        assert_eq!(reclaimed, grown.bytes - after.bytes);
        assert_eq!(after.free_bytes, 0, "vacuum should leave no freelist");
        // Under WAL the file itself only shrinks once the rewrite is
        // checkpointed back into it, and the `-wal` holds a copy until then.
        let on_disk = |suffix: &str| {
            std::fs::metadata(dir.path().join(format!("size.sqlite3{suffix}")))
                .map(|meta| meta.len())
                .unwrap_or(0)
        };
        assert_eq!(on_disk(""), after.bytes, "the file on disk did not shrink");
        assert_eq!(on_disk("-wal"), 0, "the -wal still holds the rewrite");
    }

    /// An in-memory database has no file, and saying "0 bytes" about one
    /// would be a measurement rather than the absence of one.
    #[test]
    fn size_on_disk_is_none_for_an_in_memory_database() {
        assert_eq!(Db::open_in_memory().unwrap().size_on_disk().unwrap(), None);
    }

    #[test]
    fn every_block_response_round_trips_through_storage() {
        for response in BlockResponse::ALL {
            assert_eq!(BlockResponse::from_stored(response.stored()), response);
        }
    }

    /// The two values that predate the wider set must keep meaning what
    /// they meant, or an upgrade silently changes what an installed site
    /// returns.
    #[test]
    fn the_original_stored_values_are_unchanged() {
        assert_eq!(BlockResponse::from_stored("403"), BlockResponse::Forbidden);
        assert_eq!(BlockResponse::from_stored("444"), BlockResponse::Close);
        assert_eq!(BlockResponse::Forbidden.stored(), "403");
        assert_eq!(BlockResponse::Close.stored(), "444");
    }

    #[test]
    fn an_unrecognised_stored_response_falls_back_to_403() {
        // A value written by a newer build must not break an older one.
        // "402" is here on purpose: it was briefly a real option, so a
        // database written during that window must still open cleanly.
        assert_eq!(BlockResponse::from_stored("402"), BlockResponse::Forbidden);
        assert_eq!(BlockResponse::from_stored("451"), BlockResponse::Forbidden);
        assert_eq!(
            BlockResponse::from_stored("banana"),
            BlockResponse::Forbidden
        );
        assert_eq!(BlockResponse::from_stored(""), BlockResponse::Forbidden);
    }

    // ---- one row per rule ----

    fn detector_rule(address: &str) -> NewFirewallRule {
        NewFirewallRule {
            address: address.to_string(),
            port: None,
            action: FirewallAction::Block,
            source: RuleSource::Detector(crate::protection::Detector::WebScanners),
            evidence: Some("\"GET /wp-admin HTTP/1.1\" 404".to_string()),
        }
    }

    /// Two writers adding the same rule — the TUI's cron and a `batch`
    /// from crontab, say — end with one row, not two.
    #[test]
    fn adding_a_rule_that_exists_extends_it_and_keeps_when_and_why() {
        let db = Db::open_in_memory().unwrap();
        let first = db
            .add_firewall_rule_with_ttl(&detector_rule("198.51.100.7"), 3_600)
            .unwrap();
        db.conn
            .execute("UPDATE firewall_rules SET created_at = 5", [])
            .unwrap();

        let again = db
            .add_firewall_rule_with_ttl(
                &NewFirewallRule {
                    source: RuleSource::Cli,
                    evidence: None,
                    ..detector_rule("198.51.100.7")
                },
                86_400,
            )
            .unwrap();

        assert_eq!(again, first, "the same row");
        let rules = db.list_firewall_rules().unwrap();
        assert_eq!(rules.len(), 1, "{rules:?}");
        let rule = &rules[0];
        assert!(rule.expires_at.unwrap() - now() > 3_600, "the later expiry");
        assert_eq!(rule.created_at, Some(5), "first blocked");
        assert_eq!(
            rule.source,
            Some(RuleSource::Detector(
                crate::protection::Detector::WebScanners
            ))
        );
        assert!(rule.evidence.is_some(), "the first evidence stays");
    }

    #[test]
    fn a_shorter_or_permanent_addition_never_shortens_a_rule() {
        let db = Db::open_in_memory().unwrap();
        db.add_firewall_rule_with_ttl(&detector_rule("198.51.100.7"), 86_400)
            .unwrap();
        db.add_firewall_rule_with_ttl(&detector_rule("198.51.100.7"), 60)
            .unwrap();
        assert!(db.list_firewall_rules().unwrap()[0].expires_at.unwrap() - now() > 3_600);

        db.add_firewall_rule(&detector_rule("198.51.100.7"))
            .unwrap();
        db.add_firewall_rule_with_ttl(&detector_rule("198.51.100.7"), 60)
            .unwrap();
        assert_eq!(
            db.list_firewall_rules().unwrap()[0].expires_at,
            None,
            "permanent stays permanent"
        );
    }

    /// An expired row not yet pruned is a block that is over; adding the
    /// address again is a new block, with its own time and reason.
    #[test]
    fn adding_over_an_expired_row_starts_a_new_block() {
        let db = Db::open_in_memory().unwrap();
        db.add_firewall_rule_with_ttl(&detector_rule("198.51.100.7"), -10)
            .unwrap();
        db.conn
            .execute("UPDATE firewall_rules SET created_at = 5", [])
            .unwrap();

        db.add_firewall_rule(&NewFirewallRule {
            source: RuleSource::Cli,
            evidence: None,
            ..detector_rule("198.51.100.7")
        })
        .unwrap();

        let rule = &db.list_firewall_rules().unwrap()[0];
        assert_eq!(rule.expires_at, None);
        assert_eq!(rule.source, Some(RuleSource::Cli));
        assert_eq!(rule.evidence, None);
        assert!(rule.created_at.unwrap() > 5);
    }

    /// A different verdict or port is a different rule.
    #[test]
    fn the_same_address_with_another_verdict_or_port_is_its_own_rule() {
        let db = Db::open_in_memory().unwrap();
        for (port, action) in [
            (None, FirewallAction::Block),
            (None, FirewallAction::Allow),
            (Some(22), FirewallAction::Block),
        ] {
            db.add_firewall_rule(&NewFirewallRule {
                port,
                action,
                ..detector_rule("198.51.100.7")
            })
            .unwrap();
        }
        assert_eq!(db.list_firewall_rules().unwrap().len(), 3);
    }

    /// Blocking by hand what a detector blocked keeps the detector's
    /// explanation, and an Allow for the address is turned into the block
    /// rather than left to win ahead of it.
    #[test]
    fn blocking_by_hand_merges_every_rule_for_the_address_into_one_block() {
        let db = Db::open_in_memory().unwrap();
        db.add_firewall_rule(&NewFirewallRule {
            action: FirewallAction::Allow,
            ..detector_rule("198.51.100.7")
        })
        .unwrap();
        db.add_firewall_rule_with_ttl(&detector_rule("198.51.100.7"), 60)
            .unwrap();

        db.block_address_permanently("198.51.100.7", RuleSource::Tui, Some("seen"))
            .unwrap();

        let rules = db.list_firewall_rules().unwrap();
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].action, FirewallAction::Block);
        assert_eq!(rules[0].expires_at, None);
        assert_eq!(
            rules[0].source,
            Some(RuleSource::Detector(
                crate::protection::Detector::WebScanners
            ))
        );
    }

    #[test]
    fn blocking_a_new_address_by_hand_records_the_front_end_and_what_it_saw() {
        let db = Db::open_in_memory().unwrap();
        db.block_address_permanently("198.51.100.7", RuleSource::Web, Some("3 failed SSH logins"))
            .unwrap();
        let rule = &db.list_firewall_rules().unwrap()[0];
        assert_eq!(rule.source, Some(RuleSource::Web));
        assert_eq!(rule.evidence.as_deref(), Some("3 failed SSH logins"));
    }
}
