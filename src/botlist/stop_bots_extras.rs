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

//! stop-bots' own list: bots seen hitting a real server that none of the
//! three upstream lists carried.
//!
//! **The only source here that is compiled in rather than downloaded.**
//! That is the point of it — a fresh install is covered before it has
//! network access, before `update-bot-lists` has ever run, and on a host
//! that cannot reach GitHub at all. [`fetch`] returns nothing and
//! [`parse`] ignores its argument; the list is [`EXTRAS`] below.
//!
//! ## Where these came from
//!
//! Two months of one server's NGINX access log — 6,493 distinct user
//! agents over ~500k requests — matched against every pattern the three
//! upstream sources contribute (1,606 of them). 5,283 user agents matched
//! none, almost all of them ordinary browsers; what is below is the
//! residue that was unambiguously a bot, generalised from the exact
//! strings seen to the bot's *name*.
//!
//! A second pass on 2026-09-27 read a host's log from April to September —
//! 451,038 requests, 7,738 distinct user agents — against the patterns that
//! host was *actually enforcing*, not against the lists. That difference
//! found three bots ArcJet carries with no category at all (`l9explore`,
//! ipip.net's banner grabber, BitSight), which therefore no policy could
//! block. They are here under ArcJet's own names so the entries merge and
//! the merged bot gains the flag.
//!
//! ## What is deliberately not here
//!
//! - **General HTTP clients.** `curl`, `python-requests`, `axios`,
//!   `HeadlessChrome` and `WordPress/` are carried by ArcJet with no
//!   category, deliberately: health checks, webhooks and a site's own
//!   scripts use them too. A host that sees them misbehave blocks the one
//!   bot by hand — which is what the host this list came from did with
//!   `curl/7.74.0` — rather than every host blocking them by default.
//! - **Site-specific strings.** A URL that arrived in the user-agent field
//!   (`http://example.invalid/wp-admin/install.php`) is an attack
//!   artifact, not a user agent, and one server's own hostname is nobody
//!   else's problem.
//! - **Real software pinned to a build.** `eMClient/10.4.4867.0` is a mail
//!   client; blocking two exact build numbers helps no one and blocking
//!   the product would be wrong.
//! - **Names too generic to be safe in a substring match.** `Scanner/1.0`
//!   and a bare `scanner` were both seen; either would match a third of
//!   the list below and plenty of software that is not a bot.
//! - **A bare `Googlebot` as something to *block*.** It is carried, but as
//!   a `Search` entry, so the search category decides. An impersonator
//!   using the name is caught by address, not by string — see the comment
//!   on that entry.
//! - **`Let's Encrypt validation server`.** Seen 68 times, and blocking it
//!   breaks ACME HTTP-01 renewal in a way that surfaces as an expired
//!   certificate two months later. There is a test that no pattern here
//!   matches it.
//!
//! ## Versions are stripped on purpose
//!
//! Every pattern is the bot's bare name. The upstream lists' own worst
//! entry is `Googlebot\/`, which stops matching the moment a client drops
//! the version — over-specific patterns are exactly the failure this list
//! exists to correct, so repeating it would be perverse.

use crate::db::NewBot;
use anyhow::Result;

pub const SOURCE_ID: &str = "stop-bots-extras";
pub const SOURCE_NAME: &str = "stop-bots enhanced list";
pub const SOURCE_URL: &str =
    "https://github.com/ivankovic/stop-bots/blob/main/src/botlist/stop_bots_extras.rs";

/// Which category a built-in entry belongs to. Deliberately not a blanket
/// "blocked": these carry the same category flags every other source's
/// bots do, so the host's own AI/scanner policy decides, and a per-bot
/// override still wins over both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// An AI company's crawler. Blocked wherever the AI category is, which
    /// is the default — but an admin who wants them keeps one switch.
    Ai,
    /// A vulnerability scanner, attack-surface mapper, or commercial
    /// crawler whose traffic is nobody's idea of a visitor.
    Scanner,
    /// A search engine's crawler. Allowed wherever the search category is,
    /// which is the default — the point of carrying one here is that it be
    /// *recognised*, so it is not mistaken for something nobody has heard
    /// of, and so that a host which does switch search engines off catches
    /// this one too.
    Search,
    /// Something that must be *recognised* and never blocked by a category
    /// default — carried here so nothing invites an admin to block it.
    ///
    /// Carries no category flag at all, which is what makes it inert:
    /// `Db::compute_blocked_patterns` ORs the three flags together, so an
    /// entry with none can never be blocked by policy. An admin who really
    /// wants to can still pin it by hand; nothing here will suggest it.
    Infrastructure,
}

/// `(display name, user-agent substring, category)`.
///
/// The substring is matched case-insensitively and unanchored, the same
/// way every other source's pattern is — see `nginx::block_text`.
const EXTRAS: &[(&str, &str, Kind)] = &[
    // ---- known-good, carried so nothing proposes blocking them ----
    // Seen 68 times on the host this list came from, and in *no* bot list
    // at all — which meant the Firewall screen showed it beside
    // the scanners with nothing to say it was different. Blocking it
    // breaks ACME HTTP-01 renewal, and the damage surfaces as an expired
    // certificate two months later, long after anyone would connect the
    // two. Recognising it costs one row.
    (
        "Let's Encrypt validation",
        "Let's Encrypt",
        Kind::Infrastructure,
    ),
    // ---- search engines the upstream lists miss ----
    // Qwant's crawler: a real, declared European search engine, in none of
    // the three lists. It showed up only because it was being tagged as
    // something nobody had heard of.
    ("Qwantbot", "Qwantbot", Kind::Search),
    // The *unversioned* form, which `Googlebot\/` cannot match because a
    // bare `Googlebot` has no slash after it.
    //
    // This entry reverses an earlier decision in this file, and the reason
    // is worth keeping: the argument against was "blocking the name would
    // also block the real Googlebot on a host that turned the search
    // category off". That is not an argument, it is a description of what
    // turning the search category off means. Filed as `Search`, the real
    // crawler is allowed by default and blocked exactly when an admin says
    // to block search engines, which is correct in both directions.
    //
    // The unversioned string is almost certainly an impersonator — real
    // Googlebot always sends a version, and on the host this came from all
    // 26 of them asked for `/robots.txt`, from 26 different addresses,
    // none inside Google's published ranges. Catching *that* is
    // `scanblock`'s spoofed-crawler detector, which checks the address
    // rather than the name and had already blocked every one of them. This
    // entry does not try to do the detector's job; it stops the name being
    // reported as unrecognised.
    ("Googlebot (unversioned)", "Googlebot", Kind::Search),
    // ---- AI crawlers ai.robots.txt did not carry ----
    // xAI ships at least three names; all three were seen, and the last
    // arrives inside randomised browser strings (see the note below).
    ("xAI-SearchBot", "xAI-SearchBot", Kind::Ai),
    ("xAI-Grok", "xAI-Grok", Kind::Ai),
    // Seen 95 times across 40-odd *different* browser user agents, each
    // one a plausible Chrome/Firefox/Safari string with the bot's own
    // identity appended. That is a rotating user agent, which is what
    // `Detector::RotatingUa` looks for — but a name this consistent is
    // cheaper to catch here.
    ("GrokBot", "GrokBot", Kind::Ai),
    ("MoonshotBot (Kimi)", "MoonshotBot", Kind::Ai),
    ("Hunyuan (Tencent)", "Hunyuan", Kind::Ai),
    ("YiBot (01.AI)", "YiBot", Kind::Ai),
    // ---- attack-surface scanners, by volume ----
    ("Silovik", "Silovik", Kind::Scanner),
    ("pathscan", "pathscan", Kind::Scanner),
    ("CyberConvoyScout", "CyberConvoyScout", Kind::Scanner),
    ("Infrawatch", "Infrawatch", Kind::Scanner),
    // Two names, one operator: `FlowIQLabsBot` and `FlowIQ`, both citing
    // flowiq-labs.com. The shorter name covers both.
    ("FlowIQ Labs", "FlowIQ", Kind::Scanner),
    ("visionheight", "visionheight", Kind::Scanner),
    // Palo Alto's Cortex Xpanse announces itself in prose — "Hello from
    // Palo Alto Networks..." — with no product token at all. The scan
    // programme's own name is the only stable substring in it.
    ("Cortex Xpanse (Palo Alto)", "Cortex-Xpanse", Kind::Scanner),
    ("SecurityScanner", "SecurityScanner", Kind::Scanner),
    // Also covers `BotExposureScanner`, which is why that is not listed
    // separately.
    ("ExposureScanner", "ExposureScanner", Kind::Scanner),
    ("ExposureWatch", "ExposureWatch", Kind::Scanner),
    ("ModatScanner", "ModatScanner", Kind::Scanner),
    ("SofyaBot", "SofyaBot", Kind::Scanner),
    ("Umai-Scanner", "Umai-Scanner", Kind::Scanner),
    ("jscrawler", "jscrawler", Kind::Scanner),
    ("CMS-Checker", "CMS-Checker", Kind::Scanner),
    ("FreePBX-Scanner", "FreePBX-Scanner", Kind::Scanner),
    ("foda-scanner", "foda-scanner", Kind::Scanner),
    ("FastSourceScanner", "FastSourceScanner", Kind::Scanner),
    ("SmarterMail-Scanner", "SmarterMail-Scanner", Kind::Scanner),
    ("GoScanner", "GoScanner", Kind::Scanner),
    // `nextscan/2.0` arrived later from the same family; the shorter
    // name covers both, as `FlowIQ` does.
    ("NextScanner", "nextscan", Kind::Scanner),
    ("WP-Safe-Scanner", "WP-Safe-Scanner", Kind::Scanner),
    ("CT-WP-Scanner", "CT-WP-Scanner", Kind::Scanner),
    ("ArgusScanner", "ArgusScanner", Kind::Scanner),
    (
        "AgentReadinessScanner",
        "AgentReadinessScanner",
        Kind::Scanner,
    ),
    ("zmap-proxy-probe", "zmap-proxy-probe", Kind::Scanner),
    ("tchelebi", "tchelebi", Kind::Scanner),
    ("l9tcpid", "l9tcpid", Kind::Scanner),
    ("RootEvidence", "RootEvidence", Kind::Scanner),
    ("vuln_scanner", "vuln_scanner", Kind::Scanner),
    ("RecordedFuture Inventory", "RecordedFuture", Kind::Scanner),
    // ---- a second host, 2026-09-27 ----
    // Carried by ArcJet's list with no category at all, so no policy
    // default could ever block them. Named exactly as ArcJet names them:
    // the entries merge by slug, and the merged bot gains the flag.
    // LeakIX's `l9explore` was the single largest scanner in the log —
    // 6,042 requests, every one of them refused or a 404.
    ("L9explore", "l9explore", Kind::Scanner),
    ("Ipip Crawler", "HTTP Banner Detection", Kind::Scanner),
    ("Bitsight Crawler", "BitSightBot", Kind::Scanner),
    // Content-discovery and vulnerability tools, and scanners that say so.
    ("feroxbuster", "feroxbuster", Kind::Scanner),
    ("research-scan", "research-scan", Kind::Scanner),
    ("SecurityResearch", "SecurityResearch", Kind::Scanner),
    (
        "NetScope security research scanner",
        "security research scanner",
        Kind::Scanner,
    ),
    // Probe paths on 76 of 76 requests, behind an otherwise ordinary
    // Chrome string.
    (
        "Yokohama Institute of Information Security",
        "iisec.ac.jp",
        Kind::Scanner,
    ),
    ("HelloScan", "HelloScan", Kind::Scanner),
    ("vitesweep", "vitesweep", Kind::Scanner),
    ("proximity-sweep", "proximity-sweep", Kind::Scanner),
    ("SecurityAudit", "SecurityAudit", Kind::Scanner),
    ("VULN-Audit", "VULN-Audit", Kind::Scanner),
    ("rawgrab", "rawgrab", Kind::Scanner),
    ("Keydrop (onlyscans.com)", "Keydrop", Kind::Scanner),
    ("CMS-Detector", "CMS-Detector", Kind::Scanner),
    ("CMS-Scanner", "CMS-Scanner", Kind::Scanner),
    ("AIScan", "AIScan", Kind::Scanner),
    ("tttx.net research scan", "tttx.net", Kind::Scanner),
    ("zern-scanner", "zern-scanner", Kind::Scanner),
    ("ScanProxy", "ScanProxy", Kind::Scanner),
    ("HighPerfScanner", "HighPerfScanner", Kind::Scanner),
    ("ExchangeScanner", "ExchangeScanner", Kind::Scanner),
    // `WanscannerBot` and `WanScannerBot`: case-insensitive, one entry.
    ("WanScanner", "WanScanner", Kind::Scanner),
    ("NextJSDetector", "NextJSDetector", Kind::Scanner),
    ("nextjs-scanner", "nextjs-scanner", Kind::Scanner),
    ("LaravelDetector", "LaravelDetector", Kind::Scanner),
    ("osint-scanner", "osint-scanner", Kind::Scanner),
    ("wkscan", "wkscan", Kind::Scanner),
    // `ipscan/0.4`, `IPScanner/1.0` and `DomainIPScanner/1.3`.
    ("ipscan", "ipscan", Kind::Scanner),
    // Hyphenated: `CamScanner` is a document-scanning app, and this is
    // not it.
    ("cam-scanner", "cam-scanner", Kind::Scanner),
    ("RTSP-Scanner", "RTSP-Scanner", Kind::Scanner),
    ("VPN-Scanner", "VPN-Scanner", Kind::Scanner),
    ("internal-scan", "internal-scan", Kind::Scanner),
    ("fingerprint-scan", "fingerprint-scan", Kind::Scanner),
    ("NxploitedScanner", "Nxploited", Kind::Scanner),
    ("gitscan", "gitscan", Kind::Scanner),
    ("FormSQLiScan", "SQLiScan", Kind::Scanner),
    ("BotDetectorScanner", "BotDetectorScanner", Kind::Scanner),
    ("NoctraRecon", "NoctraRecon", Kind::Scanner),
    ("HaloSecurity", "HaloSecurity", Kind::Scanner),
    ("ForestScanner", "ForestScanner", Kind::Scanner),
    ("AtomicEdge-Research", "AtomicEdge", Kind::Scanner),
    ("CloudAnchor Census", "CloudAnchor", Kind::Scanner),
    // Not a name but an artifact: a scanner rotating through a user-agent
    // list scraped from a web page sent that page's headings too — "More
    // Safari 3.0.4 user agents strings -->>", 196 times, every one a
    // probe or a 404. Nothing real sends it.
    (
        "scraped user-agent list",
        "user agents strings",
        Kind::Scanner,
    ),
    // ---- SEO and data-broker crawlers ----
    (
        "SERankingBacklinksBot",
        "SERankingBacklinksBot",
        Kind::Scanner,
    ),
    ("DomainScores", "DomainScores", Kind::Scanner),
    ("TechSpyBot", "TechSpyBot", Kind::Scanner),
    ("GlobRadarBot", "GlobRadarBot", Kind::Scanner),
    ("ScalinthBot", "ScalinthBot", Kind::Scanner),
    ("ForestEngine", "ForestEngine", Kind::Scanner),
    ("LohiSoftBot", "LohiSoftBot", Kind::Scanner),
    ("SleepBot", "SleepBot", Kind::Scanner),
    ("BrokenLinksBot", "BrokenLinksBot", Kind::Scanner),
    ("CareerPageBot", "CareerPageBot", Kind::Scanner),
    ("LeadHausBot", "LeadHausBot", Kind::Scanner),
    (
        "IMJ-CompanyPage-Scraper",
        "CompanyPage-Scraper",
        Kind::Scanner,
    ),
    ("SEOJuice", "SEOJuice", Kind::Scanner),
    ("PublicWWWBot", "PublicWWWBot", Kind::Scanner),
    ("leak.info", "leak.info", Kind::Scanner),
    // ---- a third pass, 2026-10-15 ----
    // The same host as the second, its log from April to October: 474,041
    // requests and 8,045 distinct user agents, against all 1,712 patterns
    // the four lists carried, 43 blocked by hand. What follows is what was
    // left that named itself.
    //
    // Scanners and exploit tools.
    ("Go Web Pentest Tool", "Web Pentest", Kind::Scanner),
    ("EnvScanner", "EnvScanner", Kind::Scanner),
    // `AI-Exposure-Scanner`: hyphenated, so `ExposureScanner` misses it.
    ("Exposure-Scanner", "Exposure-Scanner", Kind::Scanner),
    ("WebAnalyzer", "WebAnalyzer", Kind::Scanner),
    (
        "PragmaticSecurity-Scanner",
        "PragmaticSecurity",
        Kind::Scanner,
    ),
    ("FastScan", "FastScan", Kind::Scanner),
    ("ip_scanner", "ip_scanner", Kind::Scanner),
    ("bgp-scan-agent", "bgp-scan", Kind::Scanner),
    ("cms-port-check", "cms-port-check", Kind::Scanner),
    ("CSSCheck", "CSSCheck", Kind::Scanner),
    ("Gulper Web Bot", "GulperBot", Kind::Scanner),
    ("Web Downloader", "Web Downloader", Kind::Scanner),
    ("msh-pdfmin", "msh-pdfmin", Kind::Scanner),
    ("proxy_checker", "proxy_checker", Kind::Scanner),
    ("adaptive-bot", "adaptive-bot", Kind::Scanner),
    ("nginx-loadcheck", "nginx-loadcheck", Kind::Scanner),
    ("HTTPHeadersCheck", "HTTPHeadersCheck", Kind::Scanner),
    ("r00ts3c", "r00ts3c", Kind::Scanner),
    ("gbrmss", "gbrmss", Kind::Scanner),
    ("SPARK COMMIT", "SPARK COMMIT", Kind::Scanner),
    ("Linux Gnu (cow)", "Linux Gnu", Kind::Scanner),
    // Asked for `/`, from 26 addresses: NTRIP casters, which GNSS
    // receivers talk to, are what it looks for, and a web server is not one.
    (
        "NTRIP GNSSInternetRadio",
        "GNSSInternetRadio",
        Kind::Scanner,
    ),
    // Exploit kits that greet the server; `/GponForm/diag_Form`,
    // `/cgi-bin/shortcut_telnet.cgi`, `/shell`. With and without a comma.
    ("Hello, World (with a comma)", "Hello, World", Kind::Scanner),
    ("Hello World", "Hello World", Kind::Scanner),
    // VPN and appliance logins, probed on a host that runs none of them.
    // Each is the real client's name, which a web server never meets: the
    // client talks to the appliance, not to a website.
    (
        "GlobalProtect (Palo Alto)",
        "PAN GlobalProtect",
        Kind::Scanner,
    ),
    ("what-vpn", "what-vpn", Kind::Scanner),
    ("Pulse Secure ncsrv", "ncsrv", Kind::Scanner),
    ("Microsoft WinRM Client", "WinRM Client", Kind::Scanner),
    ("CiscoSSLVPNScanner", "CiscoSSLVPNScanner", Kind::Scanner),
    ("CiscoScanner", "CiscoScanner", Kind::Scanner),
    ("Milesight SMS Scanner", "Milesight", Kind::Scanner),
    // Claimed AI crawlers that are not: both asked only for framework
    // manifests (`/dist/manifest.json`, `/_nuxt/manifest.json`), which no
    // AI crawler does, and Mistral's and Cohere's real crawlers send the
    // names ai.robots.txt carries (`MistralAI-User`, `cohere-ai`).
    // Scanners, then, whatever the AI policy.
    ("MistralBot (impersonated)", "MistralBot", Kind::Scanner),
    ("CohereBot (impersonated)", "CohereBot", Kind::Scanner),
    // "Research" scanners: crawls of every reachable host for somebody's
    // study, which a visitor's site has no part in.
    (
        "Software Security Research (RUB)",
        "Software Security Research",
        Kind::Scanner,
    ),
    (
        "KU Leuven DNS renewal study",
        "DNSRenewal-Study",
        Kind::Scanner,
    ),
    (
        "DataFoundationResearch",
        "DataFoundationResearch",
        Kind::Scanner,
    ),
    (
        "NuFounders lead research",
        "NuFoundersLeadResearch",
        Kind::Scanner,
    ),
    (
        "NewsletterFormResearchBot",
        "NewsletterFormResearch",
        Kind::Scanner,
    ),
    (
        "MeasureboardResearchBot",
        "MeasureboardResearch",
        Kind::Scanner,
    ),
    ("TokenadeResearchBot", "TokenadeResearch", Kind::Scanner),
    ("understory CT research", "understory", Kind::Scanner),
    ("darkalgo-research", "darkalgo-research", Kind::Scanner),
    (
        "metaphor-data-pipeline",
        "metaphor-data-pipeline",
        Kind::Scanner,
    ),
    (
        "sponsorsearch-validation",
        "sponsorsearch-validation",
        Kind::Scanner,
    ),
    ("bearblog-outreach", "bearblog-outreach", Kind::Scanner),
    (
        "peers-researcher-index",
        "peers-researcher-index",
        Kind::Scanner,
    ),
    ("website-analysis", "website-analysis", Kind::Scanner),
    // SEO, lead-generation, domain-data and ads.txt crawlers.
    ("QlyzeBot", "QlyzeBot", Kind::Scanner),
    ("StumbleBot", "StumbleBot", Kind::Scanner),
    ("eManagerBot", "eManagerBot", Kind::Scanner),
    ("NetsurferBot", "NetsurferBot", Kind::Scanner),
    ("PisarBot", "PisarBot", Kind::Scanner),
    ("ApcosysBot", "ApcosysBot", Kind::Scanner),
    ("IronFountain Leads", "IronFountain", Kind::Scanner),
    ("SonarPrime RedirectMap", "SonarPrime", Kind::Scanner),
    ("SaaSBrowserBot", "SaaSBrowserBot", Kind::Scanner),
    ("NetAPI", "netapi.com", Kind::Scanner),
    ("WebatlaBot", "WebatlaBot", Kind::Scanner),
    ("PlytikBot", "PlytikBot", Kind::Scanner),
    ("osentix-crawler", "osentix", Kind::Scanner),
    ("opr-crawler", "opr-crawler", Kind::Scanner),
    ("FossickBot", "FossickBot", Kind::Scanner),
    ("RankPulseBot", "RankPulseBot", Kind::Scanner),
    ("MetodaSearchBot", "MetodaSearchBot", Kind::Scanner),
    ("getdomaindata", "getdomaindata", Kind::Scanner),
    ("MentoDomainAudit", "MentoDomainAudit", Kind::Scanner),
    ("DomainSignalAudit", "DomainSignalAudit", Kind::Scanner),
    (
        "WordPressPostChecker",
        "WordPressPostChecker",
        Kind::Scanner,
    ),
    ("HuaweiCrawler", "HuaweiCrawler", Kind::Scanner),
    ("BesaCrawler", "BesaCrawler", Kind::Scanner),
    ("RootCrawl", "RootCrawl", Kind::Scanner),
    ("txtbot", "txtbot.net", Kind::Scanner),
    ("HUNT-Bot", "HUNT-Bot", Kind::Scanner),
    ("br-crawler", "br-crawler", Kind::Scanner),
    ("ucp-crawler", "ucp-crawler", Kind::Scanner),
    ("Observer (obsrvr.net)", "obsrvr.net", Kind::Scanner),
    ("WebReviveBot", "WebReviveBot", Kind::Scanner),
    ("form-pilot-classifier", "form-pilot", Kind::Scanner),
    ("AssetCheck", "AssetCheck", Kind::Scanner),
    ("http-vs-https-checker", "http-vs-https", Kind::Scanner),
    (
        "public-homepage-check",
        "public-homepage-check",
        Kind::Scanner,
    ),
    ("smallweb-check", "smallweb-check", Kind::Scanner),
    ("AdsNexusBot", "AdsNexusBot", Kind::Scanner),
    ("AdsTxtBot", "AdsTxtBot", Kind::Scanner),
    ("ads-txt-crawler", "ads-txt-crawler", Kind::Scanner),
    ("app-ads-crawler", "app-ads-crawler", Kind::Scanner),
    // `adscan/1.0`. Hyphen-free and short, but it is the whole of the
    // product name, and no browser carries it.
    ("adscan", "adscan", Kind::Scanner),
    // A search engine the upstream list spells `yacybot`; its crawler now
    // sends `yacycrawler`, which that pattern cannot match.
    ("YaCy crawler", "yacycrawler", Kind::Search),
    // ---- a fourth pass, 2026-11-07 ----
    // The same host's log from 2026-09-28 to 2026-11-07: 57,305 requests
    // and 2,153 distinct user agents, against all 1,845 patterns it
    // carried. 506 matched none and did not read as a browser; these are
    // the ones that named themselves.
    //
    // Probes: IP-camera streams, `/.env` and `/.git/HEAD`, VPN-appliance
    // logins, and two that call themselves audits.
    ("CameraScanner", "CameraScanner", Kind::Scanner),
    (
        "VantageResearchScanner",
        "VantageResearchScanner",
        Kind::Scanner,
    ),
    ("scanfleet", "scanfleet", Kind::Scanner),
    ("authorized-exposure-audit", "exposure-audit", Kind::Scanner),
    ("DefaultsExposed", "DefaultsExposed", Kind::Scanner),
    // Lead, SEO and directory crawlers. The Statamic one fingerprints
    // the CMS (`/cp`, its build manifest) to sell the result.
    (
        "statamic-lead-research",
        "statamic-lead-research",
        Kind::Scanner,
    ),
    ("cold-email-radar", "cold-email-radar", Kind::Scanner),
    ("HackerRepos", "HackerRepos", Kind::Scanner),
    ("CopyMightBot", "CopyMightBot", Kind::Scanner),
    ("webXtrendBot", "webXtrendBot", Kind::Scanner),
    ("WPDirectoryBot", "WPDirectoryBot", Kind::Scanner),
    ("scrape_central", "scrape_central", Kind::Scanner),
    (
        "Reacon-Technology-Worker",
        "Reacon-Technology",
        Kind::Scanner,
    ),
    ("goodbot.sh", "goodbot.sh", Kind::Scanner),
    // Asked for `/.well-known/tdmrep.json`, the text-and-data-mining
    // opt-out, beside the posts: a crawler gathering text to train on.
    ("TernCrawler", "TernCrawler", Kind::Ai),
    // Google's prefetch proxy, asking `/.well-known/traffic-advice` from 28
    // addresses whether Chrome may prefetch this site for its users. Not a
    // visitor, but nothing to block either: it is how a site opts out.
    (
        "Chrome Privacy Preserving Prefetch Proxy",
        "Privacy Preserving Prefetch Proxy",
        Kind::Infrastructure,
    ),
    // ---- a fifth pass, 2026-12-05 ----
    // The same host's log through 2026-12-05, 9,234 distinct user agents
    // since April, against all 1,931 patterns it carried. Of the 486 that
    // matched none, did not read as a browser and first appeared after
    // 2026-09-20, these name themselves. Feed readers and one-off
    // "research" surveys were left out: they read `/index.xml` or the home
    // page once, and no category describes them.
    //
    // Probes: PBX admin pages (`/admin/config.php`, `/vicidial/`), the
    // Citrix logon page, `/.git/config`, CMS fingerprints
    // (`/administrator/`, `drupal.js`), a webshell's path and OAuth
    // discovery documents.
    ("pbx-fleet-scan", "pbx-fleet-scan", Kind::Scanner),
    ("IssabelCheck", "IssabelCheck", Kind::Scanner),
    ("NetScaler-Scanner", "NetScaler-Scanner", Kind::Scanner),
    ("CMSFingerprint", "CMSFingerprint", Kind::Scanner),
    ("BugBountyScanner", "BugBountyScanner", Kind::Scanner),
    ("accesson-ir-sweep", "accesson-ir-sweep", Kind::Scanner),
    ("PolylaneScan", "PolylaneScan", Kind::Scanner),
    // Attack-surface mappers: home page only, from many addresses. Criminal
    // IP came from 14 for 16 requests; CGrab's version changes between
    // visits, which is why the name is all that is kept.
    ("Criminal IP", "CriminalIP", Kind::Scanner),
    ("Shadowserver", "Shadowserver", Kind::Scanner),
    ("InternetData.io", "InternetData.io", Kind::Scanner),
    ("ipbase-scanner", "ipbase-scanner", Kind::Scanner),
    ("presignscan", "presignscan", Kind::Scanner),
    ("CGrab", "CGrab", Kind::Scanner),
    // Lead, domain-intelligence and SEO crawlers. email-guesser walks
    // `/contact`, `/contact-us` and `/about`; hexide and the nameserver
    // checker find sites through certificate transparency; AgentTrustBot
    // probes `/.well-known/agent-card.json` and MCP server cards for an
    // agent directory; cloro.dev (CrolBot) sells scraped search and AI
    // answers.
    ("email-guesser", "email-guesser", Kind::Scanner),
    (
        "LaunchLensContactBot",
        "LaunchLensContactBot",
        Kind::Scanner,
    ),
    (
        "InfinitDocContactFinder",
        "InfinitDocContactFinder",
        Kind::Scanner,
    ),
    ("TechLeadsBot", "TechLeadsBot", Kind::Scanner),
    ("DomainMetaDataBot", "DomainMetaDataBot", Kind::Scanner),
    ("hexide-ct-indexer", "hexide-ct-indexer", Kind::Scanner),
    ("nameserver-checker", "nameserver-checker", Kind::Scanner),
    // Two names, one operator, as with `FlowIQ`.
    ("TrustedByPeople", "TrustedByPeople", Kind::Scanner),
    ("rapblaze", "rapblaze", Kind::Scanner),
    ("AgentTrustBot", "AgentTrustBot", Kind::Scanner),
    ("CrolBot (cloro.dev)", "CrolBot", Kind::Scanner),
    // Alibaba's, from its Token Foundry AI unit: 19 requests from 18
    // addresses in one day, reading the dictionary pages.
    ("TokenFoundryBot (Alibaba)", "TokenFoundryBot", Kind::Ai),
    ("pretrain-web-crawler", "pretrain-web-crawler", Kind::Ai),
    // Search engines: Ahrefs' Yep, and three small ones indexing blogs.
    ("YepBot", "YepBot", Kind::Search),
    ("BlogSearchBot", "BlogSearchBot", Kind::Search),
    ("watrsearch", "watrsearch", Kind::Search),
    ("IndieIndexBot", "IndieIndexBot", Kind::Search),
    // ---- a sixth pass, 2026-12-15 ----
    // www's database through 2026-12-15: 1,966 distinct user agents in
    // `user_agent_stats`, matched against all 1,826 patterns the host
    // carries (the three upstream lists plus this one at 1.0.0). The 55
    // that matched nothing and name themselves a bot or crawler are
    // below, generalised to the bare name as always. All of them were
    // being served 200s, not turned away.
    //
    // Scanners and probe tools, by volume:
    ("CoinCreatorScanner", "CoinCreatorScanner", Kind::Scanner),
    (
        "metabase-cve-2026-72898-detect",
        "metabase-cve-2026-72898-detect",
        Kind::Scanner,
    ),
    ("h9p3r.fr bot", "h9p3r.fr", Kind::Scanner),
    (
        "wp-cve-2026-87902-validator",
        "wp-cve-2026-87902-validator",
        Kind::Scanner,
    ),
    // Lead-gen, domain-intelligence, SEO and feed crawlers:
    ("BoehmBot", "BoehmBot", Kind::Scanner),
    ("ArgusBot", "ArgusBot", Kind::Scanner),
    ("findthem-bot", "findthem-bot", Kind::Scanner),
    ("EchidnaBot", "EchidnaBot", Kind::Scanner),
    ("ClonityBot", "ClonityBot", Kind::Scanner),
    ("LeesteeBot", "LeesteeBot", Kind::Scanner),
    (
        "BridgeWorkspaceFeedCheck",
        "BridgeWorkspaceFeedCheck",
        Kind::Scanner,
    ),
    ("RSSAmplifierBot", "RSSAmplifierBot", Kind::Scanner),
    ("PageHubBot", "PageHubBot", Kind::Scanner),
    ("PlumBot", "PlumBot", Kind::Scanner),
    ("BokieMetadataBot", "BokieMetadataBot", Kind::Scanner),
    ("StumbleIndexer", "StumbleIndexer", Kind::Scanner),
    ("HypeScrollBot", "HypeScrollBot", Kind::Scanner),
    ("HAWK-crawler", "HAWK-crawler", Kind::Scanner),
    ("AMLE-SiteCheck", "AMLE-SiteCheck", Kind::Scanner),
    ("MyFnBBot", "MyFnBBot", Kind::Scanner),
    ("AntiCloneBot", "AntiCloneBot", Kind::Scanner),
    ("PortolanTalentBot", "PortolanTalentBot", Kind::Scanner),
    ("WebflowIndexer", "WebflowIndexer", Kind::Scanner),
    ("NettDomainsBot", "NettDomainsBot", Kind::Scanner),
    ("YilviBot", "YilviBot", Kind::Scanner),
    (
        "SubstanceOutreachBot",
        "SubstanceOutreachBot",
        Kind::Scanner,
    ),
    ("AtlasHub-AvailabilityCheck", "AtlasHub", Kind::Scanner),
    // Small "research" crawlers and catalogs; `research-crawler` covers
    // the academic-, blog- and hyphenated variants in one entry.
    ("research-crawler", "research-crawler", Kind::Scanner),
    ("BlogResearchCrawler", "BlogResearchCrawler", Kind::Scanner),
    // datainsights.nl's; a bare `researchbot` would swallow
    // NewsletterFormResearchBot, so the operator's domain keys it.
    (
        "researchbot (datainsights.nl)",
        "datainsights.nl",
        Kind::Scanner,
    ),
    ("BigCrawl", "BigCrawl", Kind::Scanner),
    (
        "CrawlForge-SiteIdentity",
        "CrawlForge-SiteIdentity",
        Kind::Scanner,
    ),
    ("studio-crawler", "studio-crawler", Kind::Scanner),
    ("domains-crawler", "domains-crawler", Kind::Scanner),
    ("domainscan", "domainscan", Kind::Scanner),
    ("ArinEdge-RSS-Directory-Research", "ArinEdge", Kind::Scanner),
    ("TasteModel-research", "TasteModel", Kind::Scanner),
    (
        "EMAIL-EU-Academic-Crawler",
        "EMAIL-EU-Academic-Crawler",
        Kind::Scanner,
    ),
    ("DXNA", "dxna.dev", Kind::Scanner),
    ("keys-so-bot", "keys-so-bot", Kind::Scanner),
    ("quiethumans", "quiethumans", Kind::Scanner),
    // Feed readers and uptime monitors, one or two hits each.
    // `FeedFetcher` also covers MuutedFeedFetcher.
    ("FeedFetcher", "FeedFetcher", Kind::Scanner),
    ("feedscan", "feedscan", Kind::Scanner),
    ("feedhive-bot", "feedhive-bot", Kind::Scanner),
    (
        "awesome-rss feed health checker",
        "awesome-rss",
        Kind::Scanner,
    ),
    ("InfoHub feed-pack validator", "InfoHub", Kind::Scanner),
    (
        "DER TLS Expiry Monitor",
        "TLS Expiry Monitor",
        Kind::Scanner,
    ),
];

/// The built-in list as `NewBot` rows.
/// The user-agent patterns that survive "humans only".
///
/// Humans-only blocks every catalogued bot outright rather than leaning on
/// the three category defaults, because on a real host 642 of 1,606
/// merged bots carry **no** category flag at all — `ahrefs-site-audit`,
/// `adscanner-crawler`, `amazon-adbot` among them. Forcing the three
/// categories to Blocked leaves every one of those allowed, which is the
/// opposite of what the switch says it does. So the rule is inverted:
/// everything is blocked, and this is the list that is not.
///
/// One entry, and it is here for a reason no category expresses. ACME
/// HTTP-01 validation is how this host renews its certificate; blocking it
/// surfaces two months later as an expired certificate, long after anyone
/// connects the two. It is infrastructure the site depends on, not a
/// crawler the site tolerates.
///
/// **Matching is by user agent, so it is spoofable**, and deliberately so:
/// the alternative is blocking renewal. Nothing is granted by being let
/// through here — a client claiming this name still has to answer a
/// challenge only the real ACME server can set, so the worst a forgery
/// buys is the right to fetch pages while telling the truth about being a
/// bot.
pub const HUMANS_ONLY_ALLOWED: &[&str] = &["Let's Encrypt"];

pub fn bots() -> Vec<NewBot> {
    EXTRAS
        .iter()
        .map(|(name, pattern, kind)| NewBot {
            slug: crate::botlist::slugify(name),
            name: (*name).to_string(),
            is_ai: *kind == Kind::Ai,
            is_search_engine: *kind == Kind::Search,
            // `Infrastructure` sets none of the three, so no category
            // default can reach it — see `Kind::Infrastructure`.
            is_scanner: *kind == Kind::Scanner,
            user_agent_pattern: (*pattern).to_string(),
            source_id: SOURCE_ID.to_string(),
        })
        .collect()
}

/// Nothing to download. Kept so this source goes through the same
/// fetch-then-parse pair as the other three and needs no special case in
/// `refresh` or `SourceKind::update`.
pub async fn fetch() -> Result<String> {
    Ok(String::new())
}

/// Ignores `raw` — the list is compiled in. See [`fetch`].
pub fn parse(_raw: &str) -> Result<Vec<NewBot>> {
    Ok(bots())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Strings no entry here may match at all, whatever its category,
    /// each with the reason.
    ///
    /// These are *visitors*: a match would mean a real person's request
    /// carrying a bot's category, and every category default is a switch
    /// somebody might flip.
    const NO_ENTRY_MAY_MATCH: &[(&str, &str)] = &[
        (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/126.0.0.0 Safari/537.36",
            "the commonest desktop browser string on the web",
        ),
        (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5_1 like Mac OS X) AppleWebKit/605.1.15 \
             (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
            "the commonest mobile browser string",
        ),
        (
            "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
            "Firefox on Linux",
        ),
    ];

    /// Strings no entry may match *as a scanner or an AI crawler*.
    ///
    /// A `Search` entry matching Googlebot is the point of it, and the
    /// `Infrastructure` entry matching Let's Encrypt is the point of that
    /// — so this cannot be "must not match anything", which is what it
    /// said before Qwantbot and Googlebot were added and is what would
    /// have blocked adding them. What must stay true is narrower and more
    /// useful: switching *scanners* off must never take a search engine or
    /// the certificate renewal with it.
    const NO_BLOCKING_KIND_MAY_MATCH: &[(&str, &str)] = &[
        (
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "blocking scanners must not block the web's largest search engine",
        ),
        (
            "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
            "same, for Bing",
        ),
        (
            "Mozilla/5.0 (compatible; Qwantbot/1.0; +https://help.qwant.com/bot/)",
            "Qwant is a search engine and belongs to the search category alone",
        ),
        (
            "Mozilla/5.0 (compatible; Let's Encrypt validation server; \
             +https://www.letsencrypt.org)",
            "blocking ACME HTTP-01 breaks certificate renewal, and the damage shows up as \
             an expired certificate two months later",
        ),
    ];

    /// The test that earns the right to ship a blocklist to other people's
    /// servers: no entry, of any kind, may match a real visitor.
    /// The exemption has to match the entry this list actually ships, not
    /// a remembered spelling of it. A rename here with no matching change
    /// there silently blocks certificate renewal.
    #[test]
    fn every_humans_only_exemption_matches_a_bot_in_this_list() {
        for allowed in HUMANS_ONLY_ALLOWED {
            assert!(
                bots()
                    .iter()
                    .any(|bot| bot.user_agent_pattern.contains(allowed)),
                "nothing in this list carries the pattern {allowed:?}"
            );
        }
    }

    /// And it must not be so broad that it exempts anything else here.
    #[test]
    fn no_humans_only_exemption_matches_another_entry() {
        for allowed in HUMANS_ONLY_ALLOWED {
            let matched: Vec<&str> = bots()
                .iter()
                .filter(|bot| bot.user_agent_pattern.contains(allowed))
                .map(|bot| bot.name.clone().leak() as &str)
                .collect();
            assert_eq!(matched.len(), 1, "{allowed:?} also exempts {matched:?}");
        }
    }

    #[test]
    fn no_pattern_matches_an_ordinary_browser() {
        for (subject, why) in NO_ENTRY_MAY_MATCH {
            for (name, pattern, _) in EXTRAS {
                assert!(
                    !subject.to_lowercase().contains(&pattern.to_lowercase()),
                    "{name:?} (pattern {pattern:?}) matches {subject:?} — {why}"
                );
            }
        }
    }

    /// And nothing that a scanner or AI policy can reach may match
    /// something that belongs to a different category entirely.
    #[test]
    fn no_scanner_or_ai_pattern_matches_a_search_engine_or_infrastructure() {
        for (subject, why) in NO_BLOCKING_KIND_MAY_MATCH {
            for (name, pattern, kind) in EXTRAS {
                if !matches!(kind, Kind::Ai | Kind::Scanner) {
                    continue;
                }
                assert!(
                    !subject.to_lowercase().contains(&pattern.to_lowercase()),
                    "{name:?} (pattern {pattern:?}, {kind:?}) matches {subject:?} — {why}"
                );
            }
        }
    }

    /// An `Infrastructure` entry must carry no category flag, or the
    /// policy that blocks scanners would block it.
    #[test]
    fn an_infrastructure_entry_can_never_be_blocked_by_a_category() {
        for bot in bots() {
            let (_, _, kind) = EXTRAS
                .iter()
                .find(|(name, _, _)| *name == bot.name)
                .expect("every bot comes from an entry");
            if *kind != Kind::Infrastructure {
                continue;
            }
            assert!(
                !bot.is_ai && !bot.is_search_engine && !bot.is_scanner,
                "{} carries a category flag, so a policy could block it",
                bot.name
            );
        }
    }

    /// A search engine belongs to the search category and nothing else —
    /// filing one as a scanner would block it on a host that only ever
    /// asked to block scanners.
    #[test]
    fn a_search_entry_is_only_a_search_engine() {
        for (name, _, kind) in EXTRAS {
            if *kind != Kind::Search {
                continue;
            }
            let bot = bots()
                .into_iter()
                .find(|b| b.name == *name)
                .expect("every entry becomes a bot");
            assert!(
                bot.is_search_engine && !bot.is_ai && !bot.is_scanner,
                "{name} is filed as {:?}",
                (bot.is_ai, bot.is_search_engine, bot.is_scanner)
            );
        }
    }

    /// Patterns are bare names. A version in a pattern stops matching the
    /// day the bot is upgraded, which is how the upstream `Googlebot\/`
    /// came to miss a bare `Googlebot`.
    ///
    /// Tested as "no `/`, and no trailing number" rather than "no digits
    /// at all": `l9tcpid` is leakix's tool name and the 9 is part of it,
    /// not a version. A digit in the *middle* of a name is a name; a
    /// digit after a slash, or at the end, is a version.
    #[test]
    fn no_pattern_carries_a_version() {
        for (name, pattern, _) in EXTRAS {
            assert!(
                !pattern.contains('/'),
                "{name:?} pins a version in {pattern:?}"
            );
            assert!(
                !pattern.ends_with(|c: char| c.is_ascii_digit() || c == '.'),
                "{name:?}'s pattern {pattern:?} ends in what looks like a version"
            );
        }
    }

    /// A pattern short enough to appear inside an unrelated word is a
    /// false positive waiting to happen — the list is matched unanchored
    /// and case-insensitively.
    ///
    /// Five is the floor rather than something larger because the real
    /// guard is
    /// [`no_pattern_matches_something_that_must_not_be_blocked`] plus the
    /// corpus this list was read off: `FlowIQ` and `YiBot` are six and
    /// five characters and both are CamelCase product names that appear
    /// in no browser string. A length rule alone cannot tell those from a
    /// common word, so it is set to catch only the obviously reckless.
    #[test]
    fn every_pattern_is_long_enough_to_be_distinctive() {
        for (name, pattern, _) in EXTRAS {
            assert!(
                pattern.len() >= 5,
                "{name:?}'s pattern {pattern:?} is too short to match safely"
            );
        }
    }

    /// No pattern may be an ordinary English word, whatever its length —
    /// the list is matched unanchored against strings that contain prose
    /// (Palo Alto's announces itself in a sentence), so a real word would
    /// match things that have nothing to do with a bot.
    #[test]
    fn no_pattern_is_a_plain_word() {
        const WORDS: &[&str] = &[
            "scanner", "crawler", "spider", "monitor", "search", "agent", "client", "browser",
            "mozilla", "safari", "chrome", "python", "robot", "index", "check", "fetch",
        ];
        for (name, pattern, _) in EXTRAS {
            let lower = pattern.to_lowercase();
            assert!(
                !WORDS.contains(&lower.as_str()),
                "{name:?}'s pattern {pattern:?} is a plain word"
            );
        }
    }

    /// Every pattern survives the check `nginx::block_text` applies before
    /// writing. One that failed it would be dropped there without a word,
    /// and the entry would look shipped while blocking nothing — this list
    /// is compiled in, so nothing downstream reports on it.
    #[test]
    fn every_pattern_can_be_written_to_nginx() {
        for (name, pattern, _) in EXTRAS {
            assert!(
                crate::nginx::pattern_problem(pattern).is_none(),
                "{name:?}'s pattern {pattern:?} would be dropped: {:?}",
                crate::nginx::pattern_problem(pattern)
            );
        }
    }

    /// Two entries with the same slug would collapse into one row and the
    /// second's category would silently win.
    #[test]
    fn slugs_and_patterns_are_unique() {
        let bots = bots();
        let mut slugs: Vec<&str> = bots.iter().map(|b| b.slug.as_str()).collect();
        slugs.sort_unstable();
        let before = slugs.len();
        slugs.dedup();
        assert_eq!(slugs.len(), before, "duplicate slug in the built-in list");

        let mut patterns: Vec<&str> = EXTRAS.iter().map(|(_, p, _)| *p).collect();
        patterns.sort_unstable();
        let before = patterns.len();
        patterns.dedup();
        assert_eq!(patterns.len(), before, "duplicate pattern");
    }

    /// No entry may be redundant against another: an unanchored substring
    /// that contains a second pattern makes the second unreachable, which
    /// is how `BotExposureScanner` came out (it is covered by
    /// `ExposureScanner`).
    #[test]
    fn no_pattern_is_swallowed_by_another() {
        for (name, pattern, _) in EXTRAS {
            for (other_name, other, _) in EXTRAS {
                if pattern == other {
                    continue;
                }
                assert!(
                    !pattern.to_lowercase().contains(&other.to_lowercase()),
                    "{name:?} ({pattern:?}) is already covered by {other_name:?} ({other:?})"
                );
            }
        }
    }

    /// Every entry carries exactly one category, so the host's own policy
    /// has something to decide with. A bot with no flags set is
    /// unreachable by any category default and can only ever be blocked by
    /// hand, which defeats the point of shipping it.
    #[test]
    fn every_blocking_bot_carries_exactly_one_category() {
        for (name, _, kind) in EXTRAS {
            if *kind == Kind::Infrastructure {
                continue;
            }
            let bot = bots()
                .into_iter()
                .find(|b| b.name == *name)
                .expect("every entry becomes a bot");
            let flags = [bot.is_ai, bot.is_search_engine, bot.is_scanner];
            assert_eq!(
                flags.iter().filter(|f| **f).count(),
                1,
                "{name} has {flags:?}"
            );
        }
    }

    /// The built-in list needs no network and no argument.
    #[tokio::test]
    async fn the_list_parses_without_fetching_anything() {
        let raw = fetch().await.unwrap();
        assert!(raw.is_empty(), "nothing should be downloaded");

        let bots = parse(&raw).unwrap();
        assert_eq!(bots.len(), EXTRAS.len());
        assert!(bots.iter().all(|b| b.source_id == SOURCE_ID));
    }

    /// The strings that prompted each entry, straight from the log they
    /// were found in — so a future edit that "tidies" a pattern has to
    /// answer for the traffic it stops matching.
    #[test]
    fn the_patterns_match_the_user_agents_they_were_taken_from() {
        const SEEN: &[&str] = &[
            "Mozilla/5.0 (compatible; Silovik/2.0)",
            "Mozilla/5.0 (compatible; pathscan/1.0)",
            "Mozilla/5.0 (compatible; CyberConvoyScout/1.0; +https://scout.cyberconvoy.co)",
            "Mozilla/5.0 (compatible; Infrawatch/1.0; +https://infrawat.ch/)",
            "Mozilla/5.0 (compatible; FlowIQLabsBot/1.0; +https://flowiq-labs.com/scanning-info)",
            "Mozilla/5.0 (compatible; FlowIQ/1.0; +https://flowiq-labs.com/scanning-info)",
            "visionheight.com/scan Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/126.0.0.0",
            "Hello from Palo Alto Networks, find out more about our scans in \
             https://docs-cortex.paloaltonetworks.com/r/1/Cortex-Xpanse/Scanning-activity",
            "ExposureWatch-Benchmark/0.1 (authorized-security-monitoring)",
            "BotExposureScanner/1.0 (+https://botexposure.com)",
            "l9tcpid/v1.1.0",
            "RootEvidence/1.0",
            "vuln_scanner/3.1.0 (CVE-2026-4020)",
            "RecordedFuture Global Inventory Crawler",
            "Mozilla/5.0 (compatible; Qwantbot/1.0; +https://help.qwant.com/bot/)",
            // The unversioned form, which `Googlebot\\/` cannot match.
            "Googlebot",
            "Mozilla/5.0 (compatible; xAI-SearchBot/1.0; +https://x.ai)",
            // The rotating one: a plausible browser string with the bot's
            // identity spliced into the engine comment.
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) AppleWebKit/605.1.15 \
             (KHTML, like Gecko; compatible; GrokBot/1.0; +https://x.ai/grokbot) Version/16.0 \
             Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (compatible; MoonshotBot/1.0; +https://kimi.ai/)",
            "Mozilla/5.0 (compatible; Hunyuan/1.0; +https://hunyuan.tencent.com/)",
            "Mozilla/5.0 (compatible; YiBot/1.0; +https://01.ai/)",
            // Appended after a complete, ordinary Chrome string.
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/140.0.0.0 Safari/537.36 ModatScanner/1.2 (+https://modat.io/)",
            // The second host, 2026-09-27.
            "l9explore/1.2.2",
            "HTTP Banner Detection (https://security.ipip.net)",
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.6312.86 \
             Safari/537.36 BitSightBot/1.0",
            "feroxbuster/2.13.1",
            "Mozilla/5.0 (compatible; research-scan/1.0)",
            "net-research-scan/1.0 (+https://example.org/scan-info; abuse contact)",
            "Mozilla/5.0 (compatible; SecurityResearch/1.0)",
            "Mozilla/5.0 (compatible; NetScope/1.0; +http://81.90.28.175/; security research \
             scanner \u{2014} submit exclusion requests at the linked URL)",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like \
             Gecko, Yokohama Institute of Information Security  https://www.iisec.ac.jp) \
             Chrome/124.0.0.0 Safari/537.36",
            "HelloScan/1.0",
            "vitesweep/1",
            "proximity-sweep/1.0 (+security-research)",
            "Mozilla/5.0 (compatible; SecurityAudit/1.0)",
            "VULN-Audit/1.0",
            "rawgrab",
            "Mozilla/5.0; Keydrop.io/1.0(onlyscans.com/about);",
            "Mozilla/5.0 CMS-Detector/1.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CMS-Scanner",
            "Mozilla/5.0 (compatible; AIScan/1.0)",
            "tttx.net research scan (+https://tttx.net/optout.php; abuse@tttx.net)",
            "zern-scanner (+https://zern.io)",
            "ScanProxy/2",
            "Mozilla/5.0 (X11; Linux x86_64) HighPerfScanner/10G",
            "Mozilla/5.0 (compatible; ExchangeScanner/2.1)",
            "Mozilla/5.0 (X11; Linux x86_64; WanscannerBot/1.2; +https://abuse.pend.re) \
             Gecko/20100101 Firefox/10.0",
            "WanScannerBot/1.0",
            "Mozilla/5.0 NextJSDetector/2.0",
            "nextjs-scanner/1.0 (+authorized-asset-inventory)",
            "nextscan/2.0",
            "Mozilla/5.0 (compatible; LaravelDetector/1.0)",
            "Mozilla/5.0 (compatible; osint-scanner/1.0; +research)",
            "wkscan/0.1 (+https://github.com/CloudSecurityAlliance-DataSets)",
            "ipscan/0.4",
            "Mozilla/5.0 (compatible; IPScanner/1.0)",
            "DomainIPScanner/1.3",
            "cam-scanner/1.0",
            "Mozilla/5.0 (compatible; RTSP-Scanner/1.0)",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) VPN-Scanner/5.3",
            "internal-scan/1.0",
            "fingerprint-scan/0.1",
            "NxploitedScanner/1.1 (+https://github.com/Nxploited)",
            "Mozilla/5.0 gitscan-go/0.3",
            "Mozilla/5.0 (compatible; FormSQLiScan/1.0)",
            "Mozilla/5.0 (compatible; BotDetectorScanner/1.0; +https://botdetector.io/)",
            "Mozilla/5.0 (compatible; NoctraRecon/1.0)",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like \
             Gecko) Chrome/146.0.0.0 Safari/537.36 HaloSecurity/1.0 \
             (+https://www.halosecurity.com/crawler)",
            "Mozilla/5.0 (compatible; ForestScanner/1.0; +https://forest.info/privacy)",
            "Mozilla/5.0 (compatible; AtomicEdge-Research/1.0)",
            "CloudAnchor-Web-Census/1.0",
            "More Safari 3.0.4 user agents strings -->>",
            "Mozilla/5.0 (compatible; CareerPageBot/1.0)",
            "LeadHausBot/1.0 (+https://theleadhaus.io/bot; contact: outreach@theleadhaus.io) \
             Mozilla/5.0 (compatible)",
            "IMJ-CompanyPage-Scraper/2.0_fix2 (+https://example.com)",
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; \
             SEOJuice-SearchBot/1.0; +https://seojuice.io/bot",
            "Mozilla/5.0 (compatible; PublicWWWBot/1.0; +https://publicwww.com/bot.html)",
            "Mozilla/4.0 (compatible; fluid/0.0; +http://www.leak.info/bot.html)",
            // The third pass, 2026-10-15.
            "Go Web Pentest Tool",
            "Mozilla/5.0 (compatible; EnvScanner/0.5; audit)",
            "AI-Exposure-Scanner/1.0",
            "WebAnalyzer/1.0",
            "PragmaticSecurity-Scanner/2.0 (+https://pragmaticsecurity.ie/scanner)",
            "Mozilla/5.0 (compatible; FastScan/1.0)",
            "Mozilla/5.0 (compatible; ip_scanner/1.0)",
            "bgp-scan-agent/1.0",
            "cms-port-check-go/1.0",
            "CSSCheck/1.2.2",
            "Gulper Web Bot 0.2.4 (www.ecsl.cs.sunysb.edu/~maxim/cgi-bin/Link/GulperBot)",
            "Web Downloader/6.9",
            "msh-pdfmin/1",
            "proxy_checker/0.4",
            "Mozilla/5.0 (adaptive-bot)",
            "nginx-loadcheck",
            "HTTPHeadersCheck/1.0 (+https://g00gle.eu; contact:cnbohu@gmail.com)",
            "r00ts3c",
            "gbrmss/7.29.0",
            "SPARK COMMIT: 08059e95dacafe0bf6e5782f8e2c8ec9cd8c5a17",
            "Linux Gnu (cow)",
            "NTRIP GNSSInternetRadio",
            "Hello, World",
            "Hello, world",
            "Hello World",
            "PAN GlobalProtect",
            "what-vpn-go/0.1",
            "ncsrv",
            "Microsoft WinRM Client",
            "Mozilla/5.0 (compatible; CiscoSSLVPNScanner/1.0)",
            "Mozilla/5.0 (compatible; CiscoScanner/1.0)",
            "Milesight SMS Scanner/1.0 (Milesight SMS Scanner/Sender)",
            "Mozilla/5.0 (compatible; MistralBot/1.0; +https://mistral.ai)",
            "Mozilla/5.0 (compatible; CohereBot/1.0; +https://cohere.com/bot)",
            "Software Security Research/1.0 (+https://goose.softsec.ruhr-uni-bochum.de)",
            "KULeuven-DNSRenewal-Study/1.0",
            "DataFoundationResearch/0.1 (+contact@example.com)",
            "HermesNuFoundersLeadResearchV5/5.0 (+public lawful research; no enrichment; \
             contact: nufounders.com)",
            "NewsletterFormResearchBot/1.3.1 (+read-only public-web research; no form \
             submissions)",
            "Mozilla/5.0 (compatible; MeasureboardResearchBot/1.0; +https://measureboard.com/bot)",
            "TokenadeResearchBot/1.0 (+https://tokenade.net; contact: hello@tokenade.net)",
            "understory/0.1 (CT research; https://github.com/0x4b) +contact-via-repo",
            "Mozilla/5.0 (compatible; darkalgo-research/0.1; +https://darkalgo.org; research \
             crawler)",
            "metaphor-data-pipeline/0.1 (research project; +https://github.com)",
            "sponsorsearch-validation/0.1 (research crawler)",
            "bearblog-outreach/1.0 (personal writer-outreach research; contact via blog)",
            "peers-researcher-index/1.0 (+academic index)",
            "website-analysis/1.0 (scanner de vie priv\u{e9}e; +https://github.com/)",
            "Mozilla/5.0 (compatible; QlyzeBot/1.0; +https://app.qlyze.io/bot)",
            "Mozilla/5.0 (compatible; StumbleBot/1.0; +https://stumble-bot.com/bot)",
            "Mozilla/5.0 (compatible; eManagerBot/1.0)",
            "NetsurferBot/0.1 (+https://netsurfer.app/bot; hello@netsurfer.app)",
            "Mozilla/5.0 (compatible; PisarBot/1.0)",
            "ApcosysBot/1.0",
            "IronFountain-Leads/1.0 (+https://www.ironfountain.com)",
            "SonarPrime RedirectMap/1.0",
            "Mozilla/5.0 (compatible; SaaSBrowserBot/1.0; +https://saasbrowser.com/bot)",
            "NetAPI/1.1 (+https://netapi.com/bot.html)",
            "Mozilla/5.0 (compatible; WebatlaBot/1.0; +https://bot.webatla.com; \
             abuse@webatla.com)",
            "Mozilla/5.0 (compatible; PlytikBot/1.0; +https://plytik.com/bot)",
            "Mozilla/5.0 (compatible; osentix-crawler/1.0; +https://osentix.com/bot)",
            "Mozilla/5.0 (compatible; opr-crawler/0.1.0)",
            "Mozilla/5.0 (compatible; FossickBot/1.0; +https://fossick.bot)",
            "RankPulseBot/0.1 (+https://github.com/rankpulse/rankpulse)",
            "MetodaSearchBot/0.1 (+https://www.metoda.rs/webmaster.html)",
            "Mozilla/5.0 (compatible; getdomaindata/1.0; +https://getdomaindata.com/bot)",
            "Mozilla/5.0 (compatible; MentoDomainAudit/1.0; +https://mento.vc)",
            "Mozilla/5.0 (compatible; DomainSignalAudit/1.0)",
            "Mozilla/5.0 (compatible; WordPressPostChecker/1.0)",
            "Mozilla/5.0 (X11; Linux x86_64; iPhone) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/80.0.4498.108 Safari/537.36 HuaweiCrawler",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BesaCrawler/1.0",
            "Mozilla/5.0 (compatible; RootCrawl-Crawler/1.0)",
            "txtbot (+https://txtbot.net)",
            "HUNT-Bot/0.1",
            "br-crawler/0.5",
            "ucp-crawler/0.1 (+https://github.com/huckleberry-inc/ucp-crawler)",
            "Observer/1.0 (+https://obsrvr.net/about; crawler@obsrvr.net)",
            "WebReviveBot/0.1",
            "Mozilla/5.0 (compatible; form-pilot-classifier/1.0; +https://form-pilot.dev/bot)",
            "Mozilla/5.0 (compatible; AssetCheck/1.0)",
            "Mozilla/5.0 (compatible; http-vs-https-checker/2.0)",
            "Mozilla/5.0 (compatible; public-homepage-check/1.0)",
            "Mozilla/5.0 smallweb-check/1.0",
            "AdsNexusBot/1.0",
            "Mozilla/5.0 (compatible; AdsTxtBot/1.0)",
            "ads-txt-crawler/2.0",
            "app-ads-crawler/1.0",
            "Mozilla/5.0 (compatible; adscan/1.0)",
            "yacycrawler (+https://yacy.net)",
            // The fourth pass, 2026-11-07.
            "CameraScannerV3/1.0",
            "VantageResearchScanner/1.0 (+https://vantage.dev.blesk.cloud/scanner)",
            "Mozilla/5.0 scanfleet/1.0",
            "authorized-exposure-audit/6",
            "Mozilla/5.0 (compatible; DefaultsExposed/1.0; +https://defaults.exposed/headers)",
            // Its contact address, a person's, left out.
            "statamic-lead-research/1.0 (+https://stoffel.io)",
            "Mozilla/5.0 (compatible; cold-email-radar/0.1)",
            "HackerRepos-case-study-verification/1.0",
            "Mozilla/5.0 (compatible; CopyMightBot/1.0; +https://copymight.org)",
            "Mozilla/5.0 (compatible; webXtrendBot/1.1; +https://webxtrend.com/crawler)",
            "Mozilla/5.0 (compatible; WPDirectoryBot/1.0)",
            "Mozilla/5.0 (compatible; scrape_central/1.0)",
            "Reacon-Technology-Worker/1",
            "goodbot.sh research business@goodbot.sh",
            "Mozilla/5.0 (compatible; TernCrawler/1.0)",
            "Chrome Privacy Preserving Prefetch Proxy",
            // The fifth pass, 2026-12-05.
            "pbx-fleet-scan/1.1",
            "Mozilla/5.0 (compatible; IssabelCheck/1.0)",
            "Mozilla/5.0 (compatible; NetScaler-Scanner/1.0)",
            "Mozilla/5.0 (compatible; CMSFingerprint/3.0)",
            "Mozilla/5.0 (compatible; BugBountyScanner/2.0)",
            "accesson-ir-sweep/2.0 (authorized)",
            "PolylaneScan/1.0 (+https://polylane.com/scan)",
            "Mozilla/5.0 (compatible; CriminalIP/1.0; +https://security.criminalip.io/)",
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; Shadowserver; \
             +https://www.shadowserver.org",
            "Mozilla/5.0 (compatible; InternetData.io/1.0; +https://internetdata.io/scan)",
            "ipbase-scanner (+https://ipbase.com/scanner)",
            "presignscan/1.0",
            "CGrab/v8.24.1-dev-throughput",
            "CGrab/v8.12.0",
            "Mozilla/5.0 (compatible; email-guesser/1.0)",
            "LaunchLensContactBot/1.0",
            "InfinitDocContactFinder/1.0 (+https://infinitdoc.com)",
            "Mozilla/5.0 (compatible; TechLeadsBot/1.0; +https://techleads.fyi/bot)",
            "DomainMetaDataBot/1.0 (+https://domainmetadata.com/bot)",
            "hexide-ct-indexer/0.9.1 (+https://hexide.com; ct@hexide.com)",
            "nameserver-checker-http-validator/1.0",
            "Mozilla/5.0 (compatible; TrustedByPeople.com Bot/1.0; +https://trustedbypeople.com/bot)",
            "TrustedByPeople-check/1.0 (+https://trustedbypeople.com/how-we-check-sites)",
            "Mozilla/5.0 (compatible; rapblaze-linkresearch/1.0; +https://rapblaze.com)",
            "AgentTrustBot/1.0 (id=e4f2c1784ae0; +https://agenttru.st/crawler; purpose=AI agent \
             directory; contact=admin@agenttru.st)",
            "Mozilla/5.0 (compatible; CrolBot/0.1; +https://cloro.dev)",
            "TokenFoundryBot/1.0 (TFBot@service.alibaba.com)",
            "Mozilla/5.0 (compatible; pretrain-web-crawler/1.0)",
            "Mozilla/5.0 (compatible; YepBot/1.0; +http://yep.com/yepbot/)",
            "BlogSearchBot/2.0 (+https://blogsearch.io/bot)",
            "Mozilla/5.0 (compatible; watrsearch/0.1; +https://search.watr.lol/about#crawler)",
            "IndieIndexBot/0.1 (+https://indieindex.org/crawler)",
        ];
        for subject in SEEN {
            let lower = subject.to_lowercase();
            assert!(
                EXTRAS
                    .iter()
                    .any(|(_, p, _)| lower.contains(&p.to_lowercase())),
                "nothing in the list matches {subject:?}"
            );
        }
    }
}
