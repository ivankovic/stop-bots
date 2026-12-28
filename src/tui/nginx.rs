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

//! The NGINX screen: the NGINX sites `scan-sites` has discovered.
//! `r` triggers a Cancel/Scan-now confirmation popup (mirrors Bot settings'
//! source update popup). Confirming runs nothing on this thread: the handler
//! returns `KeyOutcome::SiteAction(SiteAction::Scan)` and `App` does the
//! filesystem work on a background thread (`App::start_site_action` spawns
//! the walk, `App::finish_site_scan` folds the result back into this
//! screen). `Enter` on a site row instead opens that site's
//! [`site_detail::SiteDetail`] view —
//! category and per-bot overrides scoped to just that site. (`Enter` used
//! to trigger the scan popup too, before `SiteDetail` existed; it was moved
//! to `r` once Enter needed a per-row meaning, to avoid one key doing two
//! different things depending on whether the list happened to be empty.)
//!
//! `a` triggers a Cancel/Apply-now popup that applies just the selected
//! site's rule to its own config file (`webserver::apply_block_for_site`),
//! without touching any other site's block even if they share a file. `A`
//! does the same for every known site in one go (looping the same
//! per-site call, not a single bulk operation — see `apply_all`). Each row
//! also shows a status tag (`UP TO DATE`/`STALE`/`NOT FOUND`) computed by
//! re-reading that site's config file and comparing it against the
//! currently computed rule — this is a live disk check on every refresh,
//! not a cached flag, so it stays correct if the file is edited by hand.
//!
//! Above the site list sits a small "NGINX settings" panel holding the
//! host-wide knobs that shape *generated NGINX config text* (currently just
//! the block response, 403 vs 444). They live here rather than on the
//! Dashboard because that's where this project splits the two enforcement
//! planes: the Dashboard owns everything that ends up in the firewall
//! script, this screen owns everything that ends up in a site's config
//! file. `Tab` moves focus between the panel and the list. Changing any of
//! them re-renders the sentinel block differently, so every applied site
//! immediately flips to `STALE` — which is exactly the feedback wanted,
//! since nothing on disk changes until `a`/`A`.
//!
//! A failed apply opens a dismissible `alert` popup as well as setting
//! `App`'s shared `message`, which the footer shows on every screen. The
//! footer has one line; a failure has one line per site that failed, and
//! the popup is where they fit. It also special-cases a permission-denied
//! write (the single most likely real cause, since `/etc/nginx` is
//! normally root-owned) with a "Try running as root" suggestion.

use crate::db::{BlockResponse, Db, Site};
use crate::tui::site_detail::SiteDetail;
use crate::tui::{centered_rect, KeyOutcome, Theme};
use crate::webserver::SiteApplyStatus;
use crate::webserver::{self, WebServer};
use anyhow::Result;
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::{Constraint, Layout, Rect},
    style::Stylize,
    text::{Line, Span},
    widgets::{Clear, List, ListItem, ListState, Paragraph, Wrap},
    Frame,
};
use std::path::{Path, PathBuf};

/// The `(requests per second, burst)` pairs the Rate limit popup offers,
/// in the order it lists them after its "Off" row. The popup's labels are
/// generated from these, so a preset and its label cannot drift apart.
const RATE_LIMIT_PRESETS: [(i64, i64); 3] = [(5, 10), (10, 20), (30, 60)];

/// The popup title and its options, in the order [`SettingPopup::selected`]
/// indexes them. One function so the renderer and the key handler can never
/// disagree about how many options there are or what index means what.
fn setting_options(setting: NginxSetting, server: WebServer) -> (&'static str, Vec<String>) {
    match setting {
        // Each option carries what it's *for*, not just its number: the
        // list would otherwise read as five interchangeable status codes,
        // and the difference matters most for clients caught by mistake.
        NginxSetting::Response => (
            "Response for blocked requests",
            BlockResponse::ALL
                .iter()
                .map(|r| format!("{:<24} {}", r.label(), r.rationale()))
                .collect(),
        ),
        NginxSetting::RobotsTxt => (
            "Serve a generated robots.txt",
            vec![
                "Off — leave /robots.txt alone".to_string(),
                "On — replace /robots.txt".to_string(),
            ],
        ),
        // Rates rather than a free-text number, for the same reason the
        // Dashboard's detector popup offers fixed TTLs: this screen has
        // one interaction pattern (pick one of N) and a numeric entry
        // field would be the only exception to it. The CLI takes any
        // value for anyone who needs one off this list.
        // Says what it will do *to the server*, not just on/off. A row
        // that reads "On" gives no hint that turning it on means a live
        // `systemctl reload nginx` on a schedule, which is the part an
        // admin is entitled to see before choosing it.
        NginxSetting::AutoApply => (
            "Apply config changes automatically",
            vec![
                "Off \u{2014} apply by hand with a/A".to_string(),
                format!(
                    "On \u{2014} the internal cron applies and reloads {}, hourly",
                    server.label()
                ),
            ],
        ),
        NginxSetting::Exploits => (
            "Turn away exploit payloads",
            vec![
                "Off \u{2014} the detector blocks the sender afterwards".to_string(),
                "On \u{2014} refused before the application sees them".to_string(),
            ],
        ),
        NginxSetting::Modsecurity => (
            "ModSecurity on every site that has not chosen",
            crate::modsecurity::Mode::ALL
                .iter()
                .map(|mode| format!("{:<8} {}", mode.as_str(), mode.describe()))
                .collect(),
        ),
        NginxSetting::RateLimit => (
            "Rate limit per client address",
            std::iter::once("Off".to_string())
                .chain(
                    RATE_LIMIT_PRESETS
                        .iter()
                        .map(|(rps, burst)| format!("On \u{2014} {rps} req/s, burst {burst}")),
                )
                .collect(),
        ),
    }
}

/// What confirming a popup actually does.
#[derive(Debug)]
enum PopupAction {
    Scan,
    /// Index into `Nginx::sites` of the site to apply.
    Apply(usize),
    /// Apply every known site's rule to its own config file.
    ApplyAll,
}

#[derive(Debug)]
struct Popup {
    action: PopupAction,
    options: Vec<&'static str>,
    selected: usize,
}

/// The host-wide NGINX-generation settings shown in this screen's top
/// panel, in display order. These live here rather than on the Dashboard
/// because they shape the text written into *site config files* — the
/// Dashboard owns everything that ends up in the firewall script instead.
///
/// Every row here changes the generated sentinel block, which means every
/// applied site goes `STALE` the moment one is changed (see
/// `nginx::site_apply_status`, which compares rendered block text). That's
/// intended and visible: the list below immediately shows what needs
/// re-applying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NginxSetting {
    /// `BlockResponse` — 403 vs 444 for a matched request.
    Response,
    /// Whether to generate and serve a `robots.txt`.
    RobotsTxt,
    /// Whether NGINX rate-limits requests per client address.
    RateLimit,
    /// Whether a request carrying an exploit payload is turned away, on
    /// every site that has not chosen (see [`crate::exploits`]).
    Exploits,
    /// ModSecurity's mode on every site that has not chosen (see
    /// [`crate::modsecurity`]).
    Modsecurity,
    /// Whether the internal cron re-applies these configs on its own.
    ///
    /// The one row here that does not change the *text* of the generated
    /// block — it decides who writes it. It belongs on this screen anyway,
    /// and specifically above the site list: every other row here puts
    /// each site back to `STALE` the moment it changes, and this is the
    /// answer to what happens next.
    AutoApply,
}

impl NginxSetting {
    const ALL: [NginxSetting; 6] = [
        NginxSetting::Response,
        NginxSetting::RobotsTxt,
        NginxSetting::RateLimit,
        NginxSetting::Exploits,
        NginxSetting::Modsecurity,
        NginxSetting::AutoApply,
    ];

    fn label(self) -> &'static str {
        match self {
            NginxSetting::Response => "Block response",
            NginxSetting::RobotsTxt => "robots.txt",
            NginxSetting::RateLimit => "Rate limit",
            NginxSetting::Exploits => "Exploit rules",
            NginxSetting::Modsecurity => "ModSecurity",
            NginxSetting::AutoApply => "Auto-apply",
        }
    }
}

/// Which of this screen's two lists arrow keys currently move through.
/// Defaults to `Sites` so every pre-existing key (`Enter`/`a`/`A`/`r`)
/// keeps working exactly as before without first having to move focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Focus {
    Settings,
    #[default]
    Sites,
}

/// The popup for editing one [`NginxSetting`]. A popup rather than a direct
/// Space-toggle because these are "choose one of N", the same reasoning the
/// Dashboard's category/geo-mode popups already use — and because changing
/// one invalidates every applied site, which deserves a deliberate
/// confirmation rather than a stray keypress.
#[derive(Debug, Clone)]
struct SettingPopup {
    setting: NginxSetting,
    selected: usize,
}

#[derive(Debug)]
pub struct Nginx {
    server: WebServer,
    root: PathBuf,
    sites: Vec<Site>,
    /// Parallel to `sites`: whether each site's on-disk config currently
    /// matches its computed rule. Recomputed in full on every `refresh`.
    statuses: Vec<SiteApplyStatus>,
    /// Whether [`Self::statuses`] still describes what is on disk.
    ///
    /// Cleared by every [`Self::refresh`] and set again only when a
    /// background check comes back. Without it, the tags would keep
    /// showing the previous answer through the moment that matters most —
    /// right after an apply, which is exactly when they change.
    statuses_current: bool,
    list_state: ListState,
    popup: Option<Popup>,
    detail: Option<SiteDetail>,
    /// A dismissible error message from a failed apply, shown as its own
    /// popup (see the module doc comment for why this can't just go
    /// through `App`'s shared `message` field).
    alert: Option<String>,
    focus: Focus,
    settings_state: ListState,
    setting_popup: Option<SettingPopup>,
    block_response: BlockResponse,
    serve_robots_txt: bool,
    auto_apply: bool,
    rate_limit_enabled: bool,
    rate_limit_rps: i64,
    rate_limit_burst: i64,
    exploits: bool,
    modsecurity: crate::modsecurity::Mode,
    /// Why ModSecurity cannot run on this host, when it cannot.
    modsecurity_missing: Option<String>,
}

impl Nginx {
    pub fn new(server: WebServer, root: PathBuf) -> Self {
        Self {
            server,
            root,
            sites: Vec::new(),
            statuses: Vec::new(),
            statuses_current: false,
            list_state: ListState::default(),
            popup: None,
            detail: None,
            alert: None,
            focus: Focus::default(),
            settings_state: ListState::default().with_selected(Some(0)),
            setting_popup: None,
            block_response: BlockResponse::default(),
            serve_robots_txt: false,
            auto_apply: false,
            rate_limit_enabled: false,
            rate_limit_rps: 0,
            rate_limit_burst: 0,
            exploits: false,
            modsecurity: crate::modsecurity::Mode::Off,
            modsecurity_missing: None,
        }
    }

    pub fn refresh(&mut self, db: &Db) -> Result<()> {
        self.block_response = db.get_block_response()?;
        self.serve_robots_txt = db.get_serve_robots_txt()?;
        self.auto_apply = db.get_auto_apply()?;
        self.rate_limit_enabled = db.get_rate_limit_enabled()?;
        self.rate_limit_rps = db.get_rate_limit_rps()?;
        self.rate_limit_burst = db.get_rate_limit_burst()?;
        self.exploits = crate::exploits::host_enabled(db)?;
        self.modsecurity = crate::modsecurity::host_mode(db)?;
        self.modsecurity_missing = match crate::modsecurity::installation(&self.root) {
            crate::modsecurity::Installation::Missing(why) => Some(why),
            crate::modsecurity::Installation::Ready { .. } => None,
        };
        self.sites = db.list_sites()?;
        // The status tags are *not* recomputed here: each one reads that
        // site's config file off disk and re-renders its block to compare,
        // which on a host with many sites is a visible pause every time
        // anything on this screen changes. `App` runs the check in the
        // background (`App::start_site_status_check`) and calls
        // `finish_status_check`; until then the tags say so.
        self.statuses_current = false;
        if !self.sites.is_empty() && self.list_state.selected().is_none() {
            self.list_state.select(Some(0));
        }
        if let Some(detail) = &mut self.detail {
            detail.refresh(db)?;
        }
        Ok(())
    }

    pub fn render(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        if let Some(detail) = &mut self.detail {
            detail.render(frame, area, theme);
            if let Some(popup) = &self.popup {
                self.render_popup(frame, area, popup, theme);
            }
            return;
        }

        // The settings panel is fixed-height (one row per setting plus the
        // border) so the sites list — the screen's real content — keeps
        // every remaining line.
        let settings_height = NginxSetting::ALL.len() as u16 + 2;
        let [settings_area, sites_area] =
            Layout::vertical([Constraint::Length(settings_height), Constraint::Min(0)]).areas(area);
        self.render_settings(frame, settings_area, theme);
        let area = sites_area;

        if self.sites.is_empty() {
            let placeholder = Paragraph::new(format!(
                "No sites discovered yet. Press r to scan {} (or run `stop-bots scan-sites`).\n\n\
                 Another server, or its config somewhere else? That is set from the command \
                 line: quit (q) and run `sudo stop-bots set-web-server \
                 nginx|apache|traefik|npmplus --root DIR`.",
                self.root.display()
            ))
            .wrap(Wrap { trim: true })
            .block(crate::tui::panel(
                "Sites",
                self.focus == Focus::Sites,
                theme,
            ));
            frame.render_widget(placeholder, area);
        } else {
            let items: Vec<ListItem> = self
                .sites
                .iter()
                .enumerate()
                .map(|(index, site)| {
                    let status = self
                        .statuses_current
                        .then(|| self.statuses.get(index))
                        .flatten();
                    ListItem::new(Line::from(vec![
                        site.server_name.clone().bold(),
                        format!("  ({})", site.config_path).dim(),
                        Span::from("  "),
                        status_tag(status),
                    ]))
                })
                .collect();

            let focused = self.focus == Focus::Sites;
            let list = crate::tui::select_in(
                List::new(items).block(crate::tui::panel("Sites", focused, theme)),
                focused,
                theme,
            );
            frame.render_stateful_widget(list, area, &mut self.list_state);
        }

        if let Some(popup) = &self.popup {
            self.render_popup(frame, area, popup, theme);
        }
        if let Some(popup) = &self.setting_popup {
            let (title, options) = setting_options(popup.setting, self.server);
            crate::tui::dashboard::render_option_list(
                frame,
                area,
                title,
                &options,
                popup.selected,
                theme,
            );
        }
        if let Some(alert) = &self.alert {
            self.render_alert(frame, area, alert, theme);
        }
    }

    /// The host-wide "how do we write NGINX config" panel above the site
    /// list. Only highlights its selection while it actually has focus, so
    /// there's never a second reversed row competing with the site list's.
    fn render_settings(&mut self, frame: &mut Frame, area: Rect, theme: Theme) {
        let unavailable = format!("none on {}", self.server.label());
        let rate_limit_label = if self.server.without_rate_limiting().is_some() {
            format!("none on {}", self.server.label())
        } else if self.rate_limit_enabled {
            format!(
                "{} req/s, burst {}",
                self.rate_limit_rps, self.rate_limit_burst
            )
        } else {
            "off".to_string()
        };
        let items: Vec<ListItem> = NginxSetting::ALL
            .iter()
            .map(|setting| {
                let value = match setting {
                    NginxSetting::Response => self.block_response.label(),
                    NginxSetting::RobotsTxt if self.server.without_robots_txt().is_some() => {
                        &unavailable
                    }
                    NginxSetting::RobotsTxt => {
                        if self.serve_robots_txt {
                            "generated"
                        } else {
                            "not managed"
                        }
                    }
                    NginxSetting::RateLimit => &rate_limit_label,
                    NginxSetting::Exploits if self.server.without_exploit_rules().is_some() => {
                        &unavailable
                    }
                    NginxSetting::Exploits => {
                        if self.exploits {
                            "turned away"
                        } else {
                            "off"
                        }
                    }
                    NginxSetting::Modsecurity if self.server.without_exploit_rules().is_some() => {
                        &unavailable
                    }
                    NginxSetting::Modsecurity => match self.modsecurity {
                        crate::modsecurity::Mode::Off => "off",
                        _ if self.modsecurity_missing.is_some() => "not installed",
                        crate::modsecurity::Mode::Detect => "detect",
                        crate::modsecurity::Mode::Block => "block",
                    },
                    NginxSetting::AutoApply => {
                        if self.auto_apply {
                            "on \u{2014} hourly"
                        } else {
                            "off \u{2014} by hand"
                        }
                    }
                };
                ListItem::new(Line::from(vec![
                    format!("{:<18}", setting.label()).into(),
                    value.bold(),
                ]))
            })
            .collect();

        let focused = self.focus == Focus::Settings;
        let list = crate::tui::select_in(
            List::new(items).block(crate::tui::panel(
                format!("{} settings", self.server.label()),
                focused,
                theme,
            )),
            focused,
            theme,
        );
        frame.render_stateful_widget(list, area, &mut self.settings_state);
    }

    /// Back to the site list with focus on it, closing an open site's
    /// detail view. For the command palette, whose "rescan" and "apply
    /// every site" are keys of the list and nothing else.
    pub fn show_sites(&mut self) {
        self.detail = None;
        self.focus = Focus::Sites;
    }

    /// What the row under the cursor is, for `?`.
    pub fn explain(&self) -> crate::tui::explain::Explanation {
        use crate::tui::explain::Explanation;
        if let Some(detail) = &self.detail {
            return detail.explain();
        }
        let server = self.server.label();
        let apply = format!(
            "A change here reaches the sites when you apply them (a or A here), which tests \
             the config and reloads {server}."
        );
        match self.focus {
            Focus::Settings => {
                let Some(setting) = self
                    .settings_state
                    .selected()
                    .and_then(|i| NginxSetting::ALL.get(i).copied())
                else {
                    return Explanation::new(format!("{server} settings"));
                };
                let explanation = match setting {
                    NginxSetting::Response => Explanation::new("Response for blocked requests")
                        .para(
                            "What a blocked request gets back. A 403 says no; the others \
                             trade that clarity for wasting a bot's time or saying less.",
                        )
                        .now(format!(
                            "{}: {}",
                            self.block_response.label(),
                            self.block_response.rationale()
                        ))
                        .warn_if(self.server.instead_of(self.block_response).map(|code| {
                            format!(
                                "{server} cannot send that: a blocked request gets a plain \
                                 {code} there."
                            )
                        })),
                    NginxSetting::RobotsTxt => Explanation::new("robots.txt")
                        .para(
                            "Serves a generated /robots.txt on every site that asks every bot \
                             you block to stay away: the polite request, before the block. It \
                             also publishes the Honeypot detector's trap path.",
                        )
                        .now(if self.server.without_robots_txt().is_some() {
                            format!("not available on {server}, which serves no files.")
                        } else if self.serve_robots_txt {
                            "generated, replacing each site's own robots.txt.".to_string()
                        } else {
                            "off: each site's own robots.txt, if any, is left alone.".to_string()
                        })
                        .warn(
                            "It replaces a robots.txt a site already serves. Leave it off if \
                             yours says something you need.",
                        ),
                    NginxSetting::Exploits => Explanation::new("Exploit rules")
                        .para(
                            "Turns away a request carrying an exploit payload before the \
                             application sees it: Log4Shell, Shellshock, expression injection, \
                             PHP-CGI and command injection, ../../ and an encoded NUL byte, plain \
                             or encoded, in the request line and the headers scanners use. \
                             Only shapes no person types: a search for /etc/passwd is served.",
                        )
                        .now(if self.server.without_exploit_rules().is_some() {
                            format!("not available on {server} yet.")
                        } else if self.exploits {
                            "on for every site that has not chosen.".to_string()
                        } else {
                            "off: the injection detector blocks a sender after its first \
                             payload."
                                .to_string()
                        })
                        .para(
                            "Not the request body, which the web server's config cannot see. \
                             A site can choose for itself in its detail view; exempt paths and \
                             trusted clients are let through.",
                        ),
                    NginxSetting::Modsecurity => Explanation::new("ModSecurity")
                        .para(
                            "NGINX's web application firewall module, with the OWASP Core Rule \
                             Set: it checks what the config cannot, request bodies, cookies and \
                             decoded arguments, and scores each request for SQL injection, XSS, \
                             remote code execution and the rest.",
                        )
                        .now(match (&self.modsecurity_missing, self.modsecurity) {
                            (_, crate::modsecurity::Mode::Off) => {
                                "off on every site that has not chosen.".to_string()
                            }
                            (Some(why), mode) => {
                                format!("{}, but not written: {why}.", mode.as_str())
                            }
                            (None, mode) => format!("{}: {}.", mode.as_str(), mode.describe()),
                        })
                        .para(
                            "Each site gets the Core Rule Set's exclusions for what runs behind \
                             it (WordPress, Drupal, Nextcloud), and its own for Immich's uploads. \
                             Start in detect, read `stop-bots list-modsecurity-findings`, and \
                             exclude what is wrong in a site's detail view before blocking.",
                        ),
                    NginxSetting::RateLimit => {
                        let explanation = Explanation::new("Rate limit")
                            .para(format!(
                                "Limits how many requests one address can make per second; \
                                 past the burst, {server} turns it away with a 429. Slows down \
                                 scrapers that fetch too fast."
                            ))
                            .now(if self.server.without_rate_limiting().is_some() {
                                format!("not available on {server}.")
                            } else if self.rate_limit_enabled {
                                format!(
                                    "{} requests a second, bursts of {}.",
                                    self.rate_limit_rps, self.rate_limit_burst
                                )
                            } else {
                                "off.".to_string()
                            });
                        explanation.warn(
                            "Many people behind one address (an office, a school, a mobile \
                             network) count as one client. Start with the highest rate.",
                        )
                    }
                    NginxSetting::AutoApply => Explanation::new("Auto-apply")
                        .para(format!(
                            "Whether the schedule applies config changes to every site and \
                             reloads {server} on its own, at most once an hour, after the \
                             config test passes."
                        ))
                        .now(if self.auto_apply {
                            "on: changes reach the sites within the hour."
                        } else {
                            "off: changes wait for a or A."
                        }),
                };
                explanation.para(apply).para("Enter changes it.")
            }
            Focus::Sites => {
                let Some((site, status)) = self
                    .list_state
                    .selected()
                    .and_then(|i| self.sites.get(i).zip(self.statuses.get(i)))
                else {
                    return Explanation::new("Sites").para(format!(
                        "The sites found in {server}'s config. r scans for them."
                    ));
                };
                let now = if !self.statuses_current {
                    "being checked.".to_string()
                } else {
                    match status {
                        SiteApplyStatus::UpToDate => {
                            "UP TO DATE: its config carries the blocks as they are set now."
                                .to_string()
                        }
                        SiteApplyStatus::Stale => "STALE: a setting changed since it was \
                                                    last applied; a applies it."
                            .to_string(),
                        SiteApplyStatus::NotFound => format!(
                            "NOT FOUND: {} no longer has a server block for this name, or \
                             cannot be read. r scans again, and forgets it if it is gone.",
                            site.config_path
                        ),
                    }
                };
                Explanation::new(site.server_name.clone())
                    .para(format!(
                        "A site {server} serves, from {}. stop-bots writes its blocks into \
                         this site's config, between BEGIN and END stop-bots markers, and \
                         touches nothing else in the file.",
                        site.config_path
                    ))
                    .now(now)
                    .para(
                        "Enter opens its own settings: categories, request rules, paths and \
                         bots that differ from the rest. a applies this site, A every site.",
                    )
            }
        }
    }

    /// The footer's key hints for the focused panel.
    pub fn hints(&self) -> crate::tui::Hints {
        if let Some(detail) = self.detail.as_ref().filter(|_| self.popup.is_none()) {
            return detail.hints();
        }
        if self.alert.is_some() {
            return ("Apply failed", vec![("Enter", "dismiss")]);
        }
        if self.popup.is_some() || self.setting_popup.is_some() {
            return (
                "Popup",
                vec![
                    ("\u{2191}\u{2193}", "choose"),
                    ("Enter", "confirm"),
                    ("Esc", "cancel"),
                ],
            );
        }
        match self.focus {
            Focus::Settings => (
                match self.server {
                    WebServer::Nginx => "NGINX settings",
                    WebServer::Apache => "Apache settings",
                    WebServer::Traefik => "Traefik settings",
                    WebServer::Npmplus => "NPMplus settings",
                },
                vec![
                    ("\u{2191}\u{2193}", "move"),
                    ("Enter", "change"),
                    ("Tab", "sites"),
                ],
            ),
            Focus::Sites => (
                "Sites",
                vec![
                    ("\u{2191}\u{2193}", "move"),
                    ("Enter", "overrides"),
                    ("a", "apply site"),
                    ("A", "apply all"),
                    ("r", "rescan"),
                    ("Tab", "settings"),
                ],
            ),
        }
    }

    fn render_alert(&self, frame: &mut Frame, area: Rect, alert: &str, theme: Theme) {
        const DISMISS_HINT: &str = "Press Enter or Esc to dismiss";
        let lines: Vec<&str> = alert.lines().collect();
        let content_width = lines
            .iter()
            .map(|l| l.len())
            .max()
            .unwrap_or(0)
            .max(DISMISS_HINT.len());
        let popup_area = centered_rect(content_width as u16 + 4, lines.len() as u16 + 4, area);

        let mut text: Vec<Line> = lines.into_iter().map(Line::from).collect();
        text.push(Line::from(""));
        text.push(Line::from(DISMISS_HINT).dim());

        let paragraph = Paragraph::new(text).wrap(Wrap { trim: false }).block(
            crate::tui::popup("Apply failed", theme)
                .border_style(ratatui::style::Style::new().red()),
        );
        frame.render_widget(Clear, popup_area);
        frame.render_widget(paragraph, popup_area);
    }

    fn render_popup(&self, frame: &mut Frame, area: Rect, popup: &Popup, theme: Theme) {
        let title = match popup.action {
            PopupAction::Scan => format!("Scan {}?", self.root.display()),
            PopupAction::Apply(index) => {
                format!("Apply blocking rules to {}?", self.sites[index].server_name)
            }
            PopupAction::ApplyAll => {
                format!("Apply blocking rules to all {} site(s)?", self.sites.len())
            }
        };
        let content_width = popup
            .options
            .iter()
            .map(|o| o.len())
            .max()
            .unwrap_or(0)
            .max(title.len());
        let popup_area = centered_rect(
            content_width as u16 + 4,
            popup.options.len() as u16 + 2,
            area,
        );
        let items: Vec<ListItem> = popup
            .options
            .iter()
            .enumerate()
            .map(|(i, label)| {
                let line = if i == popup.selected {
                    Line::from(*label).reversed()
                } else {
                    Line::from(*label)
                };
                ListItem::new(line)
            })
            .collect();
        let list = List::new(items).block(crate::tui::popup(title, theme));
        frame.render_widget(Clear, popup_area);
        frame.render_widget(list, popup_area);
    }

    pub fn handle_key(
        &mut self,
        key: KeyEvent,
        db: &Db,
        message: &mut Option<String>,
    ) -> Result<KeyOutcome> {
        if self.alert.is_some() {
            if matches!(key.code, KeyCode::Enter | KeyCode::Esc | KeyCode::Char(' ')) {
                self.alert = None;
            }
            return Ok(KeyOutcome::Consumed);
        }

        if self.popup.is_some() {
            return self.handle_confirm_popup_key(key);
        }

        if let Some(detail) = &mut self.detail {
            let outcome = detail.handle_key(key, db, message)?;
            return Ok(match outcome {
                // The detail view backs out to the site list, not all the
                // way to the Dashboard — same nested-back-out shape
                // bot_settings.rs's own `Focus::Search` already uses.
                KeyOutcome::Back => {
                    self.detail = None;
                    KeyOutcome::Consumed
                }
                // Every change made here ends "apply (a/A) to write it",
                // so the keys work here too: this site, or every site.
                KeyOutcome::Ignored if matches!(key.code, KeyCode::Char('a' | 'A')) => {
                    self.open_apply_popup(key.code == KeyCode::Char('A'));
                    KeyOutcome::Consumed
                }
                other => other,
            });
        }

        if self.setting_popup.is_some() {
            return self.handle_setting_popup_key(key, db, message);
        }

        // Tab moves focus between this screen's two lists rather than
        // cycling screens — the same narrower override Firewall
        // already makes for its own two panels (see `App::handle_key_event`,
        // which only sees Tab when the active screen returns `Ignored`).
        // Screen cycling stays available here via Right/`l`/BackTab's
        // aliases and the direct `d`/`b`/`s`/`p` jumps. BackTab is treated
        // as the same toggle rather than a reverse one: with exactly two
        // lists there's no distinct "previous".
        if matches!(key.code, KeyCode::Tab | KeyCode::BackTab) {
            self.focus = match self.focus {
                Focus::Sites => Focus::Settings,
                Focus::Settings => Focus::Sites,
            };
            return Ok(KeyOutcome::Consumed);
        }

        match self.focus {
            Focus::Settings => self.handle_settings_panel_key(key, message),
            Focus::Sites => self.handle_site_list_key(key, db),
        }
    }

    /// Asks before applying the selected site, or with `all` every site.
    /// The selection is the site a detail view is open on, if one is.
    fn open_apply_popup(&mut self, all: bool) {
        let action = if all {
            (!self.sites.is_empty()).then_some(PopupAction::ApplyAll)
        } else {
            self.list_state
                .selected()
                .filter(|index| *index < self.sites.len())
                .map(PopupAction::Apply)
        };
        if let Some(action) = action {
            self.popup = Some(Popup {
                action,
                options: vec!["Cancel", "Apply now"],
                selected: 0,
            });
        }
    }

    /// The Cancel/confirm popup shared by scan, apply-one and apply-all.
    /// Option 1 is always the affirmative one; anything else cancels.
    fn handle_confirm_popup_key(&mut self, key: KeyEvent) -> Result<KeyOutcome> {
        let Some(popup) = &mut self.popup else {
            unreachable!("dispatched on this popup")
        };
        match key.code {
            KeyCode::Esc => {
                self.popup = None;
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::Up | KeyCode::Char('k') => {
                popup.selected = popup.selected.saturating_sub(1);
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                popup.selected = (popup.selected + 1).min(popup.options.len() - 1);
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                let popup = self.popup.take().expect("checked above");
                if popup.selected != 1 {
                    return Ok(KeyOutcome::Consumed);
                }
                // Handed to `App` as a request rather than run here.
                // All three walk or rewrite files under /etc/nginx, and
                // doing that inline would block the event loop for as
                // long as it took — the same reason a reload was already
                // `App`'s job. `App` resolves what these need from `Db`,
                // performs the filesystem half on a background thread,
                // and hands the outcome back to `finish_site_action`.
                Ok(KeyOutcome::SiteAction(match popup.action {
                    PopupAction::Scan => SiteAction::Scan,
                    PopupAction::Apply(index) => SiteAction::Apply(index),
                    PopupAction::ApplyAll => SiteAction::ApplyAll,
                }))
            }
            _ => Ok(KeyOutcome::Consumed),
        }
    }

    /// The host-wide NGINX-setting popup. Its option count comes from
    /// `setting_options` rather than a literal, so the down-clamp stays
    /// right when a setting with a different number of choices is added.
    fn handle_setting_popup_key(
        &mut self,
        key: KeyEvent,
        db: &Db,
        message: &mut Option<String>,
    ) -> Result<KeyOutcome> {
        let Some(popup) = &mut self.setting_popup else {
            unreachable!("dispatched on this popup")
        };
        let option_count = setting_options(popup.setting, self.server).1.len();
        match key.code {
            KeyCode::Esc => {
                self.setting_popup = None;
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::Up | KeyCode::Char('k') => {
                popup.selected = popup.selected.saturating_sub(1);
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                popup.selected = (popup.selected + 1).min(option_count - 1);
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::PageUp => {
                crate::tui::page_up_cursor(&mut popup.selected);
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::PageDown => {
                crate::tui::page_down_cursor(&mut popup.selected, option_count);
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                let popup = self.setting_popup.take().expect("checked above");
                self.commit_setting(db, &popup, message)?;
                // `Mutated`, never `ReloadWebServer`: this only changes what
                // *would* be written. Nothing on disk moves until the
                // admin applies, which is exactly why every site's tag
                // flipping to STALE right now is the useful feedback.
                Ok(KeyOutcome::Mutated)
            }
            _ => Ok(KeyOutcome::Consumed),
        }
    }

    /// Keys for the NGINX settings panel, when it has focus.
    fn handle_settings_panel_key(
        &mut self,
        key: KeyEvent,
        message: &mut Option<String>,
    ) -> Result<KeyOutcome> {
        Ok(match key.code {
            KeyCode::Esc => KeyOutcome::Back,
            KeyCode::Up | KeyCode::Char('k') => {
                self.settings_state.select_previous();
                KeyOutcome::Consumed
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.settings_state.selected().unwrap_or(0) + 1 < NginxSetting::ALL.len() {
                    self.settings_state.select_next();
                }
                KeyOutcome::Consumed
            }
            KeyCode::PageUp => {
                crate::tui::page_up(&mut self.settings_state);
                KeyOutcome::Consumed
            }
            KeyCode::PageDown => {
                crate::tui::page_down(&mut self.settings_state, NginxSetting::ALL.len());
                KeyOutcome::Consumed
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                let focused = self
                    .settings_state
                    .selected()
                    .and_then(|i| NginxSetting::ALL.get(i).copied());
                // Not offered where it would store a limit nothing writes,
                // or a robots.txt nothing serves.
                let unavailable = match focused {
                    Some(NginxSetting::RateLimit) => self.server.without_rate_limiting(),
                    Some(NginxSetting::RobotsTxt) => self.server.without_robots_txt(),
                    Some(NginxSetting::Exploits | NginxSetting::Modsecurity) => {
                        self.server.without_exploit_rules()
                    }
                    _ => None,
                };
                match unavailable {
                    Some(why) => *message = Some(why.to_string()),
                    None => self.open_setting_popup(),
                }
                KeyOutcome::Consumed
            }
            _ => KeyOutcome::Ignored,
        })
    }

    /// Keys for the site list, the screen's default focus. Every binding
    /// that existed before the settings panel was added lives here, which
    /// is why `Focus` defaults to `Sites`: none of them changed.
    fn handle_site_list_key(&mut self, key: KeyEvent, db: &Db) -> Result<KeyOutcome> {
        match key.code {
            KeyCode::Esc => Ok(KeyOutcome::Back),
            KeyCode::Up | KeyCode::Char('k') => {
                self.list_state.select_previous();
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.list_state.select_next();
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::PageUp => {
                crate::tui::page_up(&mut self.list_state);
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::PageDown => {
                let len = self.sites.len();
                crate::tui::page_down(&mut self.list_state, len);
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::Char('r') => {
                self.popup = Some(Popup {
                    action: PopupAction::Scan,
                    options: vec!["Cancel", "Scan now"],
                    selected: 0,
                });
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::Char('a') => {
                self.open_apply_popup(false);
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::Char('A') => {
                self.open_apply_popup(true);
                Ok(KeyOutcome::Consumed)
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                self.open_detail(db)?;
                Ok(KeyOutcome::Consumed)
            }
            _ => Ok(KeyOutcome::Ignored),
        }
    }

    /// Opens the edit popup for the focused NGINX setting, pre-selecting
    /// whatever that setting is currently set to — so confirming without
    /// moving is a no-op rather than a silent change to the first option.
    fn open_setting_popup(&mut self) {
        let Some(setting) = self
            .settings_state
            .selected()
            .and_then(|i| NginxSetting::ALL.get(i).copied())
        else {
            return;
        };
        let selected = match setting {
            NginxSetting::Response => BlockResponse::ALL
                .iter()
                .position(|r| *r == self.block_response)
                .unwrap_or(0),
            NginxSetting::RobotsTxt => usize::from(self.serve_robots_txt),
            NginxSetting::Exploits => usize::from(self.exploits),
            NginxSetting::Modsecurity => crate::modsecurity::Mode::ALL
                .iter()
                .position(|m| *m == self.modsecurity)
                .unwrap_or(0),
            NginxSetting::AutoApply => usize::from(self.auto_apply),
            NginxSetting::RateLimit => {
                if !self.rate_limit_enabled {
                    0
                } else {
                    // Land on whichever preset matches the stored rate, or
                    // the nearest one — a rate set from the CLI that isn't
                    // on this list must still open as *on*, never as "Off".
                    RATE_LIMIT_PRESETS
                        .iter()
                        .position(|(rps, _)| *rps == self.rate_limit_rps)
                        .unwrap_or_else(|| {
                            RATE_LIMIT_PRESETS
                                .iter()
                                .enumerate()
                                .min_by_key(|(_, (rps, _))| (rps - self.rate_limit_rps).abs())
                                .map(|(i, _)| i)
                                .unwrap_or(0)
                        })
                        + 1
                }
            }
        };
        self.setting_popup = Some(SettingPopup { setting, selected });
    }

    /// Persists a confirmed setting popup and reports what changed. The
    /// message spells out the consequence ("sites need re-applying")
    /// because nothing on disk changes here — without it, a user could
    /// reasonably read the new value in the panel as already in effect.
    fn commit_setting(
        &mut self,
        db: &Db,
        popup: &SettingPopup,
        message: &mut Option<String>,
    ) -> Result<()> {
        match popup.setting {
            NginxSetting::Response => {
                let response = BlockResponse::ALL
                    .get(popup.selected)
                    .copied()
                    .unwrap_or_default();
                if response == self.block_response {
                    return Ok(());
                }
                db.set_block_response(response)?;
                *message = Some(format!(
                    "Block response set to {} — apply (a/A) to update site configs",
                    response.label()
                ));
            }
            NginxSetting::RateLimit => {
                let chosen = popup
                    .selected
                    .checked_sub(1)
                    .and_then(|i| RATE_LIMIT_PRESETS.get(i).copied());
                match chosen {
                    None => {
                        if !self.rate_limit_enabled {
                            return Ok(());
                        }
                        db.set_rate_limit_enabled(false)?;
                        *message = Some(
                            "Rate limiting off — apply (a/A) to remove it from site configs"
                                .to_string(),
                        );
                    }
                    Some((rps, burst)) => {
                        db.set_rate_limit_rps(rps)?;
                        db.set_rate_limit_burst(burst)?;
                        db.set_rate_limit_enabled(true)?;
                        *message = Some(format!(
                            "Rate limit {rps} req/s, burst {burst} — apply (a/A) to write it"
                        ));
                    }
                }
            }
            NginxSetting::AutoApply => {
                let auto = popup.selected == 1;
                if auto == self.auto_apply {
                    return Ok(());
                }
                db.set_auto_apply(auto)?;
                *message = Some(if auto {
                    format!(
                        "Auto-apply on \u{2014} the internal cron will write these configs and \
                         reload {} within the hour, and after every change from now on.",
                        self.server.label()
                    )
                } else {
                    "Auto-apply off \u{2014} config changes wait for a/A again".to_string()
                });
            }
            NginxSetting::Modsecurity => {
                let mode = crate::modsecurity::Mode::ALL
                    .get(popup.selected)
                    .copied()
                    .unwrap_or_default();
                if mode == self.modsecurity {
                    return Ok(());
                }
                crate::modsecurity::set_host_mode(db, mode)?;
                *message = Some(match (&self.modsecurity_missing, mode) {
                    (_, crate::modsecurity::Mode::Off) => {
                        "ModSecurity off \u{2014} apply (a/A) to take it out of site configs"
                            .to_string()
                    }
                    (Some(why), _) => format!("ModSecurity {} \u{2014} not written until {why}", mode.as_str()),
                    (None, crate::modsecurity::Mode::Detect) => {
                        "ModSecurity detect \u{2014} apply (a/A); `stop-bots list-modsecurity-findings` \
                         then says what it would have blocked"
                            .to_string()
                    }
                    (None, crate::modsecurity::Mode::Block) => {
                        "ModSecurity block \u{2014} apply (a/A). It also blocks what it gets wrong \
                         about an application: detect first is how to find that"
                            .to_string()
                    }
                });
            }
            NginxSetting::Exploits => {
                let on = popup.selected == 1;
                if on == self.exploits {
                    return Ok(());
                }
                crate::exploits::set_host_enabled(db, on)?;
                *message = Some(if on {
                    "Exploit rules on for every site that has not chosen \u{2014} apply (a/A) to \
                     write them. `stop-bots preview-exploit-rules` says what they would have \
                     turned away."
                        .to_string()
                } else {
                    "Exploit rules off \u{2014} apply (a/A) to take them out of site configs"
                        .to_string()
                });
            }
            NginxSetting::RobotsTxt => {
                let serve = popup.selected == 1;
                if serve == self.serve_robots_txt {
                    return Ok(());
                }
                db.set_serve_robots_txt(serve)?;
                *message = Some(if serve {
                    "robots.txt will be generated and served — apply (a/A) to write it. It \
                     replaces whatever each site serves at /robots.txt today."
                        .to_string()
                } else {
                    "robots.txt generation off — apply (a/A) to remove it from site configs"
                        .to_string()
                });
            }
        }
        Ok(())
    }

    /// Opens the selected site's detail view, loading its current overrides
    /// from `db`. A no-op if nothing's selected (e.g. the list is empty).
    fn open_detail(&mut self, db: &Db) -> Result<()> {
        let Some(selected) = self.list_state.selected() else {
            return Ok(());
        };
        let Some(site) = self.sites.get(selected) else {
            return Ok(());
        };
        let mut detail = SiteDetail::new(site.clone());
        detail.refresh(db)?;
        self.detail = Some(detail);
        Ok(())
    }

    /// The root this screen scans, for `App` to hand to a background
    /// `nginx::discover_sites`.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The web server whose sites this screen manages.
    pub fn server(&self) -> WebServer {
        self.server
    }

    /// Resolves everything an apply needs out of `Db`, so the filesystem
    /// half can run where `Db` cannot go.
    ///
    /// `Apply(index)` plans one site, `ApplyAll` plans every one. Only
    /// `ApplyAll` plans removals: applying a *single* site must never
    /// delete a generated file, even when the feature that produced it is
    /// now off, because the other sites on this host still carry the
    /// directive that references it — and deleting a rate-limit zone out
    /// from under them makes NGINX refuse to load at all. Only a run that
    /// brings every site into line can safely clean up.
    pub fn plan_apply(&self, db: &Db, action: SiteAction) -> Result<ApplyPlan> {
        let indices: Vec<usize> = match action {
            SiteAction::Apply(index) => vec![index],
            SiteAction::ApplyAll => (0..self.sites.len()).collect(),
            SiteAction::Scan => Vec::new(),
        };
        let sites = indices
            .into_iter()
            .map(|index| {
                let site = &self.sites[index];
                Ok(PlannedSite {
                    server_name: site.server_name.clone(),
                    config_path: PathBuf::from(&site.config_path),
                    config: webserver::block_config_for_site(db, site.id)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        // `self.root`, not the stored setting: this screen was given a root
        // (a `--root` flag beats it), and generating the `http`-context
        // files under a different one than the site files are being
        // written to is the bug `conf_d_dir` exists to prevent, one layer
        // up.
        let managed_writes = self.server.planned_managed_files(db, &self.root)?;
        // Recorded here, with the `Db` in hand, because the write happens
        // on a thread that has none. Before the write is the safe side:
        // see `webserver::record_managed_files`.
        webserver::record_managed_files(db, &managed_writes)?;
        Ok(ApplyPlan {
            managed_writes,
            managed_removals: match action {
                SiteAction::ApplyAll => {
                    webserver::unused_managed_files(self.server, db, &self.root)?
                }
                _ => Vec::new(),
            },
            sites,
            every_site: action == SiteAction::ApplyAll,
            server: self.server,
            root: self.root.clone(),
            validate: None,
        })
    }

    /// Turns a finished background apply into the status message `App`
    /// shows and, when something went wrong, the alert this screen shows
    /// on top of it — a message on the Dashboard is no use to someone
    /// looking at NGINX.
    ///
    /// The returned bool is whether any file actually changed, which is
    /// what tells `App` whether NGINX needs reloading at all.
    pub fn finish_apply(&mut self, outcome: ApplyOutcome) -> (String, bool) {
        let ApplyOutcome {
            results,
            cleanup_error,
            every_site,
            managed_changed,
            rolled_back,
        } = outcome;
        if let Some(err) = rolled_back {
            let server = self.server.label();
            self.alert = Some(format!(
                "The {server} config test failed, so nothing was applied:\n{err}"
            ));
            return (
                format!("Nothing applied: the {server} config test failed"),
                false,
            );
        }
        let total = results.len();
        let mut applied = 0;
        let mut unchanged = 0;
        let mut failures = Vec::new();
        let mut any_permission_denied = false;
        for result in &results {
            match &result.changed {
                Ok(true) => applied += 1,
                Ok(false) => unchanged += 1,
                Err(err) => {
                    any_permission_denied |= result.permission_denied;
                    failures.push(format!("{}: {err}", result.server_name));
                }
            }
        }

        if !failures.is_empty() {
            let mut alert = if every_site {
                format!(
                    "Failed to apply rules to {} of {total} site(s):\n{}",
                    failures.len(),
                    failures.join("\n")
                )
            } else {
                format!("Failed to apply rules to {}", failures.join("\n"))
            };
            if any_permission_denied {
                alert.push_str("\n\nTry running as root.");
            }
            self.alert = Some(alert);
        } else if let Some(err) = cleanup_error {
            // Reported but not treated as undoing the apply: the config on
            // disk is valid either way, just with a stale file left behind.
            self.alert = Some(format!(
                "Applied, but cleaning up generated files failed:\n{err}"
            ));
        }

        let mut message = if every_site {
            format!(
                "Applied blocking rules to {applied} site(s), {unchanged} already up to date, {} failed",
                failures.len()
            )
        } else {
            let name = results
                .first()
                .map(|r| r.server_name.as_str())
                .unwrap_or("the site");
            match (applied, unchanged) {
                (1, _) => format!("Applied blocking rules to {name}"),
                (_, 1) => format!("{name} was already up to date"),
                _ => format!("Apply failed for {name}"),
            }
        };
        // Otherwise a trust-only change reads "already up to date" while
        // NGINX is reloaded for it — which is what an operator would take
        // for the apply not having done anything.
        if managed_changed > 0 {
            message.push_str(&format!("; updated {managed_changed} generated file(s)"));
        }
        // Traefik's sites are never written: their blocks are its routers
        // file, which is the one thing an apply there changes.
        if self.server == WebServer::Traefik && failures.is_empty() {
            message = if managed_changed > 0 {
                format!(
                    "Updated the Traefik routers for {total} site(s); Traefik reads them itself"
                )
            } else {
                "The Traefik routers were already up to date".to_string()
            };
        }
        // Nor are NPMplus's: their block is the one in custom_nginx that
        // every host includes.
        if self.server == WebServer::Npmplus && failures.is_empty() {
            message = if managed_changed > 0 {
                format!("Updated the rule every NPMplus host includes ({total} host(s))")
            } else {
                "The rule every NPMplus host includes was already up to date".to_string()
            };
        }
        (message, applied > 0 || managed_changed > 0)
    }

    /// Stores freshly discovered sites and reports how many. Errors are
    /// returned as the message rather than propagated: a bad scan should
    /// report itself, not tear down the TUI on its way up through
    /// `App::run`.
    pub fn finish_scan(
        &self,
        db: &Db,
        sites: Result<Vec<webserver::DiscoveredSite>, String>,
    ) -> String {
        let root = self.root.display();
        let stored = sites.and_then(|sites| {
            let gone = webserver::store_scan(db, &sites).map_err(|err| err.to_string())?;
            Ok((sites.len(), gone))
        });
        match stored {
            Ok((count, gone)) => format!(
                "Discovered {count} site(s) under {root}{}",
                webserver::forgotten_note(&gone)
            ),
            Err(err) => format!("Site scan failed: {err}"),
        }
    }

    /// Resolves what a status check needs out of `Db`, so the per-site file
    /// reads can happen off the main thread. Reuses [`PlannedSite`]: a status
    /// check and an apply need exactly the same three things about a site.
    pub fn plan_status_check(&self, db: &Db) -> Result<Vec<PlannedSite>> {
        self.sites
            .iter()
            .map(|site| {
                Ok(PlannedSite {
                    server_name: site.server_name.clone(),
                    config_path: PathBuf::from(&site.config_path),
                    config: webserver::block_config_for_site(db, site.id)?,
                })
            })
            .collect()
    }

    /// Adopts a finished background status check.
    ///
    /// A check that no longer matches the site list is discarded: the list
    /// changed while it was out (a scan finished, say), and the check
    /// already running against the old one would put the wrong tag on the
    /// wrong row. Another check is always started with the new list.
    pub fn finish_status_check(&mut self, statuses: Vec<SiteApplyStatus>) {
        if statuses.len() != self.sites.len() {
            return;
        }
        self.statuses = statuses;
        self.statuses_current = true;
    }
}

/// Reads each planned site's config file and compares it against the block
/// that site's settings currently render to. Runs on a background thread
/// and touches no `Db`.
///
/// `conf_d` is resolved by the caller for that reason: the comparison also
/// reads the trust file, which lives beside the site configs rather than
/// in `/etc/nginx` (see [`crate::nginx::conf_d_dir`]), and working that out needs
/// the database this function deliberately cannot see.
pub fn run_status_check(
    server: WebServer,
    sites: &[PlannedSite],
    root: &Path,
) -> Vec<SiteApplyStatus> {
    sites
        .iter()
        .map(|site| {
            server.site_apply_status(&site.config_path, &site.server_name, &site.config, root)
        })
        .collect()
}

/// Which filesystem action NGINX has asked `App` to carry out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteAction {
    /// Walk the NGINX config root and record what's there.
    Scan,
    /// Apply one site's rule to its own config file, by index into the
    /// screen's list.
    Apply(usize),
    /// Apply every site's.
    ApplyAll,
}

/// One site's share of an [`ApplyPlan`] — resolved from `Db`, so the write
/// itself needs nothing but this.
pub struct PlannedSite {
    pub server_name: String,
    pub config_path: PathBuf,
    pub config: webserver::BlockConfig,
}

/// Everything a background apply needs, with every `Db` read already done.
pub struct ApplyPlan {
    pub managed_writes: Vec<(PathBuf, String)>,
    /// Empty except for `ApplyAll`, and applied only if every site
    /// succeeded — see [`webserver::remove_unused_managed_files`] for why the
    /// ordering is load-bearing rather than tidy. Each held through its
    /// directory, as [`webserver::unused_managed_files`] checked it.
    pub managed_removals: Vec<webserver::DirFile>,
    pub sites: Vec<PlannedSite>,
    pub every_site: bool,
    /// The web server the sites are served by.
    pub server: WebServer,
    /// The config root, which a symlinked site file may only point into.
    pub root: PathBuf,
    /// The test to run once everything is written, and to undo the apply
    /// on failure (see `webserver::test_or_restore`). `None` under
    /// `--no-reload`, which leaves NGINX alone entirely; `App` fills it
    /// in, since the plan is built by a screen that does not know.
    pub validate: Option<webserver::ServerCommands>,
}

/// What one site's write did.
#[derive(Clone, Debug)]
pub struct SiteResult {
    pub server_name: String,
    pub changed: Result<bool, String>,
    /// Kept separately because the error has been stringified by the time
    /// it crosses back, and "try running as root" is worth saying only for
    /// this one kind of failure.
    pub permission_denied: bool,
}

/// A finished background apply.
#[derive(Clone, Debug)]
pub struct ApplyOutcome {
    pub results: Vec<SiteResult>,
    pub cleanup_error: Option<String>,
    pub every_site: bool,
    /// Generated files (the trust file, the rate-limit zone) written or
    /// removed because their contents changed. Counted apart from the
    /// sites because it can be the only change there is — see
    /// [`webserver::write_planned_managed_files`].
    pub managed_changed: usize,
    /// Set when the config test failed and every file was put back: why,
    /// or why putting them back failed too.
    pub rolled_back: Option<String>,
}

/// Performs a planned apply. Runs on a background thread and touches no
/// `Db`: everything it needs was resolved by
/// [`Nginx::plan_apply`].
///
/// A site's failure doesn't stop the others from being tried — a single
/// process either has root or doesn't, so one permission failure usually
/// means they all will, and reporting them together is more use than
/// stopping at the first.
pub fn run_apply(plan: ApplyPlan) -> ApplyOutcome {
    let snapshot = webserver::Snapshot::of_apply(
        plan.server,
        &plan.root,
        plan.managed_writes.iter().map(|(path, _)| path.clone()),
        &plan.managed_removals,
        plan.sites.iter().map(|site| site.config_path.as_path()),
    );
    // Same ordering as the CLI's apply: a managed file has to exist before
    // a config that aliases it is reloaded.
    let managed = match &snapshot {
        Ok(_) => {
            webserver::write_planned_managed_files(plan.server, &plan.root, &plan.managed_writes)
        }
        Err(err) => Err(anyhow::anyhow!("{err:#}")),
    };
    let results: Vec<SiteResult> = plan
        .sites
        .iter()
        .map(|site| {
            let outcome = managed.as_ref().map_err(SiteError::new).and_then(|_| {
                webserver::apply_block_for_site(
                    plan.server,
                    &site.config_path,
                    &plan.root,
                    &site.server_name,
                    &site.config,
                )
                .map_err(|err| SiteError::new(&err))
            });
            let (changed, permission_denied) = match outcome {
                Ok(changed) => (Ok(changed), false),
                Err(err) => (Err(err.message), err.permission_denied),
            };
            SiteResult {
                server_name: site.server_name.clone(),
                changed,
                permission_denied,
            }
        })
        .collect();

    let all_ok = results.iter().all(|r| r.changed.is_ok());
    let mut managed_changed = managed.as_ref().copied().unwrap_or(0);
    let mut cleanup_error = None;
    if all_ok && !plan.managed_removals.is_empty() {
        match webserver::remove_planned_managed_files(&plan.managed_removals) {
            Ok(removed) => managed_changed += removed,
            Err(err) => cleanup_error = Some(err.to_string()),
        }
    }

    // Tested over whatever was written, even if some sites failed: those
    // are reported either way, and what did land must not be left for the
    // next reload to find broken.
    let changed_any = managed_changed > 0 || results.iter().any(|r| r.changed == Ok(true));
    let rolled_back = match (&plan.validate, &snapshot) {
        (Some(commands), Ok(snapshot)) if changed_any => {
            webserver::test_or_restore(plan.server, snapshot, commands)
                .err()
                .map(|err| format!("{err:#}"))
        }
        _ => None,
    };

    ApplyOutcome {
        results,
        cleanup_error,
        every_site: plan.every_site,
        managed_changed,
        rolled_back,
    }
}

/// What [`run_apply`] would change, without changing it: the same plan,
/// read rather than written. Touches no `Db`, so it runs where the apply
/// would.
///
/// A site file that cannot be read is left out here; the apply names it
/// when it fails on it.
pub fn preview_apply(plan: &ApplyPlan) -> Vec<webserver::FileChange> {
    let mut changes = Vec::new();
    for (path, body) in &plan.managed_writes {
        let before = std::fs::read_to_string(path).ok();
        if before.as_deref() != Some(body.as_str()) {
            changes.push(webserver::FileChange {
                path: path.clone(),
                before,
                after: Some(body.clone()),
            });
        }
    }

    // Several sites can share a file, and each edit sees the one before,
    // exactly as the apply's writes do.
    let mut files: Vec<(PathBuf, String, String)> = Vec::new();
    for site in &plan.sites {
        let at = match files
            .iter()
            .position(|(path, _, _)| path == &site.config_path)
        {
            Some(at) => at,
            None => match std::fs::read_to_string(&site.config_path) {
                Ok(content) => {
                    files.push((site.config_path.clone(), content.clone(), content));
                    files.len() - 1
                }
                Err(_) => continue,
            },
        };
        let (path, _, current) = &mut files[at];
        if let Ok(next) =
            plan.server
                .block_for_site(current, path, &plan.root, &site.server_name, &site.config)
        {
            *current = next;
        }
    }
    changes.extend(
        files
            .into_iter()
            .filter(|(_, before, after)| before != after)
            .map(|(path, before, after)| webserver::FileChange {
                path,
                before: Some(before),
                after: Some(after),
            }),
    );

    for file in &plan.managed_removals {
        if let Some(before) = file.read_to_string() {
            changes.push(webserver::FileChange {
                path: file.path().to_path_buf(),
                before: Some(before),
                after: None,
            });
        }
    }
    changes
}

/// A failed write, stringified for the trip back from the background
/// thread. `anyhow::Error` isn't `Clone`, and the managed-file write is
/// shared by every site in a plan, so its failure has to be rebuilt per
/// site — this is that rebuild, keeping the one kind of failure worth a
/// special suggestion (`permission_denied`) apart from the message.
#[derive(Clone, Debug)]
struct SiteError {
    permission_denied: bool,
    message: String,
}

impl SiteError {
    fn new(err: &anyhow::Error) -> Self {
        Self {
            permission_denied: is_permission_denied(err),
            message: err.to_string(),
        }
    }
}

/// `None` means the check hasn't come back yet — the spinner rather than a
/// guess, since the previous answer is exactly what an apply just changed.
fn status_tag(status: Option<&SiteApplyStatus>) -> Span<'static> {
    match status {
        Some(SiteApplyStatus::UpToDate) => " [ UP TO DATE ] ".green(),
        Some(SiteApplyStatus::Stale) => " [ STALE ] ".yellow(),
        Some(SiteApplyStatus::NotFound) => " [ NOT FOUND ] ".dim(),
        None => format!(" [ {} CHECKING ] ", crate::tui::spinner_frame()).dim(),
    }
}

/// Whether `err` (or anything in its causal chain — `fs::write`'s error is
/// wrapped in context by `webserver::apply_block_for_site`) is an OS
/// permission-denied error, e.g. writing to a root-owned `/etc/nginx` file
/// without being root.
fn is_permission_denied(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::blocked_bot;

    /// Carries out a [`SiteAction`] the way `App` does: plan against the
    /// database here, perform the filesystem half, then fold the outcome
    /// back into the screen. The popup used to do all of that inline, so
    /// tests below could press Enter and then look at the files; this
    /// keeps them able to, without pretending the split isn't there.
    fn perform(screen: &mut Nginx, db: &Db, action: SiteAction) -> (String, bool) {
        match action {
            SiteAction::Scan => {
                let sites = screen
                    .server()
                    .discover_sites(screen.root())
                    .map_err(|err| err.to_string());
                (screen.finish_scan(db, sites), false)
            }
            _ => {
                let plan = screen
                    .plan_apply(db, action)
                    .expect("planning reads only Db");
                screen.finish_apply(run_apply(plan))
            }
        }
    }

    /// Reloads the screen *and* works out the status tags, the way `App`
    /// does across two turns of the event loop. `refresh` alone no longer
    /// reads the config files — see `Nginx::refresh`.
    fn refresh_with_statuses(screen: &mut Nginx, db: &Db) {
        screen.refresh(db).unwrap();
        let plan = screen.plan_status_check(db).unwrap();
        screen.finish_status_check(run_status_check(screen.server(), &plan, screen.root()));
    }

    /// Presses Enter on an open confirm popup and carries out whatever it
    /// asked for, returning the status message.
    fn confirm_popup(screen: &mut Nginx, db: &Db) -> String {
        let outcome = screen
            .handle_key(KeyEvent::from(KeyCode::Enter), db, &mut None)
            .unwrap();
        let KeyOutcome::SiteAction(action) = outcome else {
            panic!("confirming should request a site action, got {outcome:?}");
        };
        perform(screen, db, action).0
    }

    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    /// Moves the open setting popup's selection to `response`, by
    /// searching rather than counting keypresses — the option list is
    /// `BlockResponse::ALL`, so adding an option would otherwise silently
    /// move these tests onto a different one and keep passing.
    fn select_response(screen: &mut Nginx, db: &Db, response: BlockResponse) {
        let target = BlockResponse::ALL
            .iter()
            .position(|r| *r == response)
            .expect("response should be offered");
        let mut message = None;
        while screen.setting_popup.as_ref().unwrap().selected != target {
            let current = screen.setting_popup.as_ref().unwrap().selected;
            let key = if current < target {
                KeyCode::Down
            } else {
                KeyCode::Up
            };
            screen
                .handle_key(KeyEvent::from(key), db, &mut message)
                .unwrap();
        }
    }

    fn test_screen() -> Nginx {
        Nginx::new(WebServer::Nginx, PathBuf::from("tests/fixtures/nginx"))
    }

    #[test]
    fn refresh_loads_sites_and_selects_first() {
        let db = Db::open_in_memory().unwrap();
        db.upsert_site("example.com", "/etc/nginx/sites-enabled/example.com")
            .unwrap();

        let mut screen = test_screen();
        screen.refresh(&db).unwrap();

        assert_eq!(screen.sites.len(), 1);
        assert_eq!(screen.list_state.selected(), Some(0));
    }

    #[test]
    fn escape_backs_out_to_dashboard() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        let mut message = None;
        let outcome = screen
            .handle_key(KeyEvent::from(KeyCode::Esc), &db, &mut message)
            .unwrap();
        assert_eq!(outcome, KeyOutcome::Back);
    }

    #[test]
    fn render_with_no_sites_shows_a_hint_instead_of_an_empty_list() {
        let mut screen = test_screen();
        let backend = TestBackend::new(80, 12);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|frame| screen.render(frame, frame.area(), Theme::Dark))
            .unwrap();

        let content = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect::<String>();
        assert!(content.contains("scan-sites"), "content was:\n{content}");
    }

    #[test]
    fn render_with_sites_shows_server_name_and_config_path() {
        let db = Db::open_in_memory().unwrap();
        db.upsert_site("example.com", "/etc/nginx/sites-enabled/example.com")
            .unwrap();

        let mut screen = test_screen();
        screen.refresh(&db).unwrap();

        let backend = TestBackend::new(60, 12);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|frame| screen.render(frame, frame.area(), Theme::Dark))
            .unwrap();

        let content = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect::<String>();
        assert!(content.contains("example.com"), "content was:\n{content}");
    }

    #[test]
    fn r_opens_a_scan_confirmation_popup_defaulting_to_cancel() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Char('r')), &db, &mut message)
            .unwrap();

        let popup = screen.popup.as_ref().unwrap();
        assert_eq!(popup.selected, 0); // Cancel
    }

    #[test]
    fn r_opens_the_scan_popup_even_with_no_sites_yet() {
        // The empty-state placeholder must not swallow the popup: this is
        // exactly the bootstrap case the popup exists for.
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Char('r')), &db, &mut message)
            .unwrap();

        assert!(screen.popup.is_some());
    }

    #[test]
    fn confirming_cancel_does_not_scan() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Char('r')), &db, &mut message)
            .unwrap();
        let outcome = screen
            .handle_key(KeyEvent::from(KeyCode::Enter), &db, &mut message)
            .unwrap();

        assert_eq!(outcome, KeyOutcome::Consumed);
        assert!(screen.popup.is_none());
        assert!(db.list_sites().unwrap().is_empty());
    }

    #[test]
    fn confirming_scan_now_discovers_and_stores_sites() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Char('r')), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
            .unwrap(); // Cancel -> Scan now
        let message = confirm_popup(&mut screen, &db);

        assert!(screen.popup.is_none());
        assert!(!db.list_sites().unwrap().is_empty());
        assert!(message.contains("Discovered"), "message was: {message}");
    }

    /// A mistyped `--root` must say so, not report zero sites.
    ///
    /// It used to walk nothing and report "Discovered 0 site(s)", which
    /// reads exactly like a correct run against a server that has none —
    /// so the mistake looked like an answer. What has not changed, and is
    /// the other half of this test, is that the failure arrives as a
    /// message: propagating it would tear down the whole TUI on the way
    /// up through `App::run`.
    #[test]
    fn scanning_a_missing_root_reports_the_failure_rather_than_zero_sites() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = Nginx::new(
            WebServer::Nginx,
            PathBuf::from("/nonexistent/does-not-exist"),
        );
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Char('r')), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
            .unwrap();
        let message = confirm_popup(&mut screen, &db);

        assert!(
            message.contains("Site scan failed"),
            "message was: {message}"
        );
        assert!(
            !message.contains("Discovered 0"),
            "a bad root must not look like an empty server: {message}"
        );
        assert!(db.list_sites().unwrap().is_empty());
    }

    #[test]
    fn enter_on_a_site_opens_its_detail_view() {
        let db = Db::open_in_memory().unwrap();
        db.upsert_site("example.com", "/etc/nginx/sites-enabled/example.com")
            .unwrap();

        let mut screen = test_screen();
        screen.refresh(&db).unwrap();

        let mut message = None;
        let outcome = screen
            .handle_key(KeyEvent::from(KeyCode::Enter), &db, &mut message)
            .unwrap();

        assert_eq!(outcome, KeyOutcome::Consumed);
        assert!(screen.detail.is_some());
    }

    #[test]
    fn enter_with_no_sites_is_a_noop_not_a_crash() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        let mut message = None;

        let outcome = screen
            .handle_key(KeyEvent::from(KeyCode::Enter), &db, &mut message)
            .unwrap();

        assert_eq!(outcome, KeyOutcome::Consumed);
        assert!(screen.detail.is_none());
    }

    #[test]
    fn escape_inside_a_site_detail_closes_it_without_backing_out_to_the_dashboard() {
        let db = Db::open_in_memory().unwrap();
        db.upsert_site("example.com", "/etc/nginx/sites-enabled/example.com")
            .unwrap();

        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;
        screen
            .handle_key(KeyEvent::from(KeyCode::Enter), &db, &mut message)
            .unwrap();
        assert!(screen.detail.is_some());

        let outcome = screen
            .handle_key(KeyEvent::from(KeyCode::Esc), &db, &mut message)
            .unwrap();

        assert_eq!(outcome, KeyOutcome::Consumed);
        assert!(screen.detail.is_none());
    }

    /// Every change in a site's detail view says "apply (a/A) to write
    /// it", so the keys work there: `a` asks to apply that site, and the
    /// answer applies it, with the detail view still open behind.
    #[test]
    fn a_inside_a_site_detail_asks_to_apply_that_site() {
        let db = Db::open_in_memory().unwrap();
        db.upsert_site("example.com", "/etc/nginx/sites-enabled/example.com")
            .unwrap();
        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;
        let mut press = |screen: &mut Nginx, code| {
            screen
                .handle_key(KeyEvent::from(code), &db, &mut message)
                .unwrap()
        };

        press(&mut screen, KeyCode::Enter);
        assert_eq!(press(&mut screen, KeyCode::Char('a')), KeyOutcome::Consumed);
        assert!(
            screen
                .popup
                .as_ref()
                .is_some_and(|popup| matches!(popup.action, PopupAction::Apply(0))),
            "{:?}",
            screen.popup
        );

        press(&mut screen, KeyCode::Down);
        assert_eq!(
            press(&mut screen, KeyCode::Enter),
            KeyOutcome::SiteAction(SiteAction::Apply(0))
        );
        assert!(screen.detail.is_some(), "the detail view stays open");
    }

    #[test]
    fn a_opens_an_apply_confirmation_popup_defaulting_to_cancel() {
        let db = Db::open_in_memory().unwrap();
        db.upsert_site("example.com", "/etc/nginx/sites-enabled/example.com")
            .unwrap();

        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Char('a')), &db, &mut message)
            .unwrap();

        let popup = screen.popup.as_ref().unwrap();
        assert!(matches!(popup.action, PopupAction::Apply(0)));
        assert_eq!(popup.selected, 0); // Cancel
    }

    #[test]
    fn a_with_no_sites_is_a_noop_not_a_crash() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        let mut message = None;

        let outcome = screen
            .handle_key(KeyEvent::from(KeyCode::Char('a')), &db, &mut message)
            .unwrap();

        assert_eq!(outcome, KeyOutcome::Consumed);
        assert!(screen.popup.is_none());
    }

    #[test]
    fn confirming_apply_now_writes_the_rule_and_the_status_tag_updates() {
        use std::fs;

        let db = Db::open_in_memory().unwrap();
        blocked_bot(&db, "badbot", "BadBot-UA");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("example.com");
        fs::write(&path, "server {\n    server_name example.com;\n}\n").unwrap();
        db.upsert_site("example.com", path.to_str().unwrap())
            .unwrap();

        let mut screen = test_screen();
        refresh_with_statuses(&mut screen, &db);
        assert_eq!(screen.statuses, vec![SiteApplyStatus::Stale]);

        let mut message = None;
        screen
            .handle_key(KeyEvent::from(KeyCode::Char('a')), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
            .unwrap(); // Cancel -> Apply now
        let message = confirm_popup(&mut screen, &db);

        assert!(message.contains("Applied"), "message was: {message}");
        let written = fs::read_to_string(&path).unwrap();
        assert!(written.contains("BadBot-UA"), "written was:\n{written}");

        refresh_with_statuses(&mut screen, &db);
        assert_eq!(screen.statuses, vec![SiteApplyStatus::UpToDate]);
    }

    #[test]
    fn render_shows_a_not_found_status_tag_for_an_unreachable_config_path() {
        let db = Db::open_in_memory().unwrap();
        db.upsert_site("example.com", "/etc/nginx/sites-enabled/example.com")
            .unwrap();

        let mut screen = test_screen();
        refresh_with_statuses(&mut screen, &db);

        let backend = TestBackend::new(80, 12);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|frame| screen.render(frame, frame.area(), Theme::Dark))
            .unwrap();

        let content = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect::<String>();
        assert!(content.contains("NOT FOUND"), "content was:\n{content}");
    }

    /// A config NGINX rejects is put back before anything reloads it, and
    /// the screen says nothing was applied rather than that it was.
    #[test]
    fn an_apply_the_config_test_rejects_is_taken_back() {
        let db = Db::open_in_memory().unwrap();
        blocked_bot(&db, "badbot", "BadBot-UA");
        let dir = tempfile::tempdir().unwrap();
        // Its own conf.d, so nothing resolves to the host's /etc/nginx.
        std::fs::create_dir(dir.path().join("conf.d")).unwrap();
        let path = dir.path().join("a.conf");
        let original = "server {\n    server_name example.com;\n}\n";
        std::fs::write(&path, original).unwrap();
        db.upsert_site("example.com", path.to_str().unwrap())
            .unwrap();
        let mut screen = Nginx::new(WebServer::Nginx, dir.path().to_path_buf());
        screen.refresh(&db).unwrap();

        let plan = ApplyPlan {
            validate: Some(webserver::ServerCommands {
                test: vec!["false".to_string()],
                reload: vec!["true".to_string()],
            }),
            ..screen.plan_apply(&db, SiteAction::ApplyAll).unwrap()
        };
        let (message, changed) = screen.finish_apply(run_apply(plan));

        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert!(!changed, "there must be nothing left to reload");
        assert!(
            message.contains("Nothing applied"),
            "message was: {message}"
        );
        let alert = screen.alert.as_deref().unwrap_or_default();
        assert!(alert.contains("put back"), "alert was: {alert}");
    }

    #[test]
    fn apply_failure_opens_a_dismissible_alert() {
        // The site's config file was removed on disk since it was scanned
        // (a plain "no such file" NotFound, no permission error involved):
        // `apply_block_for_site` fails, and that failure must be visible
        // right here, not silently swallowed into the Dashboard-only
        // `message` field.
        let db = Db::open_in_memory().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gone.conf");
        db.upsert_site("example.com", path.to_str().unwrap())
            .unwrap();

        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Char('a')), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
            .unwrap();
        confirm_popup(&mut screen, &db);

        let alert = screen.alert.as_ref().unwrap();
        assert!(
            alert.contains("Failed to apply rules to example.com"),
            "alert was:\n{alert}"
        );
        assert!(
            !alert.contains("Try running as root"),
            "alert was:\n{alert}"
        );
    }

    #[test]
    fn apply_failure_from_a_permission_error_suggests_running_as_root() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        // Root bypasses file permission bits, so this check would never
        // actually fail to write and the test would be meaningless there.
        if unsafe { libc::geteuid() } == 0 {
            crate::say_err!("skipping: running as root, permission bits are unenforced");
            return;
        }

        let db = Db::open_in_memory().unwrap();
        blocked_bot(&db, "badbot", "BadBot-UA");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("readonly.conf");
        // A non-empty rule is expected (the bot above is globally blocked),
        // so `apply_block_for_site` will actually attempt a write here —
        // if the file already had nothing to change, it would return
        // `Ok(false)` without ever touching the filesystem, and the
        // permission error this test exists to trigger would never fire.
        fs::write(&path, "server {\n    server_name example.com;\n}\n").unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o444);
        fs::set_permissions(&path, perms).unwrap();
        db.upsert_site("example.com", path.to_str().unwrap())
            .unwrap();

        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Char('a')), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
            .unwrap();
        confirm_popup(&mut screen, &db);

        let alert = screen.alert.as_ref().unwrap();
        assert!(alert.contains("Try running as root"), "alert was:\n{alert}");
    }

    #[test]
    fn an_open_alert_swallows_other_keys_until_dismissed() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        screen.alert = Some("Failed to apply rules to example.com".to_string());
        let mut message = None;

        // An unrelated key neither dismisses the alert nor falls through
        // to normal list navigation.
        let outcome = screen
            .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
            .unwrap();
        assert_eq!(outcome, KeyOutcome::Consumed);
        assert!(screen.alert.is_some());

        let outcome = screen
            .handle_key(KeyEvent::from(KeyCode::Esc), &db, &mut message)
            .unwrap();
        assert_eq!(outcome, KeyOutcome::Consumed);
        assert!(screen.alert.is_none());
    }

    #[test]
    fn shift_a_opens_an_apply_all_confirmation_popup_defaulting_to_cancel() {
        let db = Db::open_in_memory().unwrap();
        db.upsert_site("example.com", "/etc/nginx/sites-enabled/example.com")
            .unwrap();
        db.upsert_site("localhost", "/etc/nginx/conf.d/server.conf")
            .unwrap();

        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Char('A')), &db, &mut message)
            .unwrap();

        let popup = screen.popup.as_ref().unwrap();
        assert!(matches!(popup.action, PopupAction::ApplyAll));
        assert_eq!(popup.selected, 0); // Cancel
    }

    #[test]
    fn shift_a_with_no_sites_is_a_noop_not_a_crash() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        let mut message = None;

        let outcome = screen
            .handle_key(KeyEvent::from(KeyCode::Char('A')), &db, &mut message)
            .unwrap();

        assert_eq!(outcome, KeyOutcome::Consumed);
        assert!(screen.popup.is_none());
    }

    #[test]
    fn confirming_apply_all_applies_every_site_and_updates_their_status_tags() {
        use std::fs;

        let db = Db::open_in_memory().unwrap();
        blocked_bot(&db, "badbot", "BadBot-UA");
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.example");
        let path_b = dir.path().join("b.example");
        fs::write(&path_a, "server {\n    server_name a.example;\n}\n").unwrap();
        fs::write(&path_b, "server {\n    server_name b.example;\n}\n").unwrap();
        db.upsert_site("a.example", path_a.to_str().unwrap())
            .unwrap();
        db.upsert_site("b.example", path_b.to_str().unwrap())
            .unwrap();

        let mut screen = test_screen();
        refresh_with_statuses(&mut screen, &db);
        assert_eq!(
            screen.statuses,
            vec![SiteApplyStatus::Stale, SiteApplyStatus::Stale]
        );

        let mut message = None;
        screen
            .handle_key(KeyEvent::from(KeyCode::Char('A')), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
            .unwrap(); // Cancel -> Apply now
        let message = confirm_popup(&mut screen, &db);

        assert!(
            message.contains("Applied blocking rules to 2"),
            "message was: {message}"
        );
        assert!(fs::read_to_string(&path_a).unwrap().contains("BadBot-UA"));
        assert!(fs::read_to_string(&path_b).unwrap().contains("BadBot-UA"));

        refresh_with_statuses(&mut screen, &db);
        assert_eq!(
            screen.statuses,
            vec![SiteApplyStatus::UpToDate, SiteApplyStatus::UpToDate]
        );
    }

    #[test]
    fn apply_all_reports_partial_failures_and_still_applies_the_rest() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } == 0 {
            crate::say_err!("skipping: running as root, permission bits are unenforced");
            return;
        }

        let db = Db::open_in_memory().unwrap();
        blocked_bot(&db, "badbot", "BadBot-UA");
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.example");
        let path_b = dir.path().join("b.example");
        fs::write(&path_a, "server {\n    server_name a.example;\n}\n").unwrap();
        fs::write(&path_b, "server {\n    server_name b.example;\n}\n").unwrap();
        let mut perms = fs::metadata(&path_b).unwrap().permissions();
        perms.set_mode(0o444);
        fs::set_permissions(&path_b, perms).unwrap();
        db.upsert_site("a.example", path_a.to_str().unwrap())
            .unwrap();
        db.upsert_site("b.example", path_b.to_str().unwrap())
            .unwrap();

        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Char('A')), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
            .unwrap();
        let message = confirm_popup(&mut screen, &db);

        // a.example still got applied even though b.example failed.
        assert!(fs::read_to_string(&path_a).unwrap().contains("BadBot-UA"));
        assert!(message.contains("1 failed"), "message was: {message}");
        let alert = screen.alert.as_ref().unwrap();
        assert!(alert.contains("b.example"), "alert was:\n{alert}");
        assert!(alert.contains("Try running as root"), "alert was:\n{alert}");
    }

    // ---- NGINX settings panel (Tab-focused, host-wide) ----

    #[test]
    fn tab_moves_focus_between_the_site_list_and_the_settings_panel() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        let mut message = None;

        assert_eq!(screen.focus, Focus::Sites);
        screen
            .handle_key(KeyEvent::from(KeyCode::Tab), &db, &mut message)
            .unwrap();
        assert_eq!(screen.focus, Focus::Settings);
        screen
            .handle_key(KeyEvent::from(KeyCode::Tab), &db, &mut message)
            .unwrap();
        assert_eq!(screen.focus, Focus::Sites);
    }

    #[test]
    fn changing_the_block_response_persists_it_and_reports_the_apply_step() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Tab), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Enter), &db, &mut message)
            .unwrap();
        select_response(&mut screen, &db, BlockResponse::Close);
        let outcome = screen
            .handle_key(KeyEvent::from(KeyCode::Enter), &db, &mut message)
            .unwrap();

        assert_eq!(outcome, KeyOutcome::Mutated);
        assert_eq!(db.get_block_response().unwrap(), BlockResponse::Close);
        let message = message.unwrap();
        assert!(message.contains("444"), "message was: {message}");
        assert!(message.contains("apply"), "message was: {message}");
    }

    /// The popup opens on the *current* value, so confirming straight away
    /// never silently rewrites the setting to the first option.
    #[test]
    fn the_setting_popup_preselects_the_current_value() {
        let db = Db::open_in_memory().unwrap();
        db.set_block_response(BlockResponse::Close).unwrap();
        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Tab), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Enter), &db, &mut message)
            .unwrap();
        assert_eq!(
            screen.setting_popup.as_ref().unwrap().selected,
            BlockResponse::ALL
                .iter()
                .position(|r| *r == BlockResponse::Close)
                .unwrap()
        );

        screen
            .handle_key(KeyEvent::from(KeyCode::Enter), &db, &mut message)
            .unwrap();
        assert_eq!(db.get_block_response().unwrap(), BlockResponse::Close);
        // Unchanged, so nothing worth telling the user about.
        assert!(message.is_none());
    }

    /// What an Apache host's screen draws, as one string.
    fn apache_screen_text(db: &Db) -> String {
        screen_text(WebServer::Apache, db)
    }

    /// What `server`'s host's screen draws, as one string.
    fn screen_text(server: WebServer, db: &Db) -> String {
        let mut screen = Nginx::new(server, PathBuf::from("tests/fixtures/nginx"));
        screen.refresh(db).unwrap();
        let mut terminal = Terminal::new(TestBackend::new(80, 12)).unwrap();
        terminal
            .draw(|frame| screen.render(frame, frame.area(), Theme::Dark))
            .unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect()
    }

    #[test]
    fn an_apache_host_shows_no_rate_limit_even_one_stored_earlier() {
        let db = Db::open_in_memory().unwrap();
        db.set_rate_limit_enabled(true).unwrap();
        let content = apache_screen_text(&db);
        assert!(
            content.contains("none on Apache"),
            "content was:\n{content}"
        );
        assert!(!content.contains("req/s"), "content was:\n{content}");
    }

    #[test]
    fn an_apache_host_says_why_instead_of_offering_a_rate_limit() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = Nginx::new(WebServer::Apache, PathBuf::from("tests/fixtures/nginx"));
        screen.refresh(&db).unwrap();
        let mut message = None;
        for key in [KeyCode::Tab, KeyCode::Down, KeyCode::Down, KeyCode::Enter] {
            screen
                .handle_key(KeyEvent::from(key), &db, &mut message)
                .unwrap();
        }
        assert!(screen.setting_popup.is_none(), "a rate limit was offered");
        let said = message.unwrap_or_default();
        assert!(said.contains("no rate limiting"), "said: {said}");
        assert!(!db.get_rate_limit_enabled().unwrap());
    }

    /// The row switches them for every site that has not chosen.
    #[test]
    fn the_exploit_rules_row_switches_them_for_the_host() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = Nginx::new(WebServer::Nginx, PathBuf::from("tests/fixtures/nginx"));
        screen.refresh(&db).unwrap();
        let mut message = None;
        let row = NginxSetting::ALL
            .iter()
            .position(|s| *s == NginxSetting::Exploits)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Tab), &db, &mut message)
            .unwrap();
        for _ in 0..row {
            screen
                .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
                .unwrap();
        }
        for key in [KeyCode::Enter, KeyCode::Down, KeyCode::Enter] {
            screen
                .handle_key(KeyEvent::from(key), &db, &mut message)
                .unwrap();
        }
        assert!(
            crate::exploits::host_enabled(&db).unwrap(),
            "said: {message:?}"
        );
    }

    #[test]
    fn an_apache_hosts_settings_are_called_apaches() {
        let content = apache_screen_text(&Db::open_in_memory().unwrap());
        assert!(
            content.contains("Apache settings"),
            "content was:\n{content}"
        );
    }

    #[test]
    fn a_traefik_host_shows_no_robots_txt_or_rate_limit_even_ones_stored_earlier() {
        let db = Db::open_in_memory().unwrap();
        db.set_rate_limit_enabled(true).unwrap();
        db.set_serve_robots_txt(true).unwrap();
        let content = screen_text(WebServer::Traefik, &db);
        assert!(
            // robots.txt, the rate limit, the exploit rules and ModSecurity.
            content.contains("Traefik settings") && content.matches("none on Traefik").count() == 4,
            "content was:\n{content}"
        );
        assert!(!content.contains("generated"), "content was:\n{content}");
    }

    #[test]
    fn a_traefik_host_says_why_instead_of_offering_a_robots_txt() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = Nginx::new(WebServer::Traefik, PathBuf::from("tests/fixtures/nginx"));
        screen.refresh(&db).unwrap();
        let mut message = None;
        for key in [KeyCode::Tab, KeyCode::Down, KeyCode::Enter] {
            screen
                .handle_key(KeyEvent::from(key), &db, &mut message)
                .unwrap();
        }
        assert!(screen.setting_popup.is_none(), "a robots.txt was offered");
        let said = message.unwrap_or_default();
        assert!(said.contains("serves no files"), "said: {said}");
        assert!(!db.get_serve_robots_txt().unwrap());
    }

    #[test]
    fn escape_closes_the_setting_popup_without_changing_anything() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Tab), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Enter), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Esc), &db, &mut message)
            .unwrap();

        assert!(screen.setting_popup.is_none());
        assert_eq!(db.get_block_response().unwrap(), BlockResponse::Forbidden);
    }

    /// Changing a host-wide NGINX setting must make every already-applied
    /// site read as STALE — that tag is the only signal that the config on
    /// disk no longer matches what the tool would write.
    #[test]
    fn changing_the_response_marks_an_applied_site_stale() {
        use std::fs;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.example");
        fs::write(&path, "server {\n    server_name a.example;\n}\n").unwrap();

        let db = Db::open_in_memory().unwrap();
        db.upsert_site("a.example", path.to_str().unwrap()).unwrap();
        db.block_user_agent("BadBot-UA").unwrap();

        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;

        // Apply with the default 403, then confirm it reads as up to date.
        screen
            .handle_key(KeyEvent::from(KeyCode::Char('a')), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
            .unwrap();
        confirm_popup(&mut screen, &db);
        refresh_with_statuses(&mut screen, &db);
        assert_eq!(screen.statuses[0], SiteApplyStatus::UpToDate);

        db.set_block_response(BlockResponse::Close).unwrap();
        refresh_with_statuses(&mut screen, &db);
        assert_eq!(screen.statuses[0], SiteApplyStatus::Stale);
    }

    #[test]
    fn render_shows_the_nginx_settings_panel_with_the_current_value() {
        let db = Db::open_in_memory().unwrap();
        db.set_block_response(BlockResponse::Close).unwrap();
        let mut screen = test_screen();
        screen.refresh(&db).unwrap();

        let backend = TestBackend::new(80, 12);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|frame| screen.render(frame, frame.area(), Theme::Dark))
            .unwrap();

        let content = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|c| c.symbol())
            .collect::<String>();
        assert!(
            content.contains("NGINX settings"),
            "content was:\n{content}"
        );
        assert!(
            content.contains("Block response"),
            "content was:\n{content}"
        );
        assert!(content.contains("444"), "content was:\n{content}");
    }

    // ---- popup key coverage ----
    //
    // These characterise the *existing* key handling rather than testing new
    // behaviour. Both popups on this screen accept Space as a synonym for
    // Enter and Up as navigation, and neither had a test for either — so a
    // refactor of `handle_key` could have silently dropped one and stayed
    // green. Written before that refactor, deliberately.

    #[test]
    fn up_navigates_within_the_scan_popup() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Char('r')), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
            .unwrap();
        assert_eq!(screen.popup.as_ref().unwrap().selected, 1);
        screen
            .handle_key(KeyEvent::from(KeyCode::Up), &db, &mut message)
            .unwrap();
        assert_eq!(screen.popup.as_ref().unwrap().selected, 0);
    }

    #[test]
    fn space_confirms_the_scan_popup_like_enter() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Char('r')), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Down), &db, &mut message)
            .unwrap();
        let outcome = screen
            .handle_key(KeyEvent::from(KeyCode::Char(' ')), &db, &mut message)
            .unwrap();

        assert!(
            screen.popup.is_none(),
            "Space should confirm, not be ignored"
        );
        let KeyOutcome::SiteAction(action) = outcome else {
            panic!("Space should request a scan, got {outcome:?}");
        };
        let message = perform(&mut screen, &db, action).0;
        assert!(message.contains("site(s)"), "message was: {message}");
    }

    #[test]
    fn up_navigates_within_the_nginx_setting_popup() {
        let db = Db::open_in_memory().unwrap();
        db.set_block_response(BlockResponse::Close).unwrap();
        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Tab), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Enter), &db, &mut message)
            .unwrap();
        let opened_on = screen.setting_popup.as_ref().unwrap().selected;
        assert!(
            opened_on > 0,
            "should open on the stored value, not the first"
        );
        screen
            .handle_key(KeyEvent::from(KeyCode::Up), &db, &mut message)
            .unwrap();
        assert_eq!(
            screen.setting_popup.as_ref().unwrap().selected,
            opened_on - 1
        );
    }

    #[test]
    fn space_confirms_the_nginx_setting_popup_like_enter() {
        let db = Db::open_in_memory().unwrap();
        let mut screen = test_screen();
        screen.refresh(&db).unwrap();
        let mut message = None;

        screen
            .handle_key(KeyEvent::from(KeyCode::Tab), &db, &mut message)
            .unwrap();
        screen
            .handle_key(KeyEvent::from(KeyCode::Char(' ')), &db, &mut message)
            .unwrap();
        assert!(screen.setting_popup.is_some(), "Space should open it");
        select_response(&mut screen, &db, BlockResponse::Close);
        screen
            .handle_key(KeyEvent::from(KeyCode::Char(' ')), &db, &mut message)
            .unwrap();

        assert!(screen.setting_popup.is_none());
        assert_eq!(db.get_block_response().unwrap(), BlockResponse::Close);
    }
}
