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

//! This machine's host name, for the headers of both surfaces — and where
//! on it the system programs this project runs are (see [`program`]).
//!
//! Read once and cached: a host does not rename itself while the TUI is
//! open, and its header redraws thirty times a second.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static NAME: OnceLock<Option<String>> = OnceLock::new();

/// The host name as the kernel has it, or `None` when it cannot be read
/// — which is not an error anyone needs to hear about.
pub fn name() -> Option<&'static str> {
    NAME.get_or_init(|| {
        ["/proc/sys/kernel/hostname", "/etc/hostname"]
            .iter()
            .find_map(|path| std::fs::read_to_string(path).ok())
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
    })
    .as_deref()
}

/// Pins the name before it is first read. For the screenshot generator,
/// which must not put the maintainer's machine in the README; a no-op
/// once a header has been drawn.
pub fn override_name(name: &str) {
    let _ = NAME.set(Some(name.to_string()));
}

/// Where administrator tools live that a minimal `PATH` leaves out.
///
/// An `/etc/cron.d` entry runs with `PATH=/usr/bin:/bin`, and `nft` and
/// `iptables` are in `/usr/sbin`. Run by bare name from there, the apply
/// under `batch --apply` failed with "No such file or directory" — closed,
/// so nothing was applied, but also nothing was protected, every night.
const SBIN_DIRS: [&str; 3] = ["/usr/sbin", "/sbin", "/usr/local/sbin"];

/// The path to run for the system program `name`: the first executable
/// `name` on `PATH`, then in [`SBIN_DIRS`], else — for anyone but root —
/// `name` itself, so the spawn fails with the error it always did.
///
/// `PATH` first, so a fake `nft` a test puts there, or an operator's own
/// wrapper, still wins — the fallback only ever adds places to look.
/// Directories someone other than root can write are skipped when this
/// process is root ([`replaceable_under_root`]), and root is not handed a
/// bare name either: a bare name would make the spawn search the inherited
/// `PATH` all over again, writable directories included — exactly what the
/// skip exists to prevent. Root gets a candidate already checked and found
/// not to be an executable instead, so the spawn still fails rather than
/// runs something; see [`program_in`].
pub fn program(name: &str) -> PathBuf {
    program_in(
        name,
        std::env::var_os("PATH").as_deref(),
        &SBIN_DIRS,
        process_euid(),
    )
}

/// [`program`], with the search path, the fallback directories and the
/// euid given, so the root cases can be tested by anyone.
fn program_in(name: &str, path: Option<&OsStr>, fallbacks: &[&str], euid: u32) -> PathBuf {
    let found = find_program(name, path, fallbacks, euid);
    if euid == 0 && !name.contains('/') && found.is_none() {
        // Root, and no safe directory has the program. The bare name is
        // kept only when every directory on the inherited `PATH` is one
        // root may run from: the spawn would search the same directories
        // find_program just searched and fail as it always did, with the
        // name in the error. A writable directory among them means the
        // search would reach further than the skip allows, so a candidate
        // find_program already checked — and found not to be an
        // executable — stands in instead.
        let all_safe = path
            .map(|p| std::env::split_paths(p).all(|dir| !replaceable_under_euid(&dir, euid)))
            .unwrap_or(true);
        if !all_safe {
            if let Some(dir) = fallbacks.first() {
                return Path::new(dir).join(name);
            }
        }
    }
    // Not found (or a name with a slash, which is a path already): the
    // bare name, so the spawn fails with the error it always did.
    found.unwrap_or_else(|| PathBuf::from(name))
}

/// The process's own effective uid.
fn process_euid() -> u32 {
    // SAFETY: no preconditions; reads the process's own credentials.
    unsafe { libc::geteuid() }
}

/// Whether the system program `name` is on this host: an executable
/// `name` on `PATH` or in [`SBIN_DIRS`], found the way [`program`] would
/// find it to run it.
pub fn is_installed(name: &str) -> bool {
    is_installed_in(name, std::env::var_os("PATH").as_deref(), &SBIN_DIRS)
}

/// [`is_installed`], with the search path given.
pub fn is_installed_in(name: &str, path: Option<&OsStr>, fallbacks: &[&str]) -> bool {
    find_program(name, path, fallbacks, process_euid()).is_some()
}

/// Where `name` is, on `PATH` or in [`SBIN_DIRS`], or `None` when it is
/// not installed.
pub fn which(name: &str) -> Option<PathBuf> {
    find_program(
        name,
        std::env::var_os("PATH").as_deref(),
        &SBIN_DIRS,
        process_euid(),
    )
}

/// `PATH` for a child that itself runs system programs by name — the
/// iptables script, whose every line is `iptables ...` — with whichever
/// of [`SBIN_DIRS`] it lacks appended.
///
/// As root the inherited directories are held to the same rule [`program`]
/// holds them to ([`replaceable_under_root`]): a child of root looking a
/// program up by name must not find one in a directory someone else can
/// write. Anyone else keeps their `PATH` whole, it being theirs to shape.
pub fn path_with_sbin() -> OsString {
    path_with_sbin_in(std::env::var_os("PATH").as_deref(), process_euid())
}

/// [`path_with_sbin`], with the path and the euid given, so the root cases
/// can be tested by anyone.
fn path_with_sbin_in(path: Option<&OsStr>, euid: u32) -> OsString {
    let kept: Vec<PathBuf> = path
        .map(|p| std::env::split_paths(p).collect::<Vec<PathBuf>>())
        .unwrap_or_default()
        .into_iter()
        .filter(|dir| !replaceable_under_euid(dir, euid))
        .collect();
    // `extend_path` reads a `Some` holding an empty path as one empty
    // directory — the current directory — which a child of root must never
    // search; nothing kept means nothing inherited.
    let kept = (!kept.is_empty()).then(|| std::env::join_paths(kept).unwrap_or_default());
    extend_path(kept.as_deref(), &SBIN_DIRS)
}

/// The first executable `name` on `path`, then in `fallbacks`: `None`
/// when there is none. A `name` with a slash in it is a path already,
/// not something to search for, and finds nothing here — the caller uses
/// it as given. The not-found case is `None`, not the bare name, so a
/// program found in a directory whose name joins to the bare name (an
/// empty `PATH` component) is not mistaken for absent.
fn find_program(
    name: &str,
    path: Option<&OsStr>,
    fallbacks: &[&str],
    euid: u32,
) -> Option<PathBuf> {
    if name.contains('/') {
        return None;
    }
    path.into_iter()
        .flat_map(std::env::split_paths)
        // Root runs what this finds. A directory on `PATH` that someone
        // else can write (`.`, a user's `~/bin` kept by `sudo -E`) is
        // theirs to put an `nft` in, so root does not look there.
        .filter(|dir| !replaceable_under_euid(dir, euid))
        .chain(fallbacks.iter().map(PathBuf::from))
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

/// Whether this process is root and `path`, or a directory on the way to
/// it, could be replaced by someone who is not: the question to ask of
/// anything root is about to run, or to believe, because the environment
/// said so. Never true for anyone but root, who is the only one with
/// something to lose by it.
///
/// What does not exist yet is judged by the directories that do. The
/// rule for each is [`crate::firewall::unsafe_directory`].
pub fn replaceable_under_root(path: &Path) -> bool {
    replaceable_under_euid(path, process_euid())
}

/// [`replaceable_under_root`], with the euid given, so the root cases can
/// be tested by anyone.
fn replaceable_under_euid(path: &Path, euid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    if euid != 0 {
        return false;
    }
    if !path.is_absolute() {
        return true;
    }
    if let Ok(meta) = std::fs::metadata(path) {
        if !meta.is_dir() && (meta.uid() != 0 || meta.mode() & 0o022 != 0) {
            return true;
        }
    }
    path.ancestors()
        .filter_map(|dir| std::fs::metadata(dir).ok().filter(|meta| meta.is_dir()))
        .any(|meta| {
            crate::firewall::unsafe_directory(meta.uid(), meta.gid(), meta.mode(), 0, 0).is_some()
        })
}

/// The path the environment variable `name` gives, for the settings that
/// exist so that a test can keep the real binary out of `/etc`:
/// `STOP_BOTS_HOST_CONF`, which decides what root runs to test and reload
/// the web server, and the directories its files are written to.
///
/// `sudo` clears the environment, so on a host these are unset. Where
/// they are not (`sudo -E`, `env_keep`, a wrapper script), root follows
/// one only to a place no one else could have prepared
/// ([`replaceable_under_root`]), and says so when it does not.
pub fn path_override(name: &str) -> Option<OsString> {
    let value = std::env::var_os(name).filter(|value| !value.is_empty())?;
    if replaceable_under_root(Path::new(&value)) {
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| {
            crate::say_err!(
                "warning: ignoring {name}={}: running as root, and that path could be \
                 replaced by another user",
                Path::new(&value).display()
            );
        });
        return None;
    }
    Some(value)
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

fn extend_path(path: Option<&OsStr>, extra: &[&str]) -> OsString {
    let mut dirs: Vec<PathBuf> = path
        .map(|p| std::env::split_paths(p).collect())
        .unwrap_or_default();
    for dir in extra {
        if !dirs.iter().any(|d| d == Path::new(dir)) {
            dirs.push(PathBuf::from(dir));
        }
    }
    // Only fails for a directory containing `:`, which none of these do
    // and which could not have come out of a `PATH` in the first place.
    std::env::join_paths(dirs).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An euid that is not root: no directory is filtered for anyone but
    /// root, which is what the pre-existing tests assume.
    const NOT_ROOT: u32 = 1000;

    fn executable(dir: &Path, name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// The cron case: `PATH` has no sbin, and `nft` is only there.
    #[test]
    fn a_program_missing_from_path_is_found_in_sbin() {
        let path_dir = tempfile::tempdir().unwrap();
        let sbin = tempfile::tempdir().unwrap();
        let nft = executable(sbin.path(), "nft");
        let sbin_dir = sbin.path().to_str().unwrap();

        let found = find_program(
            "nft",
            Some(path_dir.path().as_os_str()),
            &[sbin_dir],
            NOT_ROOT,
        );

        assert_eq!(found, Some(nft));
    }

    /// A fake on `PATH` — what the integration tests use — still wins.
    #[test]
    fn path_is_searched_before_the_fallbacks() {
        let path_dir = tempfile::tempdir().unwrap();
        let sbin = tempfile::tempdir().unwrap();
        let fake = executable(path_dir.path(), "nft");
        executable(sbin.path(), "nft");
        let sbin_dir = sbin.path().to_str().unwrap();

        let found = find_program(
            "nft",
            Some(path_dir.path().as_os_str()),
            &[sbin_dir],
            NOT_ROOT,
        );

        assert_eq!(found, Some(fake));
    }

    #[test]
    fn a_file_that_is_not_executable_is_not_a_program() {
        let sbin = tempfile::tempdir().unwrap();
        std::fs::write(sbin.path().join("nft"), "").unwrap();
        let sbin_dir = sbin.path().to_str().unwrap();

        assert_eq!(find_program("nft", None, &[sbin_dir], NOT_ROOT), None);
    }

    /// Installed means found and executable, on `PATH` or in a fallback.
    #[test]
    fn a_program_is_installed_only_where_it_can_be_run() {
        let path_dir = tempfile::tempdir().unwrap();
        executable(path_dir.path(), "nft");
        std::fs::write(path_dir.path().join("iptables-restore"), "").unwrap();
        let path = Some(path_dir.path().as_os_str());

        assert!(is_installed_in("nft", path, &[]));
        assert!(
            !is_installed_in("iptables-restore", path, &[]),
            "not executable"
        );
        assert!(!is_installed_in("no-such-tool", path, &[]));
    }

    /// Found nowhere: `None`. The bare name is the fallback
    /// [`program_in`] applies at the public boundary, not a sentinel
    /// `is_installed` and `which` compare against.
    #[test]
    fn a_program_found_nowhere_is_none() {
        let empty = tempfile::tempdir().unwrap();
        let dir = empty.path().to_str().unwrap();

        assert_eq!(
            find_program(
                "no-such-tool",
                Some(empty.path().as_os_str()),
                &[dir],
                NOT_ROOT
            ),
            None
        );
    }

    /// Root is not handed a bare name while a writable directory is on the
    /// PATH: the spawn would search it all over again. A candidate already
    /// checked and found not to be an executable stands in, so the spawn
    /// still fails instead of running what the directory holds. The
    /// directory is made world-writable so it is replaceable under root
    /// whoever runs the test.
    #[test]
    fn root_is_not_handed_a_bare_name_while_a_writable_directory_is_on_the_path() {
        use std::os::unix::fs::PermissionsExt;
        let writable = tempfile::tempdir().unwrap();
        std::fs::set_permissions(writable.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let fake = executable(writable.path(), "nft");
        let sbin = tempfile::tempdir().unwrap();
        let sbin_dir = sbin.path().to_str().unwrap();

        let found = program_in("nft", Some(writable.path().as_os_str()), &[sbin_dir], 0);

        assert_eq!(found, sbin.path().join("nft"));
        assert!(!found.exists(), "the standby must not run: {found:?}");
        assert_ne!(
            found, fake,
            "root would run what the writable directory holds"
        );
        assert_ne!(
            found,
            PathBuf::from("nft"),
            "a bare name would search the PATH again"
        );
    }

    /// Root keeps the bare name when every directory on the PATH is one it
    /// may run from: the spawn would search the same directories
    /// find_program searched and fail as it always did, with the name in
    /// the error. `/usr/bin` is root's own on any host this runs on.
    #[test]
    fn root_keeps_the_bare_name_when_the_whole_path_is_safe() {
        assert_eq!(
            program_in(
                "stop-bots-test-no-such-tool",
                Some(OsStr::new("/usr/bin")),
                &["/usr/sbin"],
                0
            ),
            PathBuf::from("stop-bots-test-no-such-tool")
        );
    }

    /// Anyone but root keeps the bare name when the program is nowhere:
    /// the PATH is theirs to shape, and the spawn fails with the name in
    /// the error, as it always did.
    #[test]
    fn a_user_is_still_handed_the_bare_name() {
        let empty = tempfile::tempdir().unwrap();
        let dir = empty.path().to_str().unwrap();

        assert_eq!(
            program_in(
                "no-such-tool",
                Some(empty.path().as_os_str()),
                &[dir],
                NOT_ROOT
            ),
            PathBuf::from("no-such-tool")
        );
    }

    #[test]
    fn the_extended_path_keeps_its_order_and_adds_only_what_is_missing() {
        let extended = extend_path(Some(OsStr::new("/usr/bin:/usr/sbin:/bin")), &SBIN_DIRS);

        assert_eq!(
            extended,
            OsString::from("/usr/bin:/usr/sbin:/bin:/sbin:/usr/local/sbin")
        );
    }

    /// A child of root gets no directory someone else can write, even when
    /// the inherited PATH has one; anyone else keeps theirs whole. The
    /// directory is made world-writable so it is replaceable under root
    /// whoever runs the test.
    #[test]
    fn the_child_path_drops_writable_directories_only_for_root() {
        use std::os::unix::fs::PermissionsExt;
        let writable = tempfile::tempdir().unwrap();
        std::fs::set_permissions(writable.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let path = Some(writable.path().as_os_str());
        let dir = writable.path().to_str().unwrap();

        let for_root = path_with_sbin_in(path, 0).to_string_lossy().into_owned();
        assert!(
            !for_root.contains(dir),
            "root's child would search {dir}: {for_root}"
        );
        assert!(
            for_root.contains("/usr/sbin"),
            "the sbin dirs are still appended: {for_root}"
        );

        let for_user = path_with_sbin_in(path, NOT_ROOT)
            .to_string_lossy()
            .into_owned();
        assert!(
            for_user.contains(dir),
            "a user's PATH is kept whole: {for_user}"
        );
    }
}
