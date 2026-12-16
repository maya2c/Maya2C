//! Key and passphrase files only their owner can open (audit NEW-01).
//!
//! Unix: a new key file gets mode 0600 from its `OpenOptions`, and a
//! passphrase file group or others can read is refused (`sealed.rs`).
//! Windows: a new file inherits its folder's DACL, which on a shared or
//! careless folder lets other accounts read it. So [`restrict`] replaces the
//! DACL of a file just created with one full-control entry for the account
//! running this process, and [`check`] refuses a file whose DACL grants any
//! account but that one, SYSTEM and Administrators: the DACL allow list of
//! the Hub's key check (`apps/hub/src-tauri/src/key_acl.rs`).
//!
//! Unlike the Hub check, [`check`] does not read the owner (`O:`), and the
//! Unix mode check ignores `st_uid`. The owner is trusted: an owner can always
//! rewrite the DACL, so a file another local account owns can be re-opened to
//! that account later. That is deliberate, because `cargo xtask node setup`
//! leaves the operator as owner of files the SYSTEM boot task reads (ADR-049,
//! "Owner-only passphrase files"). Keep key folders writable by their
//! operator alone, so no other account can plant a file there.
//!
//! Windows work runs the system's own `whoami`, `icacls` and `powershell` by
//! full path under `%SystemRoot%`, as `l1-wallet`'s keystore does, rather than
//! adding a Windows security API dependency to a crate the node links.

use std::path::Path;

/// SYSTEM and the local Administrators group, as SIDs and as SDDL aliases.
const TRUSTED: [&str; 4] = ["S-1-5-18", "SY", "S-1-5-32-544", "BA"];

/// The SDDL alias `Get-Acl` prints in place of an account SID, for the
/// accounts a node or signer may run as. `whoami` prints the numeric SID, so
/// without this the process's own entry would count as another account.
/// `LA` is the built-in Administrator (RID 500), which is always a member of
/// Administrators, so trusting it for any `-500` account grants nothing new.
fn sddl_alias(sid: &str) -> Option<&'static str> {
    match sid {
        "S-1-5-18" => Some("SY"),
        "S-1-5-19" => Some("LS"),
        "S-1-5-20" => Some("NS"),
        s if s.starts_with("S-1-5-21-") && s.ends_with("-500") => Some("LA"),
        _ => None,
    }
}

/// The DACL part of an SDDL string: after `D:`, up to the next top-level
/// section tag (`O:`, `G:`, `S:`). `None` when there is no DACL part.
fn dacl(sddl: &str) -> Option<&str> {
    let bytes = sddl.as_bytes();
    let mut depth = 0u32;
    let mut start = None;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b':' if depth == 0 && i > 0 => match (start, bytes[i - 1]) {
                (None, b'D') => start = Some(i + 1),
                (Some(s), b'O' | b'G' | b'S') => return Some(&sddl[s..i - 1]),
                _ => {}
            },
            _ => {}
        }
    }
    start.map(|s| &sddl[s..])
}

/// The accounts other than `me`, SYSTEM and Administrators that an SDDL
/// string's DACL grants anything to. A missing or null DACL lets everyone
/// in, and is reported as `Everyone`. Deny entries and inherit-only entries
/// grant nothing on the file itself and are skipped; every other entry
/// counts whatever its rights, so an entry this parser cannot read fails
/// closed.
#[must_use]
pub fn others_granted(sddl: &str, me: &str) -> Vec<String> {
    let Some(dacl) = dacl(sddl) else {
        return vec!["Everyone (no DACL)".to_owned()];
    };
    let my_alias = sddl_alias(me);
    if dacl.starts_with("NO_ACCESS_CONTROL") {
        return vec!["Everyone (null DACL)".to_owned()];
    }
    dacl.split('(')
        .skip(1)
        .map(|ace| ace.split(')').next().unwrap_or(ace))
        .filter_map(|ace| {
            let fields: Vec<&str> = ace.split(';').collect();
            let (Some(kind), Some(flags), Some(sid)) =
                (fields.first(), fields.get(1), fields.get(5))
            else {
                return Some(format!("unreadable entry ({ace})"));
            };
            let denies = matches!(*kind, "D" | "OD" | "XD");
            let inherit_only = flags.as_bytes().chunks(2).any(|f| f == b"IO");
            let trusted = *sid == me || Some(*sid) == my_alias || TRUSTED.contains(sid);
            (!denies && !inherit_only && !trusted).then(|| (*sid).to_owned())
        })
        .collect()
}

/// Makes a file this process just created readable by this account only.
/// Called on the open, unshared handle's path before any secret is written.
///
/// # Errors
///
/// When the DACL cannot be replaced (Windows); never elsewhere.
pub fn restrict(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        sys::grant_owner_only(path, &sys::current_user_sid()?)
    }
    #[cfg(not(windows))]
    {
        let _ = path; // Unix: mode 0600 at creation; a umask only removes bits.
        Ok(())
    }
}

/// Creates `path` for writing, refusing to overwrite anything (a symlink
/// included), owner-only before its first byte: Unix mode 0600 at creation;
/// on Windows the handle is unshared until [`restrict`] has replaced the
/// inherited DACL. A file whose DACL could not be replaced is removed.
///
/// # Errors
///
/// The path exists or cannot be created, or (Windows) its DACL cannot be
/// replaced.
pub fn create_new(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    let file = options.open(path)?;
    if let Err(error) = restrict(path) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(file)
}

/// Refuses a file other accounts can open (Windows). Unix modes are checked on
/// the open handle by the caller.
///
/// # Errors
///
/// [`std::io::ErrorKind::PermissionDenied`] naming the other accounts, or the
/// error that stopped the DACL being read: it fails closed.
pub fn check(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let me = sys::current_user_sid()?;
        let others = others_granted(&sys::sddl(path)?, &me);
        if !others.is_empty() {
            // The fix names this process's SID: a node run as SYSTEM refuses the
            // operator's own grant, so "%USERNAME%" would be the wrong account.
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{} is open to accounts other than this one ({me}), SYSTEM and \
                     Administrators: {}; fix: icacls \"{}\" /inheritance:r /grant:r *{me}:F, \
                     then icacls /remove:g each listed account",
                    path.display(),
                    others.join(", "),
                    path.display()
                ),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(windows)]
mod sys {
    use std::io::{Error, ErrorKind, Result};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    fn system32() -> PathBuf {
        PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
            .join("System32")
    }

    fn checked(what: &str, output: &Output) -> Result<String> {
        let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if output.status.success() && !text.is_empty() {
            Ok(text)
        } else {
            Err(Error::other(format!(
                "{what} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )))
        }
    }

    /// This process's account SID (`S-1-5-21-...`), from `whoami /user`.
    pub(super) fn current_user_sid() -> Result<String> {
        let out = Command::new(system32().join("whoami.exe"))
            .args(["/user", "/fo", "csv", "/nh"])
            .output()?;
        checked("whoami", &out)?
            .split(',')
            .map(|f| f.trim().trim_matches('"').to_owned())
            .find(|f| f.starts_with("S-1-"))
            .ok_or_else(|| Error::other("whoami did not report this account's SID"))
    }

    /// The file's security descriptor in SDDL. The path travels in an
    /// environment variable, never in the command text, so no file name can
    /// change the command.
    pub(super) fn sddl(path: &Path) -> Result<String> {
        let out = Command::new(system32().join(r"WindowsPowerShell\v1.0\powershell.exe"))
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-Acl -LiteralPath $env:MAYA2C_ACL_PATH).Sddl",
            ])
            .env("MAYA2C_ACL_PATH", path)
            // A PowerShell 7 parent's module path makes 5.1 load 7's
            // Microsoft.PowerShell.Security, which fails, so Get-Acl is missing.
            .env_remove("PSModulePath")
            .output()?;
        checked("reading the file's access list", &out)
    }

    /// Replaces the inherited DACL with full control for `sid` alone.
    pub(super) fn grant_owner_only(path: &Path, sid: &str) -> Result<()> {
        let out = Command::new(system32().join("icacls.exe"))
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &format!("*{sid}:F")])
            .output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "could not make {} owner-only: {}",
                    path.display(),
                    String::from_utf8_lossy(&out.stdout).trim()
                ),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::others_granted;

    const ME: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn owner_system_and_administrators_only_is_private() {
        let sddl = format!("O:{ME}G:{ME}D:PAI(A;;FA;;;{ME})(A;;FA;;;SY)(A;;FA;;;BA)");
        assert!(others_granted(&sddl, ME).is_empty());
    }

    #[test]
    fn everyone_users_or_another_account_is_reported() {
        for other in ["WD", "BU", "AU", "S-1-5-21-1-2-3-1002"] {
            let sddl = format!("O:{ME}D:(A;;FA;;;{ME})(A;ID;FR;;;{other})");
            assert_eq!(others_granted(&sddl, ME), vec![other.to_owned()], "{other}");
        }
    }

    #[test]
    fn deny_and_inherit_only_entries_grant_nothing() {
        let sddl = format!("D:(D;;FA;;;WD)(A;OICIIO;FA;;;CO)(A;;FA;;;{ME})");
        assert!(others_granted(&sddl, ME).is_empty());
    }

    #[test]
    fn a_null_or_missing_dacl_is_open_to_everyone() {
        assert_eq!(others_granted("O:BAD:NO_ACCESS_CONTROL", ME).len(), 1);
        assert_eq!(others_granted(&format!("O:{ME}G:{ME}"), ME).len(), 1);
    }

    #[test]
    fn a_sacl_after_the_dacl_is_not_read_as_a_grant() {
        let sddl = format!("O:{ME}D:P(A;;FA;;;{ME})S:(ML;;NW;;;LW)");
        assert!(others_granted(&sddl, ME).is_empty());
    }

    /// `Get-Acl` prints the built-in Administrator, NetworkService and
    /// LocalService by alias while `whoami` prints their SIDs: the process's
    /// own entry must still count as its own.
    #[test]
    fn its_own_entry_under_an_sddl_alias_is_its_own() {
        for (me, alias) in [
            ("S-1-5-21-1-2-3-500", "LA"),
            ("S-1-5-20", "NS"),
            ("S-1-5-19", "LS"),
        ] {
            let sddl = format!("O:BAD:PAI(A;;FA;;;{alias})");
            assert!(others_granted(&sddl, me).is_empty(), "{me} as {alias}");
        }
        // The alias belongs to that account only.
        assert_eq!(
            others_granted("D:PAI(A;;FA;;;NS)", ME),
            vec!["NS".to_owned()]
        );
        assert_eq!(
            others_granted("D:PAI(A;;FA;;;LS)", "S-1-5-21-1-2-3-1500"),
            vec!["LS".to_owned()]
        );
    }

    /// A new file in a folder that grants Everyone read on what is created in
    /// it must not inherit that entry (audit NEW-01).
    #[cfg(windows)]
    #[test]
    fn create_new_in_a_folder_everyone_can_read_is_owner_only() {
        let shared = tempfile::tempdir().unwrap();
        let granted = std::process::Command::new("icacls")
            .arg(shared.path())
            .args(["/grant", "*S-1-1-0:(OI)(CI)R"])
            .status()
            .unwrap();
        assert!(granted.success());
        let path = shared.path().join("secret");
        drop(super::create_new(&path).unwrap());
        super::check(&path).unwrap();
        assert!(super::create_new(&path).is_err(), "overwrote a file");
    }

    /// Under a PowerShell 7 parent, `PSModulePath` lists 7's modules, and the
    /// 5.1 child that reads the DACL failed to load Get-Acl, so `check` refused
    /// every passphrase file (join-scripts, `install on windows-latest`). Re-runs
    /// the test above in a child whose module path holds a 7-only
    /// Microsoft.PowerShell.Security, with no process-wide env change.
    #[cfg(windows)]
    #[test]
    fn check_works_under_a_powershell_7_module_path() {
        let modules = tempfile::tempdir().unwrap();
        let module = modules.path().join("Microsoft.PowerShell.Security");
        std::fs::create_dir(&module).unwrap();
        std::fs::write(
            module.join("Microsoft.PowerShell.Security.psd1"),
            "@{ ModuleVersion = '7.0.0.0'; PowerShellVersion = '7.0'; \
             CmdletsToExport = @('Get-Acl') }",
        )
        .unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "owner_only::tests::create_new_in_a_folder_everyone_can_read_is_owner_only",
                "--test-threads=1",
            ])
            .env("PSModulePath", modules.path())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{stdout}"
        );
    }

    #[test]
    fn an_entry_it_cannot_read_fails_closed() {
        assert_eq!(others_granted("D:(A;;FA)", ME).len(), 1);
    }
}
