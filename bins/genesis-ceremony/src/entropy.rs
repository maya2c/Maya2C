//! Where ceremony key material comes from, and where it may be made (ADR-183).
//!
//! # Dice are mixed in, never substituted
//!
//! Every key this binary makes used to be one `getrandom` call. That is the
//! right source on a healthy machine and the wrong single point of trust for
//! keys that cannot be rotated: a VM restored from a snapshot replays its RNG
//! state, a cloned live image boots with the same seed file, and a patched
//! build can return whatever its author likes (Debian's OpenSSL, CVE-2008-0166,
//! made every key one of 32,767 for two years). `--dice-entropy` adds a second,
//! physical source the operator can see. The seed is
//! `BLAKE3-derive-key(MIX_CONTEXT, os ‖ role ‖ dice)`: the OS bytes are always
//! drawn and always hashed in, so a careless dice transcript cannot make a key
//! weaker than the OS alone, and a broken OS cannot make it weaker than the
//! dice alone.
//!
//! # Only a hash of the transcript leaves the machine
//!
//! The commitment sheet records `BLAKE3-derive-key(TRANSCRIPT_CONTEXT, dice)`,
//! under a context distinct from the mixing one, so the line proves dice were
//! used (and can be checked against the paper the rolls were written on) while
//! saying nothing about the seed. At the 100-roll floor a guess of the
//! transcript is a 2^258 search.
//!
//! # Not on a machine with a network interface up
//!
//! A root or council key is generated once and cannot be reissued, so the one
//! moment it exists unsealed is the moment to be off every network. Linux
//! exposes interface state in `/sys/class/net`, which is read here; any other
//! platform cannot be checked without `unsafe` platform calls, so it is refused
//! unless the operator says `--i-am-offline-confirmed`. Fail closed: a check
//! that cannot run is not a check that passed.

use std::error::Error;
use std::fs;
use std::io::BufRead as _;
use std::path::{Path, PathBuf};

use custom_l1_node::crypto::{hybrid, keys};
use zeroize::Zeroizing;

type Res<T> = Result<T, Box<dyn Error>>;

/// Least number of rolls `--dice-entropy` accepts.
///
/// A fair d6 roll carries log2(6) bits; 6^99 < 2^256 <= 6^100, so 100 rolls is
/// the smallest count that alone matches a 256-bit seed (pinned by
/// `a_hundred_rolls_is_the_least_that_reaches_256_bits`). Integer reasoning, no
/// float: this is the one number the dice path rests on.
pub const MIN_DICE_ROLLS: usize = 100;

/// Faces of the die the transcript is read for.
const DIE_FACES: u8 = 6;

/// BLAKE3 context for the key seed. Versioned: changing the encoding is a new
/// context, never a silent change under the old one.
const MIX_CONTEXT: &str = "maya2c genesis-ceremony 2026-12-06 dice-mix v1";

/// BLAKE3 context for the published transcript hash; distinct from
/// [`MIX_CONTEXT`] so the published value is never an input to a seed.
const TRANSCRIPT_CONTEXT: &str = "maya2c genesis-ceremony 2026-12-06 dice-transcript v1";

/// Where Linux lists network interfaces.
pub const SYS_CLASS_NET: &str = "/sys/class/net";

/// `IFF_UP` and `IFF_LOOPBACK` from `<linux/if.h>`.
const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;

/// Room reserved for an interactive transcript before the first read, so the
/// line buffer is not reallocated (and a partial copy left in freed memory)
/// while the operator types.
const TRANSCRIPT_RESERVE: usize = 4096;

/// A parsed dice transcript: one byte per roll, each `1..=6`. Zeroized on drop.
pub struct Dice {
    rolls: Zeroizing<Vec<u8>>,
}

/// Prints the roll count only. A derived `Debug` would print the rolls, and
/// the rolls are the secret (Standing Order 5): a stray `{:?}` or a test's
/// `unwrap_err` must not be how a transcript reaches a log.
impl std::fmt::Debug for Dice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dice")
            .field("rolls", &self.rolls.len())
            .finish_non_exhaustive()
    }
}

impl Dice {
    /// Reads rolls from `text`. Whitespace and commas are ignored so rolls can
    /// be typed in groups; anything else is refused rather than skipped, since
    /// a skipped character is a roll the operator thinks counted.
    pub fn parse(text: &str) -> Res<Self> {
        let mut rolls = Zeroizing::new(Vec::with_capacity(text.len()));
        for c in text.chars() {
            if c.is_whitespace() || c == ',' {
                continue;
            }
            match c.to_digit(10) {
                Some(d) if (1..=u32::from(DIE_FACES)).contains(&d) => {
                    // `d` is 1..=6, so the cast cannot truncate.
                    rolls.push(u8::try_from(d).unwrap_or(0));
                }
                _ => return Err("--dice-entropy: rolls are the digits 1 to 6 only".into()),
            }
        }
        if rolls.len() < MIN_DICE_ROLLS {
            return Err(format!(
                "--dice-entropy: {} rolls given, at least {MIN_DICE_ROLLS} are needed \
                 (100 fair d6 rolls carry 258 bits)",
                rolls.len()
            )
            .into());
        }
        // Every face turns up in 100 fair rolls except with probability
        // at most 6 * (5/6)^100 (union bound), about 1 in 14 million. A face
        // that never appears means the "rolls" were typed, not rolled.
        for face in 1..=DIE_FACES {
            if !rolls.contains(&face) {
                return Err(format!(
                    "--dice-entropy: no {face} in {} rolls; roll real dice and type what they show",
                    rolls.len()
                )
                .into());
            }
        }
        Ok(Self { rolls })
    }

    /// `-` reads the operator's typing until an empty line or end of input;
    /// anything else is a file path.
    pub fn read(source: &str) -> Res<Self> {
        if source == "-" {
            eprintln!(
                "Roll the dice and type each result (digits 1-6; spaces allowed).\n\
                 At least {MIN_DICE_ROLLS} rolls. Finish with an empty line."
            );
            let mut all = Zeroizing::new(String::with_capacity(TRANSCRIPT_RESERVE));
            let mut line = Zeroizing::new(String::with_capacity(TRANSCRIPT_RESERVE));
            let stdin = std::io::stdin();
            let mut handle = stdin.lock();
            loop {
                line.clear();
                if handle.read_line(&mut line)? == 0 || line.trim().is_empty() {
                    break;
                }
                all.push_str(&line);
            }
            Self::parse(&all)
        } else {
            let text = Zeroizing::new(fs::read_to_string(source)?);
            Self::parse(&text)
        }
    }

    /// The published hash of the transcript, lower-case hex.
    pub fn transcript_hash(&self) -> String {
        hex::encode(blake3::derive_key(TRANSCRIPT_CONTEXT, &self.rolls))
    }

    /// How many rolls the transcript holds.
    pub fn count(&self) -> usize {
        self.rolls.len()
    }
}

/// How the offline requirement was met, for the commitment sheet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offline {
    /// `/sys/class/net` listed no non-loopback interface up.
    NoInterfaceUp,
    /// The operator passed `--i-am-offline-confirmed`.
    OperatorConfirmed,
}

/// Key-generation options as parsed from the command line. Holds no secret:
/// the dice are read only by [`KeyGenOptions::prepare`], after every cheap
/// precondition of the command has passed.
#[derive(Clone, Debug)]
pub struct KeyGenOptions {
    pub dice: Option<String>,
    pub offline_confirmed: bool,
    /// The interface directory; a field only so tests can point it at a fake.
    pub net_dir: PathBuf,
    /// Tests only: stands in for the OS bytes, so a test can recompute the
    /// exact key a command path must have made from the dice. Never compiled
    /// into the binary.
    #[cfg(test)]
    pub fixed_os: Option<[u8; 32]>,
}

impl Default for KeyGenOptions {
    fn default() -> Self {
        Self {
            dice: None,
            offline_confirmed: false,
            net_dir: PathBuf::from(SYS_CLASS_NET),
            #[cfg(test)]
            fixed_os: None,
        }
    }
}

impl KeyGenOptions {
    /// Checks the machine is offline, reads the dice, then checks again. The
    /// first check comes first so no operator rolls 100 dice for a run that is
    /// about to be refused; the second because typing them takes minutes, and
    /// an interface that came up meanwhile would be up when the key is made.
    pub fn prepare(&self) -> Res<KeySource> {
        let offline = require_offline(self.offline_confirmed, &self.net_dir)?;
        let dice = self.dice.as_deref().map(Dice::read).transpose()?;
        if dice.is_some() {
            require_offline(self.offline_confirmed, &self.net_dir)?;
        }
        Ok(KeySource {
            dice,
            offline,
            #[cfg(test)]
            fixed_os: self.fixed_os,
        })
    }

    /// Refuses `--dice-entropy` on a command that makes no key. Ignoring it
    /// would let an operator believe rolls went into a key that never existed.
    pub fn refuse_dice(&self, command: &str) -> Res<()> {
        if self.dice.is_some() {
            return Err(format!("--dice-entropy: {command} generates no key").into());
        }
        Ok(())
    }
}

/// Seeds for every key one ceremony run makes.
pub struct KeySource {
    dice: Option<Dice>,
    offline: Offline,
    #[cfg(test)]
    fixed_os: Option<[u8; 32]>,
}

impl KeySource {
    /// A fresh 32-byte seed for the key named `role`. New OS bytes every call;
    /// the role separates keys of one run even if the OS repeated itself.
    pub fn seed(&self, role: &str) -> Res<Zeroizing<[u8; 32]>> {
        let mut os = Zeroizing::new([0u8; 32]);
        getrandom::fill(os.as_mut_slice())
            .map_err(|e| format!("OS entropy source unavailable: {e}"))?;
        #[cfg(test)]
        if let Some(fixed) = self.fixed_os {
            *os = fixed;
        }
        Ok(mix(&os, self.dice.as_ref(), role))
    }

    /// A root, treasury or contributed hybrid key.
    pub fn hybrid_key(&self, role: &str) -> Res<hybrid::HybridSigningKey> {
        let seed = self.seed(role)?;
        Ok(hybrid::signing_key_from_seed(&seed)?)
    }

    /// A security-council ML-DSA-65 key.
    pub fn council_key(&self, role: &str) -> Res<keys::SigningKey> {
        let seed = self.seed(role)?;
        Ok(keys::signing_key_from_seed(&seed)?)
    }

    /// Lines for the commitment sheet: what the keys were made from and where.
    pub fn sheet_lines(&self) -> String {
        let dice = self.dice.as_ref().map_or_else(
            || "none (OS randomness only)".to_string(),
            |d| {
                format!(
                    "{} rolls, transcript hash {}",
                    d.count(),
                    d.transcript_hash()
                )
            },
        );
        let offline = match self.offline {
            Offline::NoInterfaceUp => "checked: no network interface up",
            Offline::OperatorConfirmed => "confirmed by the operator (--i-am-offline-confirmed)",
        };
        format!("dice entropy   {dice}\noffline        {offline}\n")
    }
}

/// The seed: `BLAKE3-derive-key(MIX_CONTEXT, os ‖ len(role) ‖ role ‖ n ‖ dice)`.
/// Lengths are 8-byte little-endian so no two inputs share an encoding; `n` is
/// 0 without dice.
fn mix(os: &[u8; 32], dice: Option<&Dice>, role: &str) -> Zeroizing<[u8; 32]> {
    let rolls: &[u8] = dice.map_or(&[], |d| d.rolls.as_slice());
    let mut input = Zeroizing::new(Vec::with_capacity(32 + 8 + role.len() + 8 + rolls.len()));
    input.extend_from_slice(os);
    input.extend_from_slice(&(role.len() as u64).to_le_bytes());
    input.extend_from_slice(role.as_bytes());
    input.extend_from_slice(&(rolls.len() as u64).to_le_bytes());
    input.extend_from_slice(rolls);
    Zeroizing::new(blake3::derive_key(MIX_CONTEXT, &input))
}

/// Refuses unless the machine is offline or the operator says it is.
pub fn require_offline(confirmed: bool, net_dir: &Path) -> Res<Offline> {
    if confirmed {
        return Ok(Offline::OperatorConfirmed);
    }
    if !cfg!(target_os = "linux") {
        // `net_dir` is a Linux path; elsewhere there is nothing to read.
        let _ = net_dir;
        return Err(
            "key generation must run on an offline machine, and this platform's \
                    network interfaces cannot be checked. Disconnect every network \
                    (cable out, Wi-Fi and Bluetooth off) and pass --i-am-offline-confirmed."
                .into(),
        );
    }
    let up = interfaces_up(net_dir)?;
    if up.is_empty() {
        Ok(Offline::NoInterfaceUp)
    } else {
        Err(format!(
            "refusing to generate a key with a network interface up: {}.\n\
             Keys are made on an offline machine. Take each one down \
             (`sudo ip link set <name> down`, or unplug it) and run again; \
             --i-am-offline-confirmed overrides this check.",
            up.join(", ")
        )
        .into())
    }
}

/// Non-loopback interfaces under `net_dir` that are administratively up.
///
/// Admin-up rather than carrier-up: a Wi-Fi card that is up but not yet
/// associated is one scan away from a network. An interface whose flags
/// cannot be read is counted as up, so a check that could not run never
/// reads as a pass. Sorted, so the message does not depend on directory order.
pub fn interfaces_up(net_dir: &Path) -> Res<Vec<String>> {
    let entries = fs::read_dir(net_dir).map_err(|e| {
        format!(
            "cannot read {} to check the machine is offline: {e}; \
             pass --i-am-offline-confirmed if it is",
            net_dir.display()
        )
    })?;
    let mut up = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let flags = fs::read_to_string(entry.path().join("flags"))
            .ok()
            .and_then(|text| u32::from_str_radix(text.trim().trim_start_matches("0x"), 16).ok());
        match flags {
            Some(f) if f & IFF_LOOPBACK != 0 => {}
            Some(f) if f & IFF_UP == 0 => {}
            _ => up.push(name),
        }
    }
    up.sort();
    Ok(up)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use primitive_types::U256;

    /// 100 rolls cycling through every face.
    fn rolls(seed: u8) -> String {
        (0..MIN_DICE_ROLLS)
            .map(|i| char::from(b'1' + u8::try_from((i + usize::from(seed)) % 6).unwrap()))
            .collect()
    }

    fn dice(seed: u8) -> Dice {
        Dice::parse(&rolls(seed)).unwrap()
    }

    #[test]
    fn weak_keygen_entropy_dice_change_the_seed_when_os_randomness_repeats() {
        // A snapshot-restored machine hands out the same OS bytes twice.
        let os = [7u8; 32];
        let a = mix(&os, Some(&dice(0)), "root-0");
        let b = mix(&os, Some(&dice(1)), "root-0");
        let none = mix(&os, None, "root-0");
        assert_ne!(*a, *b, "different dice, same OS bytes, must differ");
        assert_ne!(*a, *none, "dice must be in the seed");
        assert_eq!(
            *a,
            *mix(&os, Some(&dice(0)), "root-0"),
            "deterministic in its inputs"
        );
    }

    #[test]
    fn weak_keygen_entropy_dice_never_replace_os_randomness() {
        let d = dice(3);
        assert_ne!(*mix(&[1; 32], Some(&d), "r"), *mix(&[2; 32], Some(&d), "r"));
    }

    #[test]
    fn weak_keygen_entropy_role_separates_keys_of_one_run() {
        let d = dice(0);
        assert_ne!(
            *mix(&[9; 32], Some(&d), "root-0"),
            *mix(&[9; 32], Some(&d), "root-1")
        );
        // Length-prefixed: "ab"+"c" and "a"+"bc" cannot meet.
        assert_ne!(*mix(&[9; 32], None, "ab"), *mix(&[9; 32], None, "a"));
    }

    #[test]
    fn a_hundred_rolls_is_the_least_that_reaches_256_bits() {
        let six = U256::from(DIE_FACES);
        // 6^99 fits in 256 bits, so it is below 2^256; 6^100 does not.
        let below = (1..MIN_DICE_ROLLS).try_fold(U256::one(), |acc, _| acc.checked_mul(six));
        assert!(below.is_some());
        assert!(below.unwrap().checked_mul(six).is_none());
    }

    #[test]
    fn weak_keygen_entropy_short_or_invalid_transcripts_are_refused() {
        let short = &rolls(0)[..MIN_DICE_ROLLS - 1];
        assert!(
            Dice::parse(short)
                .unwrap_err()
                .to_string()
                .contains("at least")
        );
        for bad in ['0', '7', 'a', '-'] {
            let text = format!("{}{bad}", rolls(0));
            assert!(Dice::parse(&text).is_err(), "{bad}");
        }
        // Typed, not rolled: one face only.
        assert!(
            Dice::parse(&"1".repeat(200))
                .unwrap_err()
                .to_string()
                .contains("no 2")
        );
        // Grouping is allowed.
        let grouped: String = rolls(0)
            .as_bytes()
            .chunks(5)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(" ,\n");
        assert_eq!(Dice::parse(&grouped).unwrap().count(), MIN_DICE_ROLLS);
    }

    #[test]
    fn weak_keygen_entropy_debug_never_prints_the_rolls() {
        let dice = Dice::parse(&rolls(0)).unwrap();
        let shown = format!("{dice:?}");
        assert_eq!(shown, format!("Dice {{ rolls: {MIN_DICE_ROLLS}, .. }}"));
        assert!(!shown.contains(&rolls(0)[..8]));
    }

    #[test]
    fn weak_keygen_entropy_only_a_hash_of_the_transcript_is_published() {
        let d = dice(0);
        let hash = d.transcript_hash();
        assert_eq!(hash.len(), 64);
        assert_eq!(hash, dice(0).transcript_hash());
        assert_ne!(hash, dice(1).transcript_hash());
        // The published hash is not the dice part of any seed.
        assert_ne!(
            hex::decode(&hash).unwrap(),
            mix(&[0; 32], Some(&d), "").to_vec()
        );
        let source = KeySource {
            dice: Some(d),
            offline: Offline::OperatorConfirmed,
            fixed_os: None,
        };
        let sheet = source.sheet_lines();
        assert!(sheet.contains(&hash), "{sheet}");
        assert!(!sheet.contains(&rolls(0)[..20]), "{sheet}");
    }

    #[test]
    fn two_keys_from_one_source_differ() {
        let source = KeySource {
            dice: Some(dice(0)),
            offline: Offline::OperatorConfirmed,
            fixed_os: None,
        };
        let a = source
            .council_key("council:a")
            .unwrap()
            .verifying_key()
            .to_bytes();
        let b = source
            .council_key("council:a")
            .unwrap()
            .verifying_key()
            .to_bytes();
        assert_ne!(a, b, "fresh OS bytes each call");
    }

    /// A fake `/sys/class/net`.
    fn net(name: &str, ifaces: &[(&str, Option<&str>)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ceremony-net-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for (iface, flags) in ifaces {
            let d = dir.join(iface);
            fs::create_dir_all(&d).unwrap();
            if let Some(f) = flags {
                fs::write(d.join("flags"), format!("{f}\n")).unwrap();
            }
        }
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn genesis_ceremony_integrity_an_interface_up_is_found() {
        let dir = net(
            "up",
            &[
                ("lo", Some("0x9")),
                ("eth0", Some("0x1003")),
                ("wlan0", Some("0x1002")),
            ],
        );
        assert_eq!(interfaces_up(&dir).unwrap(), vec!["eth0".to_string()]);
        let dir = net("down", &[("lo", Some("0x9")), ("eth0", Some("0x1002"))]);
        assert!(interfaces_up(&dir).unwrap().is_empty());
        // Unreadable flags count as up: fail closed.
        let dir = net(
            "unreadable",
            &[("lo", Some("0x9")), ("eth1", None), ("tun0", Some("junk"))],
        );
        assert_eq!(
            interfaces_up(&dir).unwrap(),
            vec!["eth1".to_string(), "tun0".to_string()]
        );
        assert!(interfaces_up(&dir.join("missing")).is_err());
    }

    #[test]
    fn genesis_ceremony_integrity_keygen_is_refused_online_unless_confirmed() {
        let dir = net("gate", &[("lo", Some("0x9")), ("eth0", Some("0x1003"))]);
        let err = require_offline(false, &dir).unwrap_err().to_string();
        assert!(err.contains("--i-am-offline-confirmed"), "{err}");
        assert_eq!(
            require_offline(true, &dir).unwrap(),
            Offline::OperatorConfirmed
        );
        if cfg!(target_os = "linux") {
            let dir = net("gate-off", &[("lo", Some("0x9"))]);
            assert_eq!(
                require_offline(false, &dir).unwrap(),
                Offline::NoInterfaceUp
            );
        }
    }

    #[test]
    fn genesis_ceremony_integrity_the_gate_runs_before_the_dice_are_read() {
        // The dice path does not exist: if the dice were read first, the
        // error would be about the file, not about the network.
        let opts = KeyGenOptions {
            dice: Some("/nonexistent/ceremony-dice.txt".to_string()),
            net_dir: net("order", &[("lo", Some("0x9")), ("eth0", Some("0x1003"))]),
            ..KeyGenOptions::default()
        };
        let err = opts.prepare().err().unwrap().to_string();
        assert!(err.contains("--i-am-offline-confirmed"), "{err}");
    }

    #[test]
    fn weak_keygen_entropy_dice_are_mixed_into_the_key_a_source_makes() {
        let path =
            std::env::temp_dir().join(format!("ceremony-dice-source-{}.txt", std::process::id()));
        fs::write(&path, rolls(0)).unwrap();
        let opts = |dice: Option<String>| KeyGenOptions {
            dice,
            offline_confirmed: true,
            fixed_os: Some([5; 32]),
            ..KeyGenOptions::default()
        };
        let with = opts(Some(path.display().to_string())).prepare().unwrap();
        let without = opts(None).prepare().unwrap();
        let expected = mix(&[5; 32], Some(&dice(0)), "council:a");
        assert_eq!(*with.seed("council:a").unwrap(), *expected);
        assert_ne!(*without.seed("council:a").unwrap(), *expected);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn weak_keygen_entropy_dice_on_a_command_without_keys_is_refused() {
        let opts = KeyGenOptions {
            dice: Some("-".to_string()),
            ..KeyGenOptions::default()
        };
        let err = opts.refuse_dice("council approve").unwrap_err().to_string();
        assert!(err.contains("generates no key"), "{err}");
        assert!(KeyGenOptions::default().refuse_dice("assemble").is_ok());
    }
}
