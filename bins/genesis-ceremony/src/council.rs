//! The security council's keys and approvals (ADR-050): 2-of-3 by default,
//! each member's key made and kept on that member's own device.
//!
//! ```text
//! genesis-ceremony council key      --label pc --passphrase-file F [--out-dir D]
//!                                   [--dice-entropy -] [--i-am-offline-confirmed]
//! genesis-ceremony council approve  --key pc.council.sealed --passphrase-file F
//!                                   --council D --genesis G --nonce N --expires-at H
//!                                   (--pause MODULE --blocks N | --resume MODULE
//!                                    | --rotate NEW_DIR --threshold T --activation H
//!                                      [--confirm] ACCEPTANCE...)
//! genesis-ceremony council accept   (see `council_rotate`)
//! genesis-ceremony council combine  --council D --genesis G APPROVAL...
//! ```
//!
//! `--council D` is the council in force: after a rotation takes over, it is
//! the rotation's `NEW_DIR`, because member indices are the new set's, and
//! every approval signs the digest of that set.
//!
//! `--expires-at H` is the last height the action may land at, and every
//! approval signs it (owner decision 2026-11-30 #7, CNL-8): the chain refuses
//! the action after `H`, and also while `H` is more than
//! `MAX_COUNCIL_ACTION_TTL_BLOCKS` (one day of blocks) ahead, so name a height
//! within a day of when the quorum will submit it. Every member must sign the
//! same `H`, or `combine` refuses the approvals as different actions.
//!
//! `approve` prints what it is about to sign before it signs. For a rotation
//! that summary lists each new member's label and key commitment, the same
//! prefix the commitment sheet prints, and nothing is signed until the member
//! has compared it and re-run with `--confirm` (review of PR #544,
//! 2026-11-30).
//!
//! `key` writes the secret only sealed (ADR-049: Argon2id + ChaCha20-Poly1305)
//! and the public half as hex. `assemble --council D` puts the public halves in
//! the genesis. `approve` signs one action on one device; `combine` checks the
//! approvals against the council and prints the action for a transaction.
//! Nothing here ever holds two members' secrets at once.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use custom_l1_node::core::ChainTag;
use custom_l1_node::core::codec::ByteReader;
use custom_l1_node::core::council_payload::{
    COUNCIL_DOMAIN, CouncilAction, CouncilKind, council_digest,
};
use custom_l1_node::crypto::keys::{
    PUBLIC_KEY_LEN, SECRET_KEY_LEN, SIGNATURE_LENGTH, SigningKey, VerifyingKey,
};
use custom_l1_node::genesis::{CouncilGenesis, GenesisConfig};
use custom_l1_node::state::invariant_guard::Module;
use maya_signer::sealed;

use crate::council_rotate as rotate;

/// The sealed file's `kind`, so a council key cannot be opened as a validator
/// key or the other way round.
const SEALED_KIND: &str = "council-ml-dsa-65";
const PUBLIC_SUFFIX: &str = ".council.public";
const SEALED_SUFFIX: &str = ".council.sealed";
const APPROVAL_HEADER: &str = "maya2c-council-approval v1";

pub(crate) type Res<T> = Result<T, Box<dyn Error>>;

/// One member as the coordinator sees it: a label and a public key.
pub struct Member {
    pub label: String,
    pub key: [u8; PUBLIC_KEY_LEN],
}

/// The genesis council and its members, in member order.
pub type Council = (CouncilGenesis, Vec<Member>);

/// `genesis-ceremony council ...`.
pub fn run(argv: &[String]) -> Res<()> {
    let (sub, rest) = argv
        .split_first()
        .ok_or("council: key, approve, accept or combine")?;
    let flags = Flags::parse(rest)?;
    match sub.as_str() {
        "key" => make_key(&flags),
        "approve" => {
            flags.keygen.refuse_dice("council approve")?;
            approve(&flags)
        }
        // An acceptance signs with a key that already exists, so dice here
        // would be ignored entropy; refuse it as approve and combine do.
        "accept" => {
            flags.keygen.refuse_dice("council accept")?;
            accept(&flags)
        }
        "combine" => {
            flags.keygen.refuse_dice("council combine")?;
            combine(&flags)
        }
        other => Err(format!("council {other}: expected key, approve, accept or combine").into()),
    }
}

#[derive(Default)]
struct Flags {
    label: String,
    out_dir: Option<PathBuf>,
    out: Option<PathBuf>,
    key: Option<PathBuf>,
    passphrase_file: Option<PathBuf>,
    council: Option<PathBuf>,
    nonce: Option<u64>,
    expires_at: Option<u64>,
    pause: Option<String>,
    blocks: Option<u64>,
    resume: Option<String>,
    rotate: Option<PathBuf>,
    threshold: Option<u8>,
    activation: Option<u64>,
    genesis: Option<PathBuf>,
    confirm: bool,
    files: Vec<PathBuf>,
    /// `key` only: `--dice-entropy`, `--i-am-offline-confirmed` (ADR-183).
    keygen: super::entropy::KeyGenOptions,
}

impl Flags {
    fn parse(argv: &[String]) -> Res<Self> {
        let mut f = Self::default();
        let mut it = argv.iter();
        while let Some(flag) = it.next() {
            let mut value = || -> Res<String> {
                it.next()
                    .cloned()
                    .ok_or_else(|| format!("{flag} requires a value").into())
            };
            match flag.as_str() {
                "--label" => f.label = value()?,
                "--out-dir" => f.out_dir = Some(value()?.into()),
                "--out" => f.out = Some(value()?.into()),
                "--key" => f.key = Some(value()?.into()),
                "--passphrase-file" => f.passphrase_file = Some(value()?.into()),
                "--council" => f.council = Some(value()?.into()),
                "--nonce" => f.nonce = Some(value()?.parse()?),
                "--expires-at" => f.expires_at = Some(value()?.parse()?),
                "--pause" => f.pause = Some(value()?),
                "--blocks" => f.blocks = Some(value()?.parse()?),
                "--resume" => f.resume = Some(value()?),
                "--rotate" => f.rotate = Some(value()?.into()),
                "--threshold" => f.threshold = Some(value()?.parse()?),
                "--activation" => f.activation = Some(value()?.parse()?),
                "--genesis" => f.genesis = Some(value()?.into()),
                "--confirm" => f.confirm = true,
                "--dice-entropy" => f.keygen.dice = Some(value()?),
                "--i-am-offline-confirmed" => f.keygen.offline_confirmed = true,
                other if other.starts_with("--") => {
                    return Err(format!("unknown flag {other}").into());
                }
                file => f.files.push(file.into()),
            }
        }
        Ok(f)
    }

    fn passphrase(&self) -> Res<zeroize::Zeroizing<Vec<u8>>> {
        // A file, never an argument: argv is readable by every process on the
        // machine and lands in shell history (ADR-049).
        let path = self
            .passphrase_file
            .as_ref()
            .ok_or("--passphrase-file is required")?;
        Ok(sealed::read_passphrase_file(path)?)
    }

    /// The chain an approval is for (ADR-036 tag): every approval names it,
    /// so a council key shared by two chains cannot carry one's approvals to
    /// the other.
    fn chain(&self) -> Res<ChainTag> {
        let path = self
            .genesis
            .as_ref()
            .ok_or("--genesis <genesis.json> is required: approvals name their chain")?;
        let config = GenesisConfig::from_json(&fs::read_to_string(path)?)?;
        Ok(ChainTag::from_genesis(config.genesis_block()?.header.id()))
    }

    fn council_dir(&self) -> Res<&Path> {
        Ok(self
            .council
            .as_deref()
            .ok_or("--council <DIR> is required")?)
    }
}

fn make_key(f: &Flags) -> Res<()> {
    super::check_label(&f.label)?;
    let dir = f.out_dir.clone().unwrap_or_else(|| PathBuf::from("."));
    let sealed_path = dir.join(format!("{}{SEALED_SUFFIX}", f.label));
    let public_path = dir.join(format!("{}{PUBLIC_SUFFIX}", f.label));
    if sealed_path.exists() || public_path.exists() {
        return Err(format!(
            "{} already has a council key for {}",
            dir.display(),
            f.label
        )
        .into());
    }
    let passphrase = f.passphrase()?;
    // ADR-183: a council key is made offline, with the dice if given, and
    // before its directory exists.
    let source = f.keygen.prepare()?;
    fs::create_dir_all(&dir)?;

    let key = source.council_key(&format!("council:{}", f.label))?;
    let public = key.verifying_key().to_bytes();
    let text = sealed::seal(key.to_bytes().as_slice(), &public, SEALED_KIND, &passphrase)?;
    super::write_secret(&sealed_path, text.as_bytes())?;
    fs::write(&public_path, hex::encode(public))?;

    println!(
        "Council key written\n\
         ===================\n\
         \n\
         label        {}\n\
         commitment   {}\n\
         {}\
         \n\
         Send ONLY {} to the coordinator.\n\
         {} is sealed with your passphrase. Keep it, and a copy of the\n\
         passphrase, on this device and nowhere else.\n",
        f.label,
        commitment(&public),
        source.sheet_lines(),
        public_path.display(),
        sealed_path.display(),
    );
    Ok(())
}

/// First 32 hex characters of the BLAKE3 digest: short enough to read aloud.
fn commitment(public: &[u8]) -> String {
    blake3::hash(public).to_hex()[..32].to_string()
}

/// Every `*.council.public` in `dir`, sorted by label: the member order, so
/// member indices depend on the labels, not on the filesystem.
///
/// # Refuses a sealed key
///
/// A coordinator's directory with a member's sealed secret in it means that
/// secret left its device. Sealed is not safe: it is one weak passphrase away.
pub fn load(dir: &Path) -> Res<Vec<Member>> {
    load_members(dir, true)
}

/// As [`load`], but a member signing on their own device may keep their own
/// sealed key beside the public files.
fn load_members(dir: &Path, refuse_sealed: bool) -> Res<Vec<Member>> {
    let mut members = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if refuse_sealed && name.ends_with(SEALED_SUFFIX) {
            return Err(format!(
                "{} contains {name}: a council member's secret left its device. \
                 Make that member a new key on their own device.",
                dir.display()
            )
            .into());
        }
        let Some(label) = name.strip_suffix(PUBLIC_SUFFIX) else {
            continue;
        };
        super::check_label(label)?;
        let bytes = hex::decode(fs::read_to_string(&path)?.trim())
            .map_err(|e| format!("{}: not hex: {e}", path.display()))?;
        let key: [u8; PUBLIC_KEY_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| format!("{}: not an ML-DSA-65 public key", path.display()))?;
        VerifyingKey::from_bytes(&key)
            .map_err(|e| format!("{}: not an ML-DSA-65 public key: {e}", path.display()))?;
        members.push(Member {
            label: label.to_string(),
            key,
        });
    }
    members.sort_by(|a, b| a.label.cmp(&b.label));
    for pair in members.windows(2) {
        if pair[0].key == pair[1].key {
            return Err(format!("{} and {} are the same key", pair[0].label, pair[1].label).into());
        }
    }
    if members.is_empty() {
        return Err(format!("no *{PUBLIC_SUFFIX} files in {}", dir.display()).into());
    }
    Ok(members)
}

/// The genesis council from `dir`. A zero-length pause, a threshold that is
/// not a strict majority and a term outside the compiled bounds (hook X16)
/// are all refused before a genesis is written.
pub fn genesis(
    dir: &Path,
    threshold: u8,
    max_pause_blocks: u64,
    expires_at_height: u64,
) -> Res<Council> {
    if max_pause_blocks == 0 {
        return Err("--council-max-pause-blocks must be non-zero".into());
    }
    let members = load(dir)?;
    let council = CouncilGenesis {
        members: members.iter().map(|m| hex::encode(m.key)).collect(),
        threshold,
        max_pause_blocks,
        expires_at_height,
    };
    council.record()?;
    Ok((council, members))
}

/// The commitment sheet's council section.
pub fn sheet_section(council: &CouncilGenesis, members: &[Member]) -> String {
    let lines: Vec<String> = members
        .iter()
        .enumerate()
        .map(|(i, m)| format!("  member {i}  {:<16} {}", m.label, commitment(&m.key)))
        .collect();
    format!(
        "\nSecurity council: {} of {}, a pause lasts at most {} blocks\n{}\n",
        council.threshold,
        members.len(),
        council.max_pause_blocks,
        lines.join("\n")
    )
}

/// The tag of a module the council may pause or resume. Governance is
/// refused here as the chain refuses it (CNL-2): it holds the vote that
/// answers the council, so an approval for it could only fail on chain.
fn module(name: &str) -> Res<u8> {
    let tag = (0..=u8::MAX)
        .find(|t| Module::from_tag(*t).is_some_and(|m| format!("{m:?}").eq_ignore_ascii_case(name)))
        .ok_or_else(|| format!("unknown module {name}"))?;
    if Module::from_tag(tag) == Some(Module::Governance) {
        return Err("the council cannot pause or resume governance (CNL-2)".into());
    }
    Ok(tag)
}

/// What `approve` is about to sign, in words a member can check: the module
/// by name, and for a rotation each new member's label and key commitment.
fn summary(action: &CouncilAction, new_members: &[Member]) -> String {
    let (kind, nonce, expires_at) = (&action.kind, action.nonce, action.expires_at);
    let name = |tag: u8| {
        Module::from_tag(tag).map_or_else(|| format!("module {tag}"), |m| format!("{m:?}"))
    };
    let what = match kind {
        CouncilKind::Pause { module, blocks } => {
            format!("pause {} for {blocks} blocks", name(*module))
        }
        CouncilKind::Resume { module } => format!("resume {}", name(*module)),
        CouncilKind::SunsetSuites {
            announced_at,
            sunsets,
        } => format!(
            "retire {} suite(s) announced at height {announced_at}: {}",
            sunsets.len(),
            sunsets
                .iter()
                .map(|s| format!("0x{:02x} at {}", s.suite, s.sunset_height))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        CouncilKind::Rotate { rotation, .. } => {
            let lines: Vec<String> = new_members
                .iter()
                .enumerate()
                .map(|(i, m)| format!("  new member {i}  {:<16} {}", m.label, commitment(&m.key)))
                .collect();
            format!(
                "hand the council to {} of {} from height {}:\n{}",
                rotation.threshold,
                rotation.members.len(),
                rotation.activation,
                lines.join("\n")
            )
        }
    };
    format!("council action, nonce {nonce}, valid until height {expires_at}: {what}")
}

fn requested_kind(f: &Flags, chain: &ChainTag) -> Res<CouncilKind> {
    if let Some(dir) = &f.rotate {
        if f.pause.is_some() || f.resume.is_some() || f.blocks.is_some() {
            return Err(
                "--rotate is an action of its own: no --pause, --resume or --blocks".into(),
            );
        }
        let (rotation, _) =
            rotate::requested(load_members(dir, false)?, f.threshold, f.activation)?;
        let acceptances = rotate::acceptances_from(&rotation, chain, &f.files)?;
        return Ok(CouncilKind::Rotate {
            rotation,
            acceptances,
        });
    }
    match (&f.pause, &f.resume) {
        (Some(m), None) => Ok(CouncilKind::Pause {
            module: module(m)?,
            blocks: f.blocks.ok_or("--pause needs --blocks")?,
        }),
        (None, Some(m)) if f.blocks.is_none() => Ok(CouncilKind::Resume { module: module(m)? }),
        _ => Err("exactly one of --pause MODULE --blocks N or --resume MODULE".into()),
    }
}

/// The member's own key, unsealed on this device, and its public half.
fn open_key(f: &Flags) -> Res<(SigningKey, Vec<u8>)> {
    let key_path = f.key.as_ref().ok_or("--key is required")?;
    let (secret, public) = sealed::open(
        &fs::read_to_string(key_path)?,
        SEALED_KIND,
        &f.passphrase()?,
    )?;
    let secret: &[u8; SECRET_KEY_LEN] = secret
        .as_slice()
        .try_into()
        .map_err(|_| "sealed key: length")?;
    let key = SigningKey::from_bytes(secret)?;
    if key.verifying_key().to_bytes().as_slice() != public.as_slice() {
        return Err("sealed key: the public key does not match the secret".into());
    }
    Ok((key, public))
}

/// A new member accepts its seat in a rotation: proof the key has a holder.
fn accept(f: &Flags) -> Res<()> {
    let dir = f
        .rotate
        .as_ref()
        .ok_or("--rotate <NEW_DIR> is required: the new council")?;
    let (rotation, members) =
        rotate::requested(load_members(dir, false)?, f.threshold, f.activation)?;
    let (key, public) = open_key(f)?;
    let index = members
        .iter()
        .position(|m| m.key.as_slice() == public.as_slice())
        .ok_or("this key is not a member of that new council")?;
    let message = rotation.acceptance_message(&f.chain()?);
    let out = f
        .out
        .clone()
        .unwrap_or_else(|| format!("{}.acceptance", members[index].label).into());
    fs::write(
        &out,
        rotate::acceptance_text(index, &message, &key.sign(&message)?),
    )?;
    println!(
        "seat {index} ({}) of {} accepted, {} needed, from height {}: {}",
        members[index].label,
        members.len(),
        rotation.threshold,
        rotation.activation,
        out.display()
    );
    Ok(())
}

fn approve(f: &Flags) -> Res<()> {
    let members = load_members(f.council_dir()?, false)?;
    let (key, public) = open_key(f)?;
    let chain = f.chain()?;
    let index = members
        .iter()
        .position(|m| m.key.as_slice() == public.as_slice())
        .ok_or("this key is not a member of that council")?;
    let action = CouncilAction {
        kind: requested_kind(f, &chain)?,
        nonce: f
            .nonce
            .ok_or("--nonce is required: the council's current nonce")?,
        expires_at: f
            .expires_at
            .ok_or("--expires-at is required: the last height the action may land at")?,
        approvals: Vec::new(),
    };
    let new_members = match &f.rotate {
        Some(dir) => load_members(dir, false)?,
        None => Vec::new(),
    };
    // Shown before any signature exists: the member compares it with the
    // commitment sheet, not with what a coordinator says the files hold.
    println!("{}", summary(&action, &new_members));
    if matches!(action.kind, CouncilKind::Rotate { .. }) && !f.confirm {
        return Err(
            "nothing signed: compare every new member's commitment above with the sheet, then re-run with --confirm"
                .into(),
        );
    }
    let keys: Vec<_> = members.iter().map(|m| m.key).collect();
    let message = action.signing_message(&chain, &keys);
    let text = format!(
        "{APPROVAL_HEADER}\nmember {index}\naction {}\nsignature {}\n",
        hex::encode(&message),
        hex::encode(key.sign(&message)?)
    );
    let out = f
        .out
        .clone()
        .unwrap_or_else(|| format!("{}.approval", members[index].label).into());
    fs::write(&out, text)?;
    println!(
        "approved by member {index} ({}): {}",
        members[index].label,
        out.display()
    );
    Ok(())
}

/// One approval file: member index, the signed message, the signature.
fn read_approval(path: &Path) -> Res<(u8, Vec<u8>, Box<[u8; SIGNATURE_LENGTH]>)> {
    let text = fs::read_to_string(path)?;
    let mut lines = text.lines();
    if lines.next() != Some(APPROVAL_HEADER) {
        return Err(format!("{}: not a council approval", path.display()).into());
    }
    let mut field = |name: &str| -> Res<String> {
        lines
            .next()
            .and_then(|l| l.strip_prefix(name))
            .map(|v| v.trim().to_string())
            .ok_or_else(|| format!("{}: missing {name}", path.display()).into())
    };
    let member = field("member ")?.parse()?;
    let message = hex::decode(field("action ")?)?;
    let sig: [u8; SIGNATURE_LENGTH] = hex::decode(field("signature ")?)?
        .as_slice()
        .try_into()
        .map_err(|_| format!("{}: signature length", path.display()))?;
    Ok((member, message, Box::new(sig)))
}

/// Joins approvals into one action. Every approval must sign the same
/// message, come from a distinct member, and verify; at least a strict
/// majority must remain, because a chain with fewer will refuse it anyway.
pub fn combine_approvals(
    members: &[Member],
    chain: &ChainTag,
    approvals: Vec<(u8, Vec<u8>, Box<[u8; SIGNATURE_LENGTH]>)>,
) -> Res<CouncilAction> {
    let message = approvals
        .first()
        .map(|a| a.1.clone())
        .ok_or("no approvals given")?;
    let mut seen = BTreeSet::new();
    let mut signed = Vec::new();
    for (member, m, sig) in approvals {
        if m != message {
            return Err(format!("member {member} approved a different action").into());
        }
        let key = members
            .get(usize::from(member))
            .ok_or(format!("no member {member}"))?;
        VerifyingKey::from_bytes(&key.key)?
            .verify(&message, &sig)
            .map_err(|_| format!("member {member} ({}): signature does not verify", key.label))?;
        if !seen.insert(member) {
            return Err(format!("member {member} approved twice").into());
        }
        signed.push((member, sig));
    }
    if signed.len() * 2 <= members.len() {
        return Err(format!(
            "{} approvals of {} members is not a majority",
            signed.len(),
            members.len()
        )
        .into());
    }
    // The message is the domain, the chain tag, the member-set digest and the
    // action without its approvals; with a zero approval count appended it
    // decodes as an action.
    let keys: Vec<_> = members.iter().map(|m| m.key).collect();
    let body = message
        .strip_prefix(COUNCIL_DOMAIN)
        .ok_or("not a council message (or one from before the v4 domain)")?
        .strip_prefix(chain.as_bytes().as_slice())
        .ok_or("these approvals are for another chain")?
        .strip_prefix(council_digest(&keys).as_slice())
        .ok_or("these approvals were given under another member set: pass the council in force as --council")?;
    let mut bytes = body.to_vec();
    bytes.extend_from_slice(&0u64.to_le_bytes());
    let mut reader = ByteReader::new(&bytes);
    let mut action = CouncilAction::decode(&mut reader)?;
    reader.finish()?;
    // What the chain will rebuild and check must be what was signed;
    // otherwise the transaction would only fail on chain.
    if action.signing_message(chain, &keys) != message {
        return Err("the approved message is not a canonical council action".into());
    }
    action.approvals = signed;
    Ok(action)
}

fn combine(f: &Flags) -> Res<()> {
    let members = load(f.council_dir()?)?;
    let approvals = f
        .files
        .iter()
        .map(|p| read_approval(p))
        .collect::<Res<Vec<_>>>()?;
    let action = combine_approvals(&members, &f.chain()?, approvals)?;
    let mut encoded = Vec::new();
    action.encode_into(&mut encoded);
    let out = f
        .out
        .clone()
        .unwrap_or_else(|| PathBuf::from("council-action.hex"));
    fs::write(&out, hex::encode(&encoded))?;
    let new_members: Vec<Member> = match &action.kind {
        CouncilKind::Rotate { rotation, .. } => rotation
            .members
            .iter()
            .map(|key| Member {
                label: String::new(),
                key: *key,
            })
            .collect(),
        _ => Vec::new(),
    };
    println!(
        "{}\nwith {} approvals: {}",
        summary(&action, &new_members),
        action.approvals.len(),
        out.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use custom_l1_node::crypto::keys;

    fn member(i: u8) -> (SigningKey, Member) {
        let k = keys::signing_key_from_seed(&[0x70 + i; 32]).unwrap();
        let m = Member {
            label: format!("m{i}"),
            key: k.verifying_key().to_bytes(),
        };
        (k, m)
    }

    /// An approval signed under the council of members `0..n`.
    fn approval_in(
        n: u8,
        k: &SigningKey,
        i: u8,
        kind: CouncilKind,
    ) -> (u8, Vec<u8>, Box<[u8; SIGNATURE_LENGTH]>) {
        let set: Vec<_> = (0..n).map(|j| member(j).1.key).collect();
        let msg = CouncilAction {
            kind,
            nonce: 7,
            expires_at: 100,
            approvals: vec![],
        }
        .signing_message(&TEST_CHAIN, &set);
        let sig = k.sign(&msg).unwrap();
        (i, msg, Box::new(sig))
    }

    fn approval(
        k: &SigningKey,
        i: u8,
        kind: CouncilKind,
    ) -> (u8, Vec<u8>, Box<[u8; SIGNATURE_LENGTH]>) {
        approval_in(3, k, i, kind)
    }

    const TEST_CHAIN: ChainTag = ChainTag::from_genesis([0x42; 32]);

    const PAUSE: CouncilKind = CouncilKind::Pause {
        module: 1,
        blocks: 60,
    };

    #[test]
    fn two_of_three_combine_into_an_action_that_round_trips() {
        let ms: Vec<_> = (0..3).map(member).collect();
        let council: Vec<Member> = ms
            .iter()
            .map(|(_, m)| Member {
                label: m.label.clone(),
                key: m.key,
            })
            .collect();
        let action = combine_approvals(
            &council,
            &TEST_CHAIN,
            vec![approval(&ms[0].0, 0, PAUSE), approval(&ms[2].0, 2, PAUSE)],
        )
        .unwrap();
        assert_eq!(
            (action.kind.clone(), action.nonce, action.approvals.len()),
            (PAUSE, 7, 2)
        );
        let mut bytes = Vec::new();
        action.encode_into(&mut bytes);
        assert_eq!(
            CouncilAction::decode(&mut ByteReader::new(&bytes)).unwrap(),
            action
        );
    }

    #[test]
    fn one_approval_a_repeat_a_forgery_or_a_different_action_is_refused() {
        let ms: Vec<_> = (0..3).map(member).collect();
        let council: Vec<Member> = ms
            .iter()
            .map(|(_, m)| Member {
                label: m.label.clone(),
                key: m.key,
            })
            .collect();
        let a0 = || approval(&ms[0].0, 0, PAUSE);
        assert!(combine_approvals(&council, &TEST_CHAIN, vec![a0()]).is_err());
        assert!(combine_approvals(&council, &TEST_CHAIN, vec![a0(), a0()]).is_err());
        // Member 0's key claiming to be member 1.
        assert!(
            combine_approvals(
                &council,
                &TEST_CHAIN,
                vec![a0(), approval(&ms[0].0, 1, PAUSE)]
            )
            .is_err()
        );
        let resume = CouncilKind::Resume { module: 1 };
        assert!(
            combine_approvals(
                &council,
                &TEST_CHAIN,
                vec![a0(), approval(&ms[1].0, 1, resume)]
            )
            .is_err()
        );
    }

    #[test]
    fn a_message_with_trailing_bytes_is_refused() {
        let (k, m) = member(0);
        let (k1, m1) = member(1);
        let set = [m.key, m1.key];
        let council = vec![m, m1];
        let mut msg = CouncilAction {
            kind: PAUSE,
            nonce: 7,
            expires_at: 100,
            approvals: vec![],
        }
        .signing_message(&TEST_CHAIN, &set);
        msg.push(0);
        let sign = |k: &SigningKey, i| (i, msg.clone(), Box::new(k.sign(&msg).unwrap()));
        assert!(combine_approvals(&council, &TEST_CHAIN, vec![sign(&k, 0), sign(&k1, 1)]).is_err());
    }

    #[test]
    fn approvals_for_another_chain_do_not_combine() {
        let ms: Vec<_> = (0..3).map(member).collect();
        let council: Vec<Member> = ms
            .iter()
            .map(|(_, m)| Member {
                label: m.label.clone(),
                key: m.key,
            })
            .collect();
        let a = [approval(&ms[0].0, 0, PAUSE), approval(&ms[1].0, 1, PAUSE)];
        let elsewhere = ChainTag::from_genesis([0x43; 32]);
        assert!(combine_approvals(&council, &elsewhere, a.to_vec()).is_err());
        assert!(combine_approvals(&council, &TEST_CHAIN, a.to_vec()).is_ok());
    }

    fn council_of(n: u8) -> (Vec<SigningKey>, Vec<Member>) {
        (0..n).map(member).unzip()
    }

    #[test]
    fn no_approvals_or_an_index_past_the_council_is_refused() {
        let (ks, council) = council_of(3);
        let err = combine_approvals(&council, &TEST_CHAIN, vec![]).unwrap_err();
        assert!(err.to_string().contains("no approvals"), "{err}");
        // A valid signature by a key that sits at no index of this council.
        let (outsider, _) = member(9);
        let err = combine_approvals(
            &council,
            &TEST_CHAIN,
            vec![approval(&ks[0], 0, PAUSE), approval(&outsider, 3, PAUSE)],
        )
        .unwrap_err();
        assert!(err.to_string().contains("no member 3"), "{err}");
        // The outsider claiming a real seat fails verification instead.
        let err = combine_approvals(
            &council,
            &TEST_CHAIN,
            vec![approval(&ks[0], 0, PAUSE), approval(&outsider, 1, PAUSE)],
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not verify"), "{err}");
    }

    #[test]
    fn a_repeat_is_refused_even_when_it_would_reach_the_majority() {
        // 2 of 3 would be a majority; one member twice must not count as two.
        let (ks, council) = council_of(3);
        let err = combine_approvals(
            &council,
            &TEST_CHAIN,
            vec![approval(&ks[1], 1, PAUSE), approval(&ks[1], 1, PAUSE)],
        )
        .unwrap_err();
        assert!(err.to_string().contains("approved twice"), "{err}");
    }

    #[test]
    fn half_is_not_a_majority() {
        let (ks, council) = council_of(4);
        let err = combine_approvals(
            &council,
            &TEST_CHAIN,
            vec![
                approval_in(4, &ks[0], 0, PAUSE),
                approval_in(4, &ks[3], 3, PAUSE),
            ],
        )
        .unwrap_err();
        assert!(err.to_string().contains("not a majority"), "{err}");
        let three = (0..3)
            .map(|i| approval_in(4, &ks[i], u8::try_from(i).unwrap(), PAUSE))
            .collect();
        assert!(combine_approvals(&council, &TEST_CHAIN, three).is_ok());
    }

    /// A fresh directory under the OS temp dir, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("ceremony-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn malformed_approval_files_are_errors_not_panics() {
        let dir = Scratch::new("approval");
        let (k, _) = member(0);
        let good = approval(&k, 0, PAUSE);
        let body = |member: &str, action: &str, sig: &str| {
            format!("{APPROVAL_HEADER}\nmember {member}\naction {action}\nsignature {sig}\n")
        };
        let (msg, sig) = (hex::encode(&good.1), hex::encode(*good.2));
        let cases = [
            String::new(),
            "not an approval\n".to_owned(),
            format!("{APPROVAL_HEADER}\n"),
            body("300", &msg, &sig),
            body("-1", &msg, &sig),
            body("0", "zz", &sig),
            body("0", &msg, &sig[..sig.len() - 2]),
            body("0", &msg, "abc"),
            format!("{APPROVAL_HEADER}\naction {msg}\nmember 0\nsignature {sig}\n"),
        ];
        for (i, case) in cases.iter().enumerate() {
            let p = dir.0.join(format!("{i}.approval"));
            fs::write(&p, case).unwrap();
            assert!(read_approval(&p).is_err(), "case {i} accepted");
        }
        let p = dir.0.join("good.approval");
        fs::write(&p, body("0", &msg, &sig)).unwrap();
        assert_eq!(read_approval(&p).unwrap().0, 0);
    }

    #[test]
    fn a_council_directory_with_a_sealed_secret_a_repeat_or_junk_is_refused() {
        let write = |dir: &Path, label: &str, i: u8| {
            let key = hex::encode(member(i).1.key);
            fs::write(dir.join(format!("{label}{PUBLIC_SUFFIX}")), key).unwrap();
        };
        let ok = Scratch::new("council-ok");
        write(&ok.0, "b", 1);
        write(&ok.0, "a", 0);
        let members = load(&ok.0).unwrap();
        assert_eq!(
            members.iter().map(|m| m.label.as_str()).collect::<Vec<_>>(),
            ["a", "b"]
        );

        let sealed = Scratch::new("council-sealed");
        write(&sealed.0, "a", 0);
        fs::write(sealed.0.join(format!("a{SEALED_SUFFIX}")), "x").unwrap();
        let err = load(&sealed.0).err().unwrap();
        assert!(err.to_string().contains("left its device"), "{err}");
        // A member on their own device may keep their own sealed file.
        assert!(load_members(&sealed.0, false).is_ok());

        let twice = Scratch::new("council-twice");
        write(&twice.0, "a", 0);
        write(&twice.0, "b", 0);
        assert!(
            load(&twice.0)
                .err()
                .unwrap()
                .to_string()
                .contains("same key")
        );

        let junk = Scratch::new("council-junk");
        fs::write(junk.0.join(format!("a{PUBLIC_SUFFIX}")), "zz").unwrap();
        assert!(load(&junk.0).is_err());
        fs::write(
            junk.0.join(format!("a{PUBLIC_SUFFIX}")),
            "00".repeat(PUBLIC_KEY_LEN - 1),
        )
        .unwrap();
        assert!(load(&junk.0).is_err());

        assert!(load(&Scratch::new("council-empty").0).is_err());
    }

    /// ADR-183: `council key` takes its key from the dice-mixed source. With
    /// the OS bytes pinned the key is reproducible, so a revert to plain
    /// OS-only key generation writes a different public key and fails here.
    #[test]
    fn weak_keygen_entropy_council_key_is_made_from_the_dice_mixed_seed() {
        let dir = Scratch::new("council-dice");
        let dice = dir.0.join("dice.txt");
        let rolls: String = (0..120u8).map(|i| char::from(b'1' + i % 6)).collect();
        fs::write(&dice, rolls).unwrap();
        let pass = dir.0.join("pass");
        fs::write(&pass, "correct horse battery staple\n").unwrap();
        let keygen = crate::entropy::KeyGenOptions {
            dice: Some(dice.display().to_string()),
            offline_confirmed: true,
            fixed_os: Some([0x33; 32]),
            ..crate::entropy::KeyGenOptions::default()
        };
        let out = dir.0.join("keys");
        let flags = Flags {
            label: "pc".to_string(),
            out_dir: Some(out.clone()),
            passphrase_file: Some(pass),
            keygen: keygen.clone(),
            ..Flags::default()
        };
        make_key(&flags).unwrap();
        let written = fs::read_to_string(out.join(format!("pc{PUBLIC_SUFFIX}"))).unwrap();
        let expected = keygen
            .prepare()
            .unwrap()
            .council_key("council:pc")
            .unwrap()
            .verifying_key()
            .to_bytes();
        assert_eq!(written.trim(), hex::encode(expected));
    }

    #[test]
    fn weak_keygen_entropy_dice_on_approve_or_combine_is_refused() {
        for sub in ["approve", "combine"] {
            let argv: Vec<String> = [sub, "--dice-entropy", "-"]
                .iter()
                .map(ToString::to_string)
                .collect();
            let err = run(&argv).unwrap_err().to_string();
            assert!(err.contains("generates no key"), "{sub}: {err}");
        }
    }

    #[test]
    fn module_names_map_to_their_tags() {
        assert_eq!(module("dex").unwrap(), 1);
        assert_eq!(module("Vm").unwrap(), 5);
        assert!(module("everything").is_err());
        // CNL-2: refused before anyone signs, as the chain refuses it.
        let err = module("governance").unwrap_err();
        assert!(err.to_string().contains("governance"), "{err}");
    }

    #[test]
    fn approvals_given_under_another_member_set_do_not_combine() {
        // Signed under the 3-member council, combined against a council of
        // members 0, 1 and 3: the digest names the set, so no index lines up.
        let (ks, _) = council_of(3);
        let rotated: Vec<Member> = [0u8, 1, 3].into_iter().map(|i| member(i).1).collect();
        let err = combine_approvals(
            &rotated,
            &TEST_CHAIN,
            vec![approval(&ks[0], 0, PAUSE), approval(&ks[1], 1, PAUSE)],
        )
        .unwrap_err();
        assert!(err.to_string().contains("another member set"), "{err}");
    }

    #[test]
    fn a_rotation_accepted_from_files_and_approved_combines_and_round_trips() {
        use custom_l1_node::core::council_payload::Rotation;
        // Accept: each new member writes an acceptance file on its device.
        let dir = Scratch::new("rotate-accept");
        let new: Vec<(SigningKey, Member)> = (4..7).map(member).collect();
        let rotation = Rotation {
            activation: 500,
            threshold: 2,
            members: new.iter().map(|(_, m)| m.key).collect(),
        };
        let accepted = rotation.acceptance_message(&TEST_CHAIN);
        let files: Vec<PathBuf> = new
            .iter()
            .enumerate()
            .rev()
            .map(|(i, (k, _))| {
                let p = dir.0.join(format!("n{i}.acceptance"));
                let sig = k.sign(&accepted).unwrap();
                fs::write(&p, rotate::acceptance_text(i, &accepted, &sig)).unwrap();
                p
            })
            .collect();
        let acceptances = rotate::acceptances_from(&rotation, &TEST_CHAIN, &files).unwrap();
        let kind = CouncilKind::Rotate {
            rotation: rotation.clone(),
            acceptances,
        };
        // Approve and combine under the council in force.
        let (ks, council) = council_of(3);
        let action = combine_approvals(
            &council,
            &TEST_CHAIN,
            vec![
                approval(&ks[0], 0, kind.clone()),
                approval(&ks[2], 2, kind.clone()),
            ],
        )
        .unwrap();
        assert_eq!(action.kind, kind);
        let mut bytes = Vec::new();
        action.encode_into(&mut bytes);
        assert_eq!(
            CouncilAction::decode(&mut ByteReader::new(&bytes)).unwrap(),
            action
        );
        // The summary a member reads before signing names every new key.
        let text = summary(
            &CouncilAction {
                kind: kind.clone(),
                nonce: 7,
                expires_at: 100,
                approvals: Vec::new(),
            },
            &new.iter()
                .map(|(_, m)| Member {
                    label: m.label.clone(),
                    key: m.key,
                })
                .collect::<Vec<_>>(),
        );
        // ... and the last height it may land at, which every member signs.
        assert!(text.contains("valid until height 100"), "{text}");
        for (_, m) in &new {
            assert!(text.contains(&commitment(&m.key)), "{text}");
            assert!(text.contains(&m.label), "{text}");
        }
        // A damaged acceptance file is an error, not a panic or a skip.
        fs::write(&files[0], "maya2c-council-acceptance v1\nmember 0\n").unwrap();
        assert!(rotate::acceptances_from(&rotation, &TEST_CHAIN, &files).is_err());
    }
}
