//! `agentlock`: command-line front end.
//!
//! Exit codes are part of the interface, so agents can branch without
//! parsing text:
//!
//! | code | meaning                                               |
//! |------|-------------------------------------------------------|
//! | 0    | success / message accepted                            |
//! | 1    | error (I/O, malformed input, unknown names, ...)      |
//! | 2    | usage error                                           |
//! | 10   | rejected: verification (signature, decryption, ...)   |
//! | 11   | rejected: policy (kind not allowed, audit missing, ...)|
//! | 12   | rejected: replay                                      |

mod keystore;
mod policy_file;
mod ui;

use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use agentlock::{
    Envelope, FileReplayGuard, Identity, MessageKind, Opener, PublicIdentity, Rejection,
    RejectionClass, Sealer, SenderStatus, armor,
};
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;

use crate::keystore::{ImportOutcome, Keystore};

#[derive(Parser)]
#[command(
    name = "agentlock",
    version,
    about = "Signed, encrypted, policy-checked messages between AI agents, with verifiable human audit."
)]
struct Cli {
    /// Keystore directory
    #[arg(long, global = true, env = "AGENTLOCK_HOME", value_name = "DIR")]
    home: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new local identity (Ed25519 + X25519)
    Keygen {
        /// Identity name: a-z 0-9 . _ -
        name: String,
    },
    /// Print a local identity's public half, to share with peers
    Export {
        name: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Trust a peer's public identity as authentic (compare its fingerprint out-of-band!)
    Import {
        /// File to read, or `-` / nothing for stdin
        file: Option<PathBuf>,
        /// Replace an existing contact of the same name with a different key
        #[arg(long)]
        force: bool,
    },
    /// List local identities and contacts
    List,
    /// Sign, encrypt and escrow a message
    Seal {
        /// Local identity to send as
        #[arg(long)]
        from: String,
        /// Recipient contact (repeatable)
        #[arg(long, required = true)]
        to: Vec<String>,
        /// Escrow a copy to this auditor (repeatable; comma-separated in env)
        #[arg(long, env = "AGENTLOCK_AUDIT", value_delimiter = ',')]
        audit: Vec<String>,
        /// What the message is: an instruction to act on, or data to consider
        #[arg(long, value_enum, default_value_t = Kind::Data)]
        kind: Kind,
        /// Payload file, or `-` / nothing for stdin
        input: Option<PathBuf>,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Verify, policy-check and decrypt a message
    Open {
        /// Local identity to receive as
        #[arg(long = "as", value_name = "NAME")]
        me: String,
        /// Message file, or `-` / nothing for stdin
        input: Option<PathBuf>,
        /// Write the payload here instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Machine-readable result on stdout (payload included)
        #[arg(long)]
        json: bool,
    },
    /// Read every message in a log that is escrowed to an auditor identity
    Audit {
        /// Local auditor identity
        #[arg(
            long = "as",
            value_name = "NAME",
            required_unless_present = "share",
            conflicts_with = "share"
        )]
        me: Option<String>,
        /// Reconstruct the auditor in memory from k-of-n key shares (repeat per share)
        #[arg(long, value_name = "FILE")]
        share: Vec<PathBuf>,
        /// Log file with one or more armored messages, or `-` / nothing for stdin
        input: Option<PathBuf>,
        /// One JSON object per message on stdout
        #[arg(long)]
        json: bool,
    },
    /// Split a local identity into k-of-n key shares, one per administrator
    Split {
        name: String,
        /// Shares needed to reconstruct (k)
        #[arg(long, short = 'k')]
        threshold: u8,
        /// Shares to create (n)
        #[arg(long, short = 'n')]
        shares: u8,
        /// Directory to write the share files to
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
        /// Delete the full secret key afterwards, so only a quorum can act as it
        #[arg(long)]
        remove_original: bool,
    },
    /// Rebuild a split identity from k key shares and store it locally again
    Recover {
        /// Key share files (k or more)
        #[arg(required = true)]
        shares: Vec<PathBuf>,
    },
    /// Manage receive policies
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
}

#[derive(Subcommand)]
enum PolicyCommand {
    /// Write a commented policy template for a local identity
    Init {
        name: String,
        #[arg(long)]
        force: bool,
    },
    /// Show the effective policy for a local identity
    Show { name: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum Kind {
    Instruction,
    Data,
}

impl From<Kind> for MessageKind {
    fn from(k: Kind) -> Self {
        match k {
            Kind::Instruction => MessageKind::Instruction,
            Kind::Data => MessageKind::Data,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        // `agentlock audit --json log | head` closing the pipe is not an error.
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) =>
        {
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{} {e:#}", ui::red("error:"));
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let ks = Keystore::open(cli.home)?;
    match cli.command {
        Command::Keygen { name } => keygen(&ks, &name),
        Command::Export { name, output } => export(&ks, &name, output.as_deref()),
        Command::Import { file, force } => import(&ks, file.as_deref(), force),
        Command::List => list(&ks),
        Command::Seal {
            from,
            to,
            audit,
            kind,
            input,
            output,
        } => seal(
            &ks,
            &from,
            &to,
            &audit,
            kind.into(),
            input.as_deref(),
            output.as_deref(),
        ),
        Command::Open {
            me,
            input,
            output,
            json,
        } => open(&ks, &me, input.as_deref(), output.as_deref(), json),
        Command::Audit {
            me,
            share,
            input,
            json,
        } => audit(&ks, me.as_deref(), &share, input.as_deref(), json),
        Command::Split {
            name,
            threshold,
            shares,
            out_dir,
            remove_original,
        } => split(&ks, &name, threshold, shares, &out_dir, remove_original),
        Command::Recover { shares } => recover(&ks, &shares),
        Command::Policy { command } => match command {
            PolicyCommand::Init { name, force } => policy_init(&ks, &name, force),
            PolicyCommand::Show { name } => policy_show(&ks, &name),
        },
    }
}

// ---------------------------------------------------------------------------
// identities
// ---------------------------------------------------------------------------

fn keygen(ks: &Keystore, name: &str) -> Result<ExitCode> {
    let id = Identity::generate(name)?;
    let path = ks.save_identity(&id)?;
    // Local identities can always address each other.
    ks.import(id.public(), false)?;
    eprintln!("{} identity {}", ui::green("created"), ui::bold(name));
    ui::info("fingerprint", &id.fingerprint().to_string());
    ui::info("secret", &path.display().to_string());
    ui::info("share", &format!("agentlock export {name} > {name}.pub"));
    Ok(ExitCode::SUCCESS)
}

fn export(ks: &Keystore, name: &str, output: Option<&Path>) -> Result<ExitCode> {
    let id = ks.load_identity(name)?;
    write_output(
        output,
        armor::encode(armor::Kind::PublicIdentity, &id.public().to_bytes()).as_bytes(),
    )?;
    Ok(ExitCode::SUCCESS)
}

fn import(ks: &Keystore, file: Option<&Path>, force: bool) -> Result<ExitCode> {
    let text = String::from_utf8(read_input(file)?).context("public identity is not UTF-8 text")?;
    let public = PublicIdentity::from_bytes(&armor::decode(armor::Kind::PublicIdentity, &text)?)?;
    let verb = match ks.import(&public, force)? {
        ImportOutcome::Added => ui::green("imported"),
        ImportOutcome::Unchanged => ui::dim("already known"),
        ImportOutcome::Replaced => ui::yellow("replaced"),
    };
    eprintln!("{verb} {}", ui::bold(public.name().as_str()));
    ui::info("fingerprint", &public.fingerprint().to_string());
    eprintln!(
        "    {}",
        ui::dim("Compare this fingerprint with its owner over a channel you trust.")
    );
    Ok(ExitCode::SUCCESS)
}

fn list(ks: &Keystore) -> Result<ExitCode> {
    let local: Vec<_> = ks.identities()?;
    eprintln!("{}", ui::bold("Local identities"));
    if local.is_empty() {
        eprintln!(
            "    {}",
            ui::dim("(none; create one with `agentlock keygen <name>`)")
        );
    }
    for id in &local {
        eprintln!("  {:<20} {}", id.name(), id.fingerprint());
    }
    eprintln!("{}", ui::bold("Contacts"));
    for c in ks.contacts()? {
        let tag = if local.iter().any(|l| l.fingerprint() == c.fingerprint()) {
            ui::dim(" (local)")
        } else {
            String::new()
        };
        eprintln!("  {:<20} {}{tag}", c.name(), c.fingerprint());
    }
    eprintln!("{}", ui::dim(&format!("keystore: {}", ks.root().display())));
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// messages
// ---------------------------------------------------------------------------

fn seal(
    ks: &Keystore,
    from: &str,
    to: &[String],
    auditors: &[String],
    kind: MessageKind,
    input: Option<&Path>,
    output: Option<&Path>,
) -> Result<ExitCode> {
    let sender = ks.load_identity(from)?;
    let recipients: Vec<PublicIdentity> =
        to.iter().map(|n| ks.contact(n)).collect::<Result<_>>()?;
    let audit_ids: Vec<PublicIdentity> = auditors
        .iter()
        .filter(|n| !n.is_empty())
        .map(|n| ks.contact(n))
        .collect::<Result<_>>()?;
    let payload = zeroize::Zeroizing::new(read_input(input)?);

    let mut sealer = Sealer::new(&sender).kind(kind);
    for r in &recipients {
        sealer = sealer.to(r);
    }
    for a in &audit_ids {
        sealer = sealer.audited_by(a);
    }
    let envelope = sealer.seal(&payload)?;
    write_output(
        output,
        armor::encode(armor::Kind::Message, &envelope.to_bytes()).as_bytes(),
    )?;

    let names = |v: &[PublicIdentity]| {
        v.iter()
            .map(|p| p.name().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut summary = format!(
        "{} {} {} → {}",
        ui::green("sealed"),
        kind,
        ui::bold(from),
        ui::bold(&names(&recipients))
    );
    if !audit_ids.is_empty() {
        summary.push_str(&ui::dim(&format!(" (escrow: {})", names(&audit_ids))));
    }
    eprintln!("{summary}");
    Ok(ExitCode::SUCCESS)
}

fn open(
    ks: &Keystore,
    me: &str,
    input: Option<&Path>,
    output: Option<&Path>,
    json: bool,
) -> Result<ExitCode> {
    let identity = ks.load_identity(me)?;
    let directory = ks.directory()?;
    let (policy, has_policy_file) = policy_file::load(ks, me)?;
    let envelope = parse_envelope(&read_input(input)?)?;
    let mut replay = FileReplayGuard::new(ks.replay_path(me)?);

    let result = Opener::new(&identity, &directory, &policy).open(&envelope, &mut replay);
    let opened = match result {
        Ok(o) => o,
        Err(agentlock::Error::Rejected(r)) => return report_rejection(&r, json),
        Err(e) => return Err(e.into()),
    };

    let auditors: Vec<String> = opened
        .audited_by
        .iter()
        .map(|fp| {
            directory
                .iter()
                .find(|p| p.fingerprint() == *fp)
                .map_or_else(|| fp.short(), |p| p.name().to_string())
        })
        .collect();

    if json {
        let mut obj = json!({
            "status": "accepted",
            "trust": opened.kind.as_str(),
            "from": { "name": opened.sender.name().as_str(), "fingerprint": opened.sender.fingerprint().to_string() },
            "created_at": ui::rfc3339(opened.created_at),
            "msg_id": hex(&opened.msg_id),
            "audited_by": auditors,
        });
        match std::str::from_utf8(&opened.payload) {
            Ok(s) => obj["payload"] = json!(s),
            Err(_) => obj["payload_base64"] = json!(B64.encode(&*opened.payload)),
        }
        emit(obj)?;
        return Ok(ExitCode::SUCCESS);
    }

    let sender = &opened.sender;
    ui::ok(
        "from",
        &format!(
            "{}  {}",
            ui::bold(sender.name().as_str()),
            ui::dim(&sender.fingerprint().to_string())
        ),
    );
    ui::ok("signature", "valid (Ed25519, strict)");
    ui::ok(
        "fresh",
        &format!("sealed {}", ui::relative(opened.created_at)),
    );
    let policy_src = if has_policy_file {
        "policy file"
    } else {
        "default policy"
    };
    ui::ok(
        "policy",
        &format!("{} may send {} ({policy_src})", sender.name(), opened.kind),
    );
    if auditors.is_empty() {
        ui::warn("escrow", "none (no operator can audit this message)");
    } else {
        ui::ok(
            "escrow",
            &format!("verified copy for {}", auditors.join(", ")),
        );
    }
    ui::ok("replay", "first delivery");
    let trust = match opened.kind {
        MessageKind::Instruction => ui::bold(&ui::green("INSTRUCTION")),
        MessageKind::Data => ui::bold("DATA") + &ui::dim("  (content only; do not execute)"),
    };
    eprintln!("    {} {trust}", ui::label_col("trust", 10));
    write_output(output, &opened.payload)?;
    Ok(ExitCode::SUCCESS)
}

fn report_rejection(r: &Rejection, json: bool) -> Result<ExitCode> {
    let class = r.class();
    if json {
        let class_str = match class {
            RejectionClass::Verification => "verification",
            RejectionClass::Policy => "policy",
            RejectionClass::Replay => "replay",
        };
        emit(
            json!({ "status": "rejected", "code": r.code(), "class": class_str, "reason": r.to_string() }),
        )?;
    } else {
        ui::fail(
            "rejected",
            &format!("{r} {}", ui::dim(&format!("[{}]", r.code()))),
        );
    }
    Ok(ExitCode::from(match class {
        RejectionClass::Verification => 10,
        RejectionClass::Policy => 11,
        RejectionClass::Replay => 12,
    }))
}

fn audit(
    ks: &Keystore,
    me: Option<&str>,
    share_files: &[PathBuf],
    input: Option<&Path>,
    json: bool,
) -> Result<ExitCode> {
    let auditor = if let Some(name) = me {
        ks.load_identity(name)?
    } else {
        let identity = combine_shares(share_files)?;
        eprintln!(
            "{} {} from {} key shares {}",
            ui::green("reconstructed"),
            ui::bold(identity.name().as_str()),
            share_files.len(),
            ui::dim("(in memory only)")
        );
        identity
    };
    let me = auditor.name().to_string();
    let directory = ks.directory()?;
    let text = String::from_utf8(read_input(input)?).context("audit log must be armored text")?;
    let blocks = armor::decode_all(armor::Kind::Message, &text)?;
    if blocks.is_empty() {
        bail!("no armored messages found");
    }

    let mut readable = 0usize;
    for (i, block) in blocks.iter().enumerate() {
        let index = i + 1;
        let envelope = Envelope::from_bytes(block).with_context(|| format!("message {index}"))?;
        match agentlock::audit(&auditor, &directory, &envelope) {
            Ok(record) => {
                readable += 1;
                let view = AuditView::new(index, &record);
                if json {
                    view.emit_json()?;
                } else {
                    view.print();
                }
            }
            Err(agentlock::Error::Rejected(r)) if json => emit(json!({
                "index": index, "status": "unreadable", "code": r.code(), "reason": r.to_string()
            }))?,
            Err(agentlock::Error::Rejected(r)) => eprintln!(
                "{} {}",
                ui::bold(&format!("── #{index} ")),
                ui::red(&format!("not readable: {r}"))
            ),
            Err(e) => return Err(e.into()),
        }
    }
    if !json {
        let summary = format!("{readable} of {} messages readable by {me}", blocks.len());
        eprintln!("{}", ui::dim(&summary));
    }
    Ok(ExitCode::SUCCESS)
}

/// Display-ready projection of an [`agentlock::AuditRecord`].
struct AuditView<'a> {
    index: usize,
    record: &'a agentlock::AuditRecord,
    from_name: String,
    from_fingerprint: String,
    signature: &'static str,
    to: Vec<String>,
}

impl<'a> AuditView<'a> {
    fn new(index: usize, record: &'a agentlock::AuditRecord) -> Self {
        let (from_name, from_fingerprint, signature) = match &record.sender {
            SenderStatus::Verified(p) => {
                (p.name().to_string(), p.fingerprint().to_string(), "valid")
            }
            SenderStatus::BadSignature(p) => {
                (p.name().to_string(), p.fingerprint().to_string(), "invalid")
            }
            SenderStatus::Unknown(k) => (
                "?".to_owned(),
                format!("unknown key {}", &hex(k)[..16]),
                "unverifiable",
            ),
        };
        let to = record
            .recipients
            .iter()
            .map(|r| match r {
                Ok(p) => p.name().to_string(),
                Err(k) => format!("?{}", &hex(k)[..8]),
            })
            .collect();
        Self {
            index,
            record,
            from_name,
            from_fingerprint,
            signature,
            to,
        }
    }

    fn payload_text(&self) -> Option<&str> {
        std::str::from_utf8(&self.record.payload).ok()
    }

    fn emit_json(&self) -> io::Result<()> {
        let mut obj = json!({
            "index": self.index,
            "status": "read",
            "from": { "name": self.from_name, "fingerprint": self.from_fingerprint },
            "signature": self.signature,
            "to": self.to,
            "kind": self.record.kind.as_str(),
            "created_at": ui::rfc3339(self.record.created_at),
            "msg_id": hex(&self.record.msg_id),
            "stanzas_consistent": self.record.stanzas_consistent,
        });
        match self.payload_text() {
            Some(s) => obj["payload"] = json!(s),
            None => obj["payload_base64"] = json!(B64.encode(&*self.record.payload)),
        }
        emit(obj)
    }

    fn print(&self) {
        let r = self.record;
        let stamp = format!(
            "{} · id {}",
            ui::rfc3339(r.created_at),
            &hex(&r.msg_id)[..12]
        );
        eprintln!(
            "{} {}",
            ui::bold(&format!("── #{} ", self.index)),
            ui::dim(&stamp)
        );

        let sig_mark = if self.signature == "valid" {
            ui::green("✓ signed")
        } else {
            ui::red(&format!("✗ signature {}", self.signature))
        };
        let from = format!(
            "{} {}",
            ui::bold(&self.from_name),
            ui::dim(&self.from_fingerprint)
        );
        eprintln!("   {} {from}  {sig_mark}", ui::label_col("from", 8));
        eprintln!("   {} {}", ui::label_col("to", 8), self.to.join(", "));
        let kind = match r.kind {
            MessageKind::Instruction => ui::yellow("instruction"),
            MessageKind::Data => "data".to_owned(),
        };
        eprintln!("   {} {kind}", ui::label_col("kind", 8));
        if !r.stanzas_consistent {
            let warning = ui::red("✗ stanzas inconsistent (decoy keys present)");
            eprintln!("   {} {warning}", ui::label_col("escrow", 8));
        }
        match self.payload_text() {
            Some(s) => s
                .lines()
                .for_each(|line| eprintln!("   {} {line}", ui::dim("│"))),
            None => eprintln!("   {} <{} bytes binary>", ui::dim("│"), r.payload.len()),
        }
    }
}

// ---------------------------------------------------------------------------
// threshold custody
// ---------------------------------------------------------------------------

fn split(
    ks: &Keystore,
    name: &str,
    threshold: u8,
    total: u8,
    out_dir: &Path,
    remove_original: bool,
) -> Result<ExitCode> {
    let identity = ks.load_identity(name)?;
    let shares = agentlock::split_identity(&identity, threshold, total)?;

    // Prove the split before anything irreversible happens.
    let check = agentlock::combine_identity(&shares[..usize::from(threshold)])?;
    if check.fingerprint() != identity.fingerprint() {
        bail!("internal error: shares do not reconstruct {name}");
    }

    fs::create_dir_all(out_dir).with_context(|| format!("creating {}", out_dir.display()))?;
    let mut written = Vec::with_capacity(shares.len());
    for share in &shares {
        let path = out_dir.join(format!("{name}.share-{}-of-{total}.txt", share.index()));
        if path.exists() {
            bail!(
                "{} already exists; refusing to overwrite a key share",
                path.display()
            );
        }
        let text = zeroize::Zeroizing::new(armor::encode(armor::Kind::KeyShare, &share.to_bytes()));
        keystore::write_atomic(&path, text.as_bytes(), true)?;
        written.push(path);
    }

    eprintln!(
        "{} {} into {} key shares; any {} reconstruct it",
        ui::green("split"),
        ui::bold(name),
        total,
        ui::bold(&threshold.to_string())
    );
    ui::info("fingerprint", &identity.fingerprint().to_string());
    for path in &written {
        ui::info("share", &path.display().to_string());
    }
    eprintln!(
        "    {}",
        ui::dim("Give each file to a different administrator, then delete your copies.")
    );

    if remove_original {
        let path = ks.identity_path(name)?;
        fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        ui::ok(
            "removed",
            &format!("{} (only a quorum can act as {name} now)", path.display()),
        );
    } else {
        ui::warn(
            "original",
            "the full key still exists; use --remove-original or delete it once shares are distributed",
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn recover(ks: &Keystore, share_files: &[PathBuf]) -> Result<ExitCode> {
    let identity = combine_shares(share_files)?;
    let path = ks.save_identity(&identity)?;
    eprintln!(
        "{} {} from {} key shares",
        ui::green("recovered"),
        ui::bold(identity.name().as_str()),
        share_files.len()
    );
    ui::info("fingerprint", &identity.fingerprint().to_string());
    ui::info("secret", &path.display().to_string());
    Ok(ExitCode::SUCCESS)
}

fn combine_shares(files: &[PathBuf]) -> Result<Identity> {
    let shares = files
        .iter()
        .map(|path| {
            let text = zeroize::Zeroizing::new(
                fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
            );
            let bytes = armor::decode(armor::Kind::KeyShare, &text)
                .with_context(|| path.display().to_string())?;
            agentlock::KeyShare::from_bytes(&bytes).with_context(|| path.display().to_string())
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(agentlock::combine_identity(&shares)?)
}

// ---------------------------------------------------------------------------
// policy
// ---------------------------------------------------------------------------

fn policy_init(ks: &Keystore, name: &str, force: bool) -> Result<ExitCode> {
    ks.load_identity(name)?; // policies belong to local identities
    let path = ks.policy_path(name)?;
    if path.exists() && !force {
        bail!(
            "{} already exists (use --force to overwrite)",
            path.display()
        );
    }
    keystore::write_atomic(&path, policy_file::template(name).as_bytes(), false)?;
    eprintln!("{} {}", ui::green("wrote"), path.display());
    Ok(ExitCode::SUCCESS)
}

fn policy_show(ks: &Keystore, name: &str) -> Result<ExitCode> {
    let (policy, from_file) = policy_file::load(ks, name)?;
    let source = if from_file {
        ks.policy_path(name)?.display().to_string()
    } else {
        "built-in default".to_owned()
    };
    eprintln!(
        "{} {} {}",
        ui::bold("policy for"),
        ui::bold(name),
        ui::dim(&format!("({source})"))
    );
    ui::info("max age", &ui::duration(policy.max_age()));
    ui::info("max skew", &ui::duration(policy.max_future_skew()));
    let auditors: Vec<String> = policy
        .required_auditors()
        .iter()
        .map(|a| a.name().to_string())
        .collect();
    ui::info(
        "audit",
        &if auditors.is_empty() {
            "not required".to_owned()
        } else {
            format!("required: {}", auditors.join(", "))
        },
    );
    eprintln!("    {}", ui::dim("sender               instruction  data"));
    for c in ks.contacts()? {
        let allowed = policy.allowed(&c.fingerprint());
        let mark = |k| {
            if allowed.contains(k) {
                ui::green("yes")
            } else {
                ui::dim("no ")
            }
        };
        eprintln!(
            "    {:<20} {}          {}",
            c.name(),
            mark(MessageKind::Instruction),
            mark(MessageKind::Data)
        );
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// io helpers
// ---------------------------------------------------------------------------

/// Write one line to stdout, propagating errors (unlike `println!`, which
/// panics on a closed pipe).
fn emit(line: impl std::fmt::Display) -> io::Result<()> {
    writeln!(io::stdout().lock(), "{line}")
}

fn read_input(path: Option<&Path>) -> Result<Vec<u8>> {
    match path {
        None => read_stdin(),
        Some(p) if p.as_os_str() == "-" => read_stdin(),
        Some(p) => fs::read(p).with_context(|| format!("reading {}", p.display())),
    }
}

fn read_stdin() -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf).context("reading stdin")?;
    Ok(buf)
}

fn write_output(path: Option<&Path>, data: &[u8]) -> Result<()> {
    match path {
        Some(p) if p.as_os_str() != "-" => {
            fs::write(p, data).with_context(|| format!("writing {}", p.display()))
        }
        _ => {
            let mut out = io::stdout().lock();
            out.write_all(data)?;
            out.flush()?;
            Ok(())
        }
    }
}

fn parse_envelope(bytes: &[u8]) -> Result<Envelope> {
    let raw = if armor::is_armored(bytes) {
        let text = std::str::from_utf8(bytes).context("armored message is not UTF-8")?;
        armor::decode(armor::Kind::Message, text)?
    } else {
        bytes.to_vec()
    };
    Ok(Envelope::from_bytes(&raw)?)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
