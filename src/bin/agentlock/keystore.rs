//! On-disk keystore.
//!
//! ```text
//! $AGENTLOCK_HOME/            (default ~/.agentlock, mode 0700)
//! ├── identities/<name>.key   secret identities, mode 0600
//! ├── contacts/<name>.pub     public identities trusted as authentic
//! ├── policies/<name>.toml    receive policy per local identity
//! └── replay/<name>.log       replay state per local identity
//! ```

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use agentlock::{Directory, Identity, PublicIdentity, armor};
use anyhow::{Context, Result, bail};

pub struct Keystore {
    root: PathBuf,
}

pub enum ImportOutcome {
    Added,
    Unchanged,
    Replaced,
}

impl Keystore {
    pub fn open(home: Option<PathBuf>) -> Result<Self> {
        let root = if let Some(p) = home {
            p
        } else {
            let base = std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .context("cannot locate home directory; set AGENTLOCK_HOME or --home")?;
            PathBuf::from(base).join(".agentlock")
        };
        for sub in ["identities", "contacts", "policies", "replay"] {
            create_private_dir(&root.join(sub))?;
        }
        create_private_dir(&root)?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, dir: &str, name: &str, ext: &str) -> Result<PathBuf> {
        // Names are validated by `Name`, which also makes them path-safe.
        let name: agentlock::Name = name.parse()?;
        Ok(self.root.join(dir).join(format!("{name}.{ext}")))
    }

    pub fn identity_path(&self, name: &str) -> Result<PathBuf> {
        self.path("identities", name, "key")
    }

    pub fn policy_path(&self, name: &str) -> Result<PathBuf> {
        self.path("policies", name, "toml")
    }

    pub fn replay_path(&self, name: &str) -> Result<PathBuf> {
        self.path("replay", name, "log")
    }

    // ---- identities ------------------------------------------------------

    pub fn save_identity(&self, id: &Identity) -> Result<PathBuf> {
        let path = self.path("identities", id.name().as_str(), "key")?;
        if path.exists() {
            bail!(
                "identity {:?} already exists at {}",
                id.name().as_str(),
                path.display()
            );
        }
        let text = zeroize::Zeroizing::new(armor::encode(
            armor::Kind::SecretIdentity,
            &id.to_secret_bytes(),
        ));
        write_atomic(&path, text.as_bytes(), true)?;
        Ok(path)
    }

    pub fn load_identity(&self, name: &str) -> Result<Identity> {
        let path = self.path("identities", name, "key")?;
        if !path.exists() {
            bail!("no local identity named {name:?} (create one with `agentlock keygen {name}`)");
        }
        check_private_file(&path)?;
        let text = zeroize::Zeroizing::new(
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?,
        );
        let bytes = zeroize::Zeroizing::new(armor::decode(armor::Kind::SecretIdentity, &text)?);
        Identity::from_secret_bytes(&bytes).with_context(|| format!("loading {}", path.display()))
    }

    pub fn identities(&self) -> Result<Vec<Identity>> {
        self.names("identities", "key")?
            .iter()
            .map(|n| self.load_identity(n))
            .collect()
    }

    // ---- contacts --------------------------------------------------------

    pub fn import(&self, public: &PublicIdentity, force: bool) -> Result<ImportOutcome> {
        let path = self.path("contacts", public.name().as_str(), "pub")?;
        let mut outcome = ImportOutcome::Added;
        if path.exists() {
            let existing = self.contact(public.name().as_str())?;
            if existing.fingerprint() == public.fingerprint() {
                return Ok(ImportOutcome::Unchanged);
            }
            if !force {
                bail!(
                    "a different identity is already known as {:?}\n  known:    {}\n  incoming: {}\n\
                     Refusing to replace it. If the key really changed, re-run with --force.",
                    public.name().as_str(),
                    existing.fingerprint(),
                    public.fingerprint()
                );
            }
            outcome = ImportOutcome::Replaced;
        }
        write_atomic(
            &path,
            armor::encode(armor::Kind::PublicIdentity, &public.to_bytes()).as_bytes(),
            false,
        )?;
        Ok(outcome)
    }

    pub fn contact(&self, name: &str) -> Result<PublicIdentity> {
        let path = self.path("contacts", name, "pub")?;
        if !path.exists() {
            bail!("unknown contact {name:?} (import their public identity first)");
        }
        let text =
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        PublicIdentity::from_bytes(&armor::decode(armor::Kind::PublicIdentity, &text)?)
            .with_context(|| format!("loading {}", path.display()))
    }

    pub fn contacts(&self) -> Result<Vec<PublicIdentity>> {
        self.names("contacts", "pub")?
            .iter()
            .map(|n| self.contact(n))
            .collect()
    }

    pub fn directory(&self) -> Result<Directory> {
        let mut d = Directory::new();
        for c in self.contacts()? {
            d.insert(c);
        }
        Ok(d)
    }

    fn names(&self, dir: &str, ext: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(self.root.join(dir))? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) == Some(ext)
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                out.push(stem.to_owned());
            }
        }
        out.sort();
        Ok(out)
    }
}

/// Write via a temp file + rename so readers never see a half-written key.
pub fn write_atomic(path: &Path, data: &[u8], private: bool) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if private { 0o600 } else { 0o644 });
        }
        let _ = private; // only meaningful on unix
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn create_private_dir(path: &Path) -> Result<()> {
    if !path.exists() {
        fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Like OpenSSH: refuse to use a secret key others can read.
fn check_private_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            bail!(
                "permissions {:o} on {} are too open; secret identities must not be accessible \
                 by others (run `chmod 600 {}`)",
                mode & 0o777,
                path.display(),
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
