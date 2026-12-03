use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;
use talaan_migrate::{Report, ldap, ldif, map};

/// Move a directory into Talaan, or out of it.
///
/// Examples:
///   talaan-migrate --from old.ldif --suffix-map dc=corp,dc=com dc=example,dc=org --dry-run
///   talaan-migrate --from ldaps://dc1.corp.com --source ad --base dc=corp,dc=com \
///       --bind-dn 'CN=svc,CN=Users,DC=corp,DC=com' --password-file ad.pw \
///       --suffix-map dc=corp,dc=com dc=example,dc=org \
///       --to ldap://talaan:389 --to-bind-dn cn=admin,dc=example,dc=org --to-password-file talaan.pw
///   talaan-migrate --from ldap://talaan:389 --base dc=example,dc=org --bind-dn ... --to dump.ldif
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// An LDIF file, or an ldap:// / ldaps:// URL.
    #[arg(long)]
    from: String,
    /// Where to search when --from is a server.
    #[arg(long)]
    base: Option<String>,
    #[arg(long)]
    bind_dn: Option<String>,
    /// File holding the source password (never give it on the command line).
    #[arg(long)]
    password_file: Option<PathBuf>,
    /// StartTLS on an ldap:// source.
    #[arg(long)]
    starttls: bool,
    /// Trust this CA (PEM) for the source's TLS, e.g. an internal AD or FreeIPA CA.
    #[arg(long)]
    ca_file: Option<PathBuf>,
    /// What the source is.
    #[arg(long, value_enum, default_value = "generic")]
    source: map::Preset,
    /// Replace a suffix: --suffix-map OLD NEW.
    #[arg(long, num_args = 2, value_names = ["OLD", "NEW"])]
    suffix_map: Vec<String>,
    /// Replace an RDN sequence anywhere in DNs: --map-container OLD NEW (repeatable).
    #[arg(long, num_args = 2, value_names = ["OLD", "NEW"])]
    map_container: Vec<String>,
    /// An LDIF file, or an ldap:// / ldaps:// URL. Not needed with --dry-run.
    #[arg(long)]
    to: Option<String>,
    #[arg(long)]
    to_bind_dn: Option<String>,
    #[arg(long)]
    to_password_file: Option<PathBuf>,
    #[arg(long)]
    to_starttls: bool,
    /// Trust this CA (PEM) for the target's TLS.
    #[arg(long)]
    to_ca_file: Option<PathBuf>,
    /// Do not follow referrals from the target. By default a cluster follower's referral to its
    /// leader is followed: never to a less protected connection, at most 3 hops.
    #[arg(long)]
    no_follow_referrals: bool,
    /// Replace the attributes of entries that already exist (default: skip them). Passwords are
    /// left alone unless --update-passwords is given.
    #[arg(long)]
    update: bool,
    /// With --update, also replace userPassword (undoes password changes made in Talaan).
    #[arg(long, requires = "update")]
    update_passwords: bool,
    /// Overwrite an existing --to LDIF file.
    #[arg(long)]
    force: bool,
    /// Read, map, check and report; write nothing.
    #[arg(long)]
    dry_run: bool,
    /// Drop `pwdReset` (OpenLDAP ppolicy's "must change at next login") from every entry:
    /// Talaan 0.6.0 enforces it, so marked users must change their password first.
    #[arg(long)]
    clear_pwd_reset: bool,
}

fn is_url(s: &str) -> bool {
    s.starts_with("ldap://") || s.starts_with("ldaps://")
}

fn secret(p: &Option<PathBuf>) -> Result<Option<String>, String> {
    p.as_ref()
        .map(|p| {
            std::fs::read_to_string(p)
                .map(|s| s.trim_end_matches(['\n', '\r']).to_string())
                .map_err(|e| format!("{}: {e}", p.display()))
        })
        .transpose()
}

fn run(cli: Cli) -> Result<bool, String> {
    let records = if is_url(&cli.from) {
        let base = cli
            .base
            .as_deref()
            .ok_or("--base is required with an LDAP source")?;
        let src = ldap::Server {
            url: cli.from.clone(),
            bind_dn: cli.bind_dn.clone(),
            password: secret(&cli.password_file)?,
            starttls: cli.starttls,
            ca_file: cli.ca_file.clone(),
            follow_referrals: true,
        };
        ldap::read(&src, base)?
    } else {
        let text = std::fs::read_to_string(&cli.from).map_err(|e| format!("{}: {e}", cli.from))?;
        ldif::parse(&text)?
    };
    let pair = |v: &[String]| {
        v.chunks(2)
            .map(|c| (c[0].clone(), c[1].clone()))
            .collect::<Vec<_>>()
    };
    let mapping = map::Mapping {
        suffix: pair(&cli.suffix_map).into_iter().next(),
        containers: pair(&cli.map_container),
    };
    let read = records.len();
    let mut mapped = map::map(records, cli.source, &mapping);
    let cleared = if cli.clear_pwd_reset {
        talaan_migrate::clear_pwd_reset(&mut mapped)
    } else {
        0
    };
    let mut report = Report::new(read, mapped, cli.source == map::Preset::Ad);
    report.pwd_reset_cleared = cleared;
    eprint!("{}", report.text());
    if cli.dry_run {
        return Ok(!report.blocking());
    }
    if report.blocking() {
        return Err("not writing: fix the refused entries or collisions (see above), or check with --dry-run".into());
    }
    let to = cli.to.ok_or("--to is required (or use --dry-run)")?;
    let records = &report.mapped.records;
    if is_url(&to) {
        let dst = ldap::Server {
            url: to,
            bind_dn: cli.to_bind_dn,
            password: secret(&cli.to_password_file)?,
            starttls: cli.to_starttls,
            ca_file: cli.to_ca_file,
            follow_referrals: !cli.no_follow_referrals,
        };
        let update = ldap::Update {
            existing: cli.update,
            passwords: cli.update_passwords,
        };
        let w = ldap::write(&dst, records, update)?;
        eprintln!(
            "Written: {} added, {} updated, {} already there (skipped), {} failed.",
            w.added,
            w.updated,
            w.skipped,
            w.failed.len()
        );
        for (d, why) in &w.failed {
            eprintln!("  FAILED {d}: {why}");
        }
        Ok(w.failed.is_empty())
    } else {
        write_private(&to, &ldif::write(records), cli.force)?;
        if records.iter().any(|r| r.get("userPassword").is_some()) {
            eprintln!(
                "{to} contains password hashes: keep it as safe as the server, and delete it when done."
            );
        }
        eprintln!("Wrote {} entries to {to}.", records.len());
        Ok(true)
    }
}

/// Write a file only its owner can read (it may hold password hashes); never replace one unless
/// asked.
fn write_private(path: &str, text: &str, force: bool) -> Result<(), String> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true);
    if force {
        o.create(true).truncate(true);
    } else {
        o.create_new(true);
    }
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => format!("{path} exists; give --force to replace it"),
        _ => format!("{path}: {e}"),
    })?;
    // A replaced file keeps its old mode: tighten it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{path}: {e}"))?;
    }
    f.write_all(text.as_bytes())
        .map_err(|e| format!("{path}: {e}"))
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("talaan-migrate: {e}");
            ExitCode::from(2)
        }
    }
}
