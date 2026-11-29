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
    /// Replace the attributes of entries that already exist (default: skip them).
    #[arg(long)]
    update: bool,
    /// Read, map, check and report; write nothing.
    #[arg(long)]
    dry_run: bool,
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
    let mapped = map::map(records, cli.source, &mapping);
    let report = Report::new(read, mapped, cli.source == map::Preset::Ad);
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
        };
        let w = ldap::write(&dst, records, cli.update)?;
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
        std::fs::write(&to, ldif::write(records)).map_err(|e| format!("{to}: {e}"))?;
        eprintln!("Wrote {} entries to {to}.", records.len());
        Ok(true)
    }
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
