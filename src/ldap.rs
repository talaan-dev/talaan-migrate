//! Reading from and writing to LDAP servers.

use crate::Record;
use ldap3::{
    LdapConn, LdapConnSettings, LdapResult, Mod, Scope, SearchEntry, adapters::PagedResults,
};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const OP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct Server {
    pub url: String,
    pub bind_dn: Option<String>,
    pub password: Option<String>,
    pub starttls: bool,
    /// Trust only this CA (PEM) for ldaps/StartTLS, e.g. an AD or FreeIPA internal CA.
    pub ca_file: Option<PathBuf>,
    /// Follow referrals (a cluster follower naming its leader).
    pub follow_referrals: bool,
}

/// A rustls config that trusts the certificates in `path` and nothing else.
fn tls_config(path: &PathBuf) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(path).map_err(|e| format!("{}: {e}", path.display()))? {
        let c = c.map_err(|e| format!("{}: {e}", path.display()))?;
        roots
            .add(c)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if roots.is_empty() {
        return Err(format!("{}: no certificates", path.display()));
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn connect(s: &Server, url: &str) -> Result<LdapConn, String> {
    let mut settings = LdapConnSettings::new()
        .set_conn_timeout(Duration::from_secs(10))
        .set_starttls(s.starttls && url.starts_with("ldap://"));
    if let Some(ca) = &s.ca_file {
        settings = settings.set_config(tls_config(ca)?);
    }
    let mut c = LdapConn::with_settings(settings, url).map_err(|e| format!("{url}: {e}"))?;
    if let (Some(dn), Some(pw)) = (&s.bind_dn, &s.password) {
        c.with_timeout(OP_TIMEOUT)
            .simple_bind(dn, pw)
            .map_err(|e| format!("{url}: bind: {e}"))?
            .success()
            .map_err(|e| format!("{url}: bind as {dn}: {e}"))?;
    }
    Ok(c)
}

/// Every entry under `base` (user attributes), with paged results.
pub fn read(s: &Server, base: &str) -> Result<Vec<Record>, String> {
    let mut c = connect(s, &s.url)?;
    let mut search = c
        .streaming_search_with(
            PagedResults::new(500),
            base,
            Scope::Subtree,
            "(objectClass=*)",
            vec!["*"],
        )
        .map_err(|e| format!("search {base}: {e}"))?;
    let mut out = Vec::new();
    while let Some(e) = search.next().map_err(|e| format!("search {base}: {e}"))? {
        let e = SearchEntry::construct(e);
        let mut r = Record::new(e.dn);
        for (name, values) in e.attrs {
            r.set(&name, values.into_iter().map(String::into_bytes).collect());
        }
        for (name, values) in e.bin_attrs {
            r.set(&name, values);
        }
        out.push(r);
    }
    search
        .result()
        .success()
        .map_err(|e| format!("search {base}: {e}"))?;
    let _ = c.unbind();
    Ok(out)
}

#[derive(Debug, Default)]
pub struct Written {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
    pub failed: Vec<(String, String)>,
}

/// The scheme, host and port of an LDAP URL (a referral may carry a DN after them).
fn server_of(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("ldap", url));
    format!("{scheme}://{}", rest.split('/').next().unwrap_or(rest))
}

fn attrs(r: &Record) -> Vec<(Vec<u8>, HashSet<Vec<u8>>)> {
    r.attrs
        .iter()
        .map(|(n, vs)| (n.clone().into_bytes(), vs.iter().cloned().collect()))
        .collect()
}

/// Add every record in order. Existing entries are skipped, or with `update` get the given
/// attributes replaced. A referral (a cluster follower) moves to the leader; `busy` is retried
/// with a growing pause. Re-running continues where an interrupted run stopped.
/// Is `to` at least as protected as `from`? (ldaps, or ldap with StartTLS, never down to plain.)
fn not_weaker(s: &Server, from: &str, to: &str) -> bool {
    let protected = |u: &str| u.starts_with("ldaps://") || (u.starts_with("ldap://") && s.starttls);
    !protected(from) || protected(to)
}

/// What `--update` replaces on an existing entry: never `userPassword` unless asked, so a second
/// run does not undo passwords people changed in Talaan since the first.
fn update_mods(r: &Record, passwords: bool) -> Vec<Mod<Vec<u8>>> {
    attrs(r)
        .into_iter()
        .filter(|(n, _)| passwords || !n.eq_ignore_ascii_case(b"userPassword"))
        .map(|(n, v)| Mod::Replace(n, v))
        .collect()
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Update {
    pub existing: bool,
    pub passwords: bool,
}

pub fn write(s: &Server, records: &[Record], update: Update) -> Result<Written, String> {
    let mut url = s.url.clone();
    let mut c = connect(s, &url)?;
    let mut w = Written::default();
    for r in records {
        let mut tries = 0;
        loop {
            tries += 1;
            let res: Result<LdapResult, _> = c.with_timeout(OP_TIMEOUT).add(&r.dn, attrs(r));
            let res = match res {
                Ok(res) => res,
                Err(e) => {
                    w.failed.push((r.dn.clone(), e.to_string()));
                    break;
                }
            };
            match res.rc {
                0 => w.added += 1,
                68 if update.existing => {
                    let mods = update_mods(r, update.passwords);
                    match c
                        .with_timeout(OP_TIMEOUT)
                        .modify(&r.dn, mods)
                        .map(|m| m.success())
                    {
                        Ok(Ok(_)) => w.updated += 1,
                        Ok(Err(e)) => w.failed.push((r.dn.clone(), format!("update: {e}"))),
                        Err(e) => w.failed.push((r.dn.clone(), format!("update: {e}"))),
                    }
                }
                68 => w.skipped += 1,
                10 if s.follow_referrals && tries <= 3 => {
                    let Some(to) = res.refs.first() else {
                        w.failed
                            .push((r.dn.clone(), "referral without a URL".into()));
                        break;
                    };
                    let next = server_of(to);
                    if !not_weaker(s, &url, &next) {
                        return Err(format!(
                            "{url} refers to {next}, which is not protected like {url}; not sending the password there"
                        ));
                    }
                    eprintln!("following a referral to {next}");
                    url = next;
                    c = connect(s, &url)?;
                    continue;
                }
                51 if tries <= 5 => {
                    std::thread::sleep(Duration::from_secs(tries as u64));
                    continue;
                }
                rc => w
                    .failed
                    .push((r.dn.clone(), format!("result {rc}: {}", res.text))),
            }
            break;
        }
    }
    let _ = c.unbind();
    Ok(w)
}

#[cfg(test)]
mod tests {
    #[test]
    fn referrals_never_weaken_the_transport() {
        let s = |url: &str, starttls| super::Server {
            url: url.into(),
            bind_dn: None,
            password: None,
            starttls,
            ca_file: None,
            follow_referrals: true,
        };
        assert!(!super::not_weaker(
            &s("ldaps://a:636", false),
            "ldaps://a:636",
            "ldap://b:389"
        ));
        assert!(super::not_weaker(
            &s("ldaps://a:636", false),
            "ldaps://a:636",
            "ldaps://b:636"
        ));
        assert!(
            super::not_weaker(&s("ldap://a", true), "ldap://a", "ldap://b"),
            "StartTLS stays on"
        );
        assert!(super::not_weaker(
            &s("ldap://a", false),
            "ldap://a",
            "ldap://b"
        ));
    }

    #[test]
    fn update_leaves_passwords_alone() {
        let mut r = crate::Record::new("uid=a,dc=x");
        r.add("cn", b"A".to_vec());
        r.add("userPassword", b"{SSHA}x".to_vec());
        assert_eq!(super::update_mods(&r, false).len(), 1);
        assert_eq!(super::update_mods(&r, true).len(), 2);
    }

    #[test]
    fn referral_urls() {
        assert_eq!(
            super::server_of("ldap://talaan-1.h.svc:3389/dc=x??sub"),
            "ldap://talaan-1.h.svc:3389"
        );
        assert_eq!(super::server_of("ldaps://a:636"), "ldaps://a:636");
    }
}
