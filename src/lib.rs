//! Move a directory into Talaan, or out of it: read LDIF or LDAP, map entries from OpenLDAP,
//! 389-DS, FreeIPA or Active Directory, check them against Talaan's schema rules, report, and
//! write LDIF or LDAP.

pub mod ldap;
pub mod ldif;
pub mod map;

use base64::Engine;
use std::collections::BTreeMap;
use std::fmt::Write;
use talaan_core::{Entry, domain::entry::is_binary, domain::schema};

/// One entry as read: attribute names as written, values as bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub dn: String,
    pub attrs: Vec<(String, Vec<Vec<u8>>)>,
}

impl Record {
    pub fn new(dn: impl Into<String>) -> Self {
        Record {
            dn: dn.into(),
            attrs: vec![],
        }
    }

    pub fn get(&self, name: &str) -> Option<&Vec<Vec<u8>>> {
        self.attrs
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    pub fn first_str(&self, name: &str) -> Option<String> {
        self.get(name)?
            .first()
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }

    pub fn add(&mut self, name: &str, value: Vec<u8>) {
        match self
            .attrs
            .iter_mut()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            Some((_, vs)) => vs.push(value),
            None => self.attrs.push((name.to_string(), vec![value])),
        }
    }

    pub fn set(&mut self, name: &str, values: Vec<Vec<u8>>) {
        self.attrs.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        if !values.is_empty() {
            self.attrs.push((name.to_string(), values));
        }
    }

    pub fn has_class(&self, c: &str) -> bool {
        self.get("objectClass")
            .is_some_and(|vs| vs.iter().any(|v| v.eq_ignore_ascii_case(c.as_bytes())))
    }

    /// As a Talaan entry: binary attributes base64, the rest UTF-8.
    pub fn to_entry(&self) -> Result<Entry, String> {
        let mut e = Entry::new(self.dn.clone());
        for (name, values) in &self.attrs {
            let vs: Result<Vec<String>, String> = values
                .iter()
                .map(|v| {
                    if is_binary(name) {
                        Ok(base64::engine::general_purpose::STANDARD.encode(v))
                    } else {
                        String::from_utf8(v.clone())
                            .map_err(|_| format!("{name} has a value that is not UTF-8"))
                    }
                })
                .collect();
            e.set(name, vs?);
        }
        Ok(e)
    }
}

/// Talaan's own check, as the server would run it on add (with the person superclass that the
/// server adds for inetOrgPerson and organizationalPerson).
pub fn check(r: &Record) -> Result<(), String> {
    let mut e = r.to_entry()?;
    if (r.has_class("inetOrgPerson") || r.has_class("organizationalPerson"))
        && !r.has_class("person")
    {
        let mut oc = e
            .get("objectClass")
            .map(<[String]>::to_vec)
            .unwrap_or_default();
        oc.push("person".into());
        e.set("objectClass", oc);
    }
    if e.get("objectClass").is_none() {
        return Err("no objectClass".into());
    }
    schema::check(&e)
}

/// How a stored password will fare in Talaan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fate {
    /// Talaan's own hash.
    Kept,
    /// Verified by Talaan 0.4.0 or later (built with legacy hashes), then upgraded at login.
    Upgraded,
    /// Plain text in the source: Talaan hashes it on import.
    Hashed,
    /// A scheme Talaan will not verify (weak or unknown): the user needs a new password.
    Reset,
}

/// What happens to a stored `userPassword` value in Talaan 0.4.0+ (built with legacy hashes,
/// the default): Talaan's own scheme detection, work-factor caps included.
pub fn password_scheme(v: &[u8]) -> (String, Fate) {
    let s = String::from_utf8_lossy(v);
    match talaan_core::domain::password::scheme(&s) {
        // Talaan's own scheme; an {ARGON2} hash over Talaan's cost ceiling is refused on import
        // and never verifies, so it needs a new password.
        Some(sc) if !sc.legacy && talaan_core::domain::password::within_cost_limits(&s) => {
            (format!("{{{}}}", sc.name), Fate::Kept)
        }
        Some(sc) if !sc.legacy => (format!("{{{}}}", sc.name), Fate::Reset),
        Some(sc) if sc.supported => (format!("{{{}}}", sc.name), Fate::Upgraded),
        Some(sc) => (format!("{{{}}}", sc.name), Fate::Reset),
        // An unknown {tag}: Talaan would take it as a plain-text password, so the old one is lost.
        None if s.starts_with('{') && s.contains('}') => (
            s[..=s.find('}').unwrap_or(0)].to_ascii_uppercase(),
            Fate::Reset,
        ),
        None => ("plain text".into(), Fate::Hashed),
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub read: usize,
    pub classes: BTreeMap<String, usize>,
    pub refused: Vec<(String, String)>,
    pub passwords: BTreeMap<(Fate, String), usize>,
    pub users_without_password: usize,
    pub mapped: map::Mapped,
    pub ad: bool,
    /// Entries marked `pwdReset: TRUE` (OpenLDAP ppolicy's "must change at next login"), which
    /// Talaan 0.6.0 enforces.
    pub pwd_reset: Vec<String>,
    /// Marks removed by --clear-pwd-reset.
    pub pwd_reset_cleared: usize,
}

/// `pwdReset: TRUE` (any case): the account must change its password at the next login.
pub fn pwd_reset_marked(rec: &Record) -> bool {
    rec.get("pwdReset")
        .is_some_and(|vs| vs.iter().any(|v| v.eq_ignore_ascii_case(b"TRUE")))
}

/// --clear-pwd-reset: drop `pwdReset` from every entry; returns how many were marked TRUE.
pub fn clear_pwd_reset(m: &mut map::Mapped) -> usize {
    let mut n = 0;
    for rec in &mut m.records {
        if pwd_reset_marked(rec) {
            n += 1;
        }
        rec.set("pwdReset", vec![]);
    }
    n
}

impl Report {
    pub fn new(read: usize, mapped: map::Mapped, ad: bool) -> Self {
        let mut r = Report {
            read,
            ad,
            ..Default::default()
        };
        for rec in &mapped.records {
            let class = [
                "inetOrgPerson",
                "groupOfNames",
                "groupOfUniqueNames",
                "posixGroup",
                "organizationalUnit",
                "posixAccount",
            ]
            .iter()
            .find(|c| rec.has_class(c))
            .map(|c| c.to_string())
            .unwrap_or_else(|| "other".into());
            *r.classes.entry(class).or_default() += 1;
            if let Err(e) = check(rec) {
                r.refused.push((rec.dn.clone(), e));
            }
            let person = rec.has_class("inetOrgPerson")
                || rec.has_class("posixAccount")
                || rec.has_class("person");
            if pwd_reset_marked(rec) {
                r.pwd_reset.push(rec.dn.clone());
            }
            match rec.get("userPassword") {
                Some(vs) => {
                    for v in vs {
                        let (name, fate) = password_scheme(v);
                        *r.passwords.entry((fate, name)).or_default() += 1;
                    }
                }
                None if person => r.users_without_password += 1,
                None => {}
            }
        }
        r.mapped = mapped;
        r
    }

    /// Anything that would make a real run fail or produce something the user did not mean.
    pub fn blocking(&self) -> bool {
        !self.refused.is_empty() || !self.mapped.collisions.is_empty()
    }

    pub fn text(&self) -> String {
        let mut o = String::new();
        let m = &self.mapped;
        let _ = writeln!(
            o,
            "Read {} entries; {} to write.",
            self.read,
            m.records.len()
        );
        for (c, n) in &self.classes {
            let _ = writeln!(o, "  {n:>6}  {c}");
        }
        if !m.skipped.is_empty() {
            let _ = writeln!(o, "Left behind:");
            for (why, n) in &m.skipped {
                let _ = writeln!(o, "  {n:>6}  {why}");
            }
        }
        if !self.refused.is_empty() {
            let _ = writeln!(
                o,
                "REFUSED by Talaan's schema rules ({}):",
                self.refused.len()
            );
            for (d, why) in self.refused.iter().take(50) {
                let _ = writeln!(o, "  {d}: {why}");
            }
        }
        if !m.collisions.is_empty() {
            let _ = writeln!(o, "DN COLLISIONS after mapping ({}):", m.collisions.len());
            for (new, olds) in &m.collisions {
                let _ = writeln!(o, "  {new} <- {}", olds.join(" | "));
            }
        }
        if !m.dangling.is_empty() {
            let _ = writeln!(
                o,
                "Members and references dropped because their entry is not migrated ({}):",
                m.dangling.len()
            );
            for (g, v) in m.dangling.iter().take(20) {
                let _ = writeln!(o, "  {g}: {v}");
            }
        }
        if !m.dropped_attributes.is_empty() {
            let _ = writeln!(o, "Attributes not carried over (values):");
            for (a, n) in &m.dropped_attributes {
                let _ = writeln!(o, "  {n:>6}  {a}");
            }
        }
        let _ = writeln!(o, "Passwords:");
        for ((fate, name), n) in &self.passwords {
            let what = match fate {
                Fate::Kept => "kept (Talaan's own hash)",
                Fate::Upgraded => "kept; needs Talaan 0.4.0+, upgraded to Argon2id at first login",
                Fate::Hashed => "plain text in the source; hashed on import",
                Fate::Reset => "NOT usable in Talaan; these users need a new password",
            };
            let _ = writeln!(o, "  {n:>6}  {name}: {what}");
        }
        if self.users_without_password > 0 {
            let why = if self.ad {
                " (Active Directory never hands out password hashes)"
            } else {
                ""
            };
            let _ = writeln!(
                o,
                "  {:>6}  users without a password{why}: set one after the migration",
                self.users_without_password
            );
        }
        if !self.pwd_reset.is_empty() {
            let _ = writeln!(
                o,
                "Must change password at next login (pwdReset: TRUE) on {} entries:",
                self.pwd_reset.len()
            );
            for d in self.pwd_reset.iter().take(20) {
                let _ = writeln!(o, "  {d}");
            }
            if self.pwd_reset.len() > 20 {
                let _ = writeln!(o, "  ... and {} more", self.pwd_reset.len() - 20);
            }
            let _ = writeln!(
                o,
                "  Talaan 0.6.0 enforces this mark: their password still works, but they must change it before they can do\n  \
                 anything else over LDAP. SSSD logins still let them in without asking; nss-pam-ldapd (nslcd) logins\n  \
                 fail until they change it. To migrate them without the mark, run again with --clear-pwd-reset (or\n  \
                 delete pwdReset from those entries in the source). See \"Check these first\" in \"Upgrading to\n  \
                 0.6.0\": https://talaan-dev.github.io/docs/install/upgrading-to-0.6.0.html"
            );
        }
        if self.pwd_reset_cleared > 0 {
            let _ = writeln!(
                o,
                "pwdReset: TRUE cleared on {} entries (--clear-pwd-reset): those users sign in as before.",
                self.pwd_reset_cleared
            );
        }
        if m.nested_groups {
            let _ = writeln!(
                o,
                "Groups contain groups: turn on [schema] nested_groups in Talaan so memberOf and access rules follow them."
            );
        }
        let _ = writeln!(
            o,
            "{}",
            if self.blocking() {
                "Result: NOT ready (fix the refused entries or collisions first)."
            } else {
                "Result: ready."
            }
        );
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_fates() {
        assert_eq!(
            password_scheme(b"{SSHA}abc"),
            ("{SSHA}".into(), Fate::Upgraded)
        );
        assert_eq!(password_scheme(b"{crypt}$6$s$h").1, Fate::Upgraded);
        assert_eq!(password_scheme(b"{CRYPT}$1$md5").1, Fate::Reset);
        assert_eq!(password_scheme(b"{MD5}x").1, Fate::Reset);
        assert_eq!(password_scheme(b"{ARGON2}$argon2id$x").1, Fate::Reset);
        assert_eq!(password_scheme(b"secret").1, Fate::Hashed);
        // Over Talaan's work-factor caps: never verifies, so a new password is needed.
        assert_eq!(
            password_scheme(b"{PBKDF2-SHA512}4294967295$AA$AA").1,
            Fate::Reset
        );
        assert_eq!(
            password_scheme(b"{PBKDF2-SHA256}29000$AA$AA").1,
            Fate::Upgraded
        );
        assert_eq!(
            password_scheme(b"{CRYPT}$6$rounds=999999999$s$h").1,
            Fate::Reset
        );
        assert_eq!(
            password_scheme(b"{CRYPT}$6$rounds=5000$s$h").1,
            Fate::Upgraded
        );
        assert_eq!(
            password_scheme(b"{CRYPT}$2b$31$xxxxxxxxxxxxxxxxxxxxxx").1,
            Fate::Reset
        );
        assert_eq!(
            password_scheme(b"{CRYPT}$2b$12$xxxxxxxxxxxxxxxxxxxxxx").1,
            Fate::Upgraded
        );
        assert_eq!(password_scheme(b"{UNSUPPORTED}CLEARTEXT").1, Fate::Reset);
    }

    #[test]
    fn schema_check_matches_the_server() {
        let mut r = Record::new("uid=a,ou=people,dc=x");
        r.set("objectClass", vec![b"inetOrgPerson".to_vec()]);
        r.set("cn", vec![b"A".to_vec()]);
        assert!(
            check(&r).unwrap_err().contains("sn"),
            "inetOrgPerson is a person, so sn is required"
        );
        r.set("sn", vec![b"A".to_vec()]);
        assert!(check(&r).is_ok());
        r.set("uidNumber", vec![b"ten".to_vec()]);
        assert!(check(&r).is_err(), "syntax check");
    }

    #[test]
    fn pwd_reset_marks_are_reported_and_can_be_cleared() {
        let rec = |dn: &str, v: Option<&str>| {
            let mut r = Record::new(dn);
            r.add("objectClass", b"inetOrgPerson".to_vec());
            // A valid person (cn, sn), so nothing else makes the report blocking.
            r.add("cn", b"A Person".to_vec());
            r.add("sn", b"Person".to_vec());
            if let Some(v) = v {
                r.add("pwdReset", v.as_bytes().to_vec());
            }
            r
        };
        let records = vec![
            rec("uid=a,dc=x", Some("TRUE")),
            rec("uid=b,dc=x", Some("true")),
            rec("uid=c,dc=x", Some("FALSE")),
            rec("uid=d,dc=x", None),
        ];
        let mapped = || map::Mapped {
            records: records.clone(),
            ..Default::default()
        };
        let r = Report::new(4, mapped(), false);
        assert_eq!(r.pwd_reset, ["uid=a,dc=x", "uid=b,dc=x"]);
        let t = r.text();
        assert!(t.contains("(pwdReset: TRUE) on 2 entries"), "{t}");
        assert!(
            t.contains("--clear-pwd-reset") && t.contains("Check these first"),
            "{t}"
        );
        assert!(!r.blocking(), "a warning, not a refusal");
        // --clear-pwd-reset: the marks go (FALSE too, which means nothing), and the report says so.
        let mut m = mapped();
        assert_eq!(clear_pwd_reset(&mut m), 2);
        assert!(m.records.iter().all(|r| r.get("pwdReset").is_none()));
        let mut r = Report::new(4, m, false);
        r.pwd_reset_cleared = 2;
        let t = r.text();
        assert!(
            !t.contains("Must change password") && t.contains("cleared on 2 entries"),
            "{t}"
        );
    }
}

#[cfg(test)]
mod argon2_ceiling_tests {
    use super::*;

    #[test]
    fn argon2_over_the_ceiling_is_reset() {
        // The default cost (talaan-core's floor) is what a build without configure_argon2 makes.
        let ok = talaan_core::domain::password::hash("secret");
        assert!(ok.contains("m=19456,t=2,p=1"), "{ok}");
        assert_eq!(password_scheme(ok.as_bytes()).1, Fate::Kept);
        // 2 GiB of memory per check: past MAX (1 GiB), so Talaan refuses the import.
        let big = ok.replacen("m=19456", "m=2097152", 1);
        assert_eq!(password_scheme(big.as_bytes()).1, Fate::Reset);
    }
}
