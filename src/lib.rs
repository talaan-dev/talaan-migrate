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

/// The scheme of a stored `userPassword` value and what happens to it.
// shortcut: mirrors talaan-core's password::scheme() from its legacy-hashes work; switch to that
// function once core 0.4.0 is released.
pub fn password_scheme(v: &[u8]) -> (String, Fate) {
    let s = String::from_utf8_lossy(v);
    let Some(tag) = s
        .strip_prefix('{')
        .and_then(|r| r.split_once('}'))
        .map(|(t, _)| t.to_ascii_uppercase())
    else {
        return ("plain text".into(), Fate::Hashed);
    };
    let rest = &s[tag.len() + 2..];
    // Talaan's work-factor caps: above them a hash never verifies (it would tie up the server).
    let cost_ok = || -> bool {
        match tag.as_str() {
            "PBKDF2" | "PBKDF2-SHA1" | "PBKDF2-SHA256" | "PBKDF2-SHA512" => rest
                .split('$')
                .next()
                .and_then(|r| r.parse::<u64>().ok())
                .is_some_and(|r| (1..=2_000_000).contains(&r)),
            "PBKDF2_SHA256" => base64::engine::general_purpose::STANDARD
                .decode(rest.trim())
                .ok()
                .and_then(|b| {
                    b.get(..4)
                        .map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]))
                })
                .is_some_and(|r| (1..=2_000_000).contains(&r)),
            "CRYPT" if rest.starts_with("$2") => rest
                .get(4..6)
                .and_then(|c| c.parse::<u32>().ok())
                .is_some_and(|c| c <= 16),
            "CRYPT" => rest
                .split('$')
                .nth(2)
                .and_then(|p| p.strip_prefix("rounds="))
                .is_none_or(|r| r.parse::<u64>().is_ok_and(|r| r <= 5_000_000)),
            _ => true,
        }
    };
    let fate = match tag.as_str() {
        "ARGON2" => Fate::Kept,
        "SSHA" | "SSHA256" | "SSHA384" | "SSHA512" | "SHA" | "SHA256" | "SHA384" | "SHA512"
        | "PBKDF2" | "PBKDF2-SHA1" | "PBKDF2-SHA256" | "PBKDF2-SHA512" | "PBKDF2_SHA256"
            if cost_ok() =>
        {
            Fate::Upgraded
        }
        "CRYPT"
            if ["$6$", "$5$", "$2a", "$2b", "$2y"]
                .iter()
                .any(|p| rest.starts_with(p))
                && cost_ok() =>
        {
            Fate::Upgraded
        }
        _ => Fate::Reset,
    };
    let name = if tag == "CRYPT" {
        format!("CRYPT {}", rest.get(..3).unwrap_or(""))
    } else {
        tag
    };
    (format!("{{{name}}}"), fate)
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
        assert_eq!(password_scheme(b"{ARGON2}$argon2id$x").1, Fate::Kept);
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
}
