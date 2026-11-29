//! Turning another directory's entries into Talaan's: presets per source, suffix and container
//! mapping, and DN-valued attributes rewritten to match.

use crate::Record;
use std::collections::{BTreeMap, HashMap};
use talaan_core::domain::dn;

#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum)]
pub enum Preset {
    Generic,
    Openldap,
    #[value(name = "389ds")]
    Ds389,
    Freeipa,
    Ad,
}

#[derive(Debug, Clone, Default)]
pub struct Mapping {
    /// (old suffix, new suffix).
    pub suffix: Option<(String, String)>,
    /// (old RDN sequence, new RDN sequence), e.g. ("cn=users,cn=accounts", "ou=people").
    pub containers: Vec<(String, String)>,
}

/// Attributes whose values are DNs of other entries; rewritten with the entries.
const DN_VALUED: &[&str] = &[
    "member",
    "uniquemember",
    "manager",
    "owner",
    "seealso",
    "secretary",
    "roleoccupant",
];

/// Kept by the source server, not data: Talaan keeps its own.
const OPERATIONAL: &[&str] = &[
    "entryuuid",
    "entrycsn",
    "createtimestamp",
    "modifytimestamp",
    "creatorsname",
    "modifiersname",
    "structuralobjectclass",
    "subschemasubentry",
    "hassubordinates",
    "numsubordinates",
    "entrydn",
    "memberof",
    "contextcsn",
    "nsuniqueid",
    "aci",
    "nsroledn",
    "nsaccountlock",
    "pwdchangedtime",
    "pwdfailuretime",
    "passwordexpirationtime",
    "passwordallowchangetime",
    "passwordgraceusertime",
    "passwordretrycount",
    "retrycountresettime",
    "accountunlocktime",
    "memberofindirect",
];

/// The account is disabled (`pwdAccountLockedTime` with this value never expires).
pub const LOCKED_FOREVER: &str = "000001010000Z";

/// Object classes Talaan knows; FreeIPA's own classes are dropped.
const STANDARD_CLASSES: &[&str] = &[
    "top",
    "person",
    "organizationalperson",
    "inetorgperson",
    "posixaccount",
    "shadowaccount",
    "groupofnames",
    "groupofuniquenames",
    "posixgroup",
    "organizationalunit",
    "organization",
    "domain",
    "dcobject",
    "extensibleobject",
];

#[derive(Debug, Default)]
pub struct Mapped {
    /// Ready to write, parents before children and groups last.
    pub records: Vec<Record>,
    pub dropped_attributes: BTreeMap<String, usize>,
    pub skipped: BTreeMap<String, usize>,
    /// (group, member value) pairs dropped because the member was not migrated.
    pub dangling: Vec<(String, String)>,
    /// (new DN, the source DNs that map to it).
    pub collisions: Vec<(String, Vec<String>)>,
    pub nested_groups: bool,
}

fn norm(d: &str) -> String {
    dn::normalize(d).unwrap_or_else(|_| d.to_ascii_lowercase())
}

/// Replace a trailing or inner RDN sequence; keeps the original case of everything else.
fn rewrite(d: &str, m: &Mapping) -> String {
    let rdns: Vec<String> = dn::split_rdns(d)
        .into_iter()
        .map(|r| r.trim().to_string())
        .collect();
    let n: Vec<String> = rdns.iter().map(|r| norm(r)).collect();
    let mut rdns = rdns;
    let mut n = n;
    if let Some((old, new)) = &m.suffix {
        let old: Vec<String> = dn::split_rdns(old).into_iter().map(norm).collect();
        if n.len() >= old.len() && n[n.len() - old.len()..] == old[..] {
            let keep = n.len() - old.len();
            rdns.truncate(keep);
            n.truncate(keep);
            for r in dn::split_rdns(new) {
                rdns.push(r.trim().to_string());
                n.push(norm(r));
            }
        }
    }
    for (old, new) in &m.containers {
        let old: Vec<String> = dn::split_rdns(old).into_iter().map(norm).collect();
        if let Some(at) =
            (0..n.len()).find(|&i| n.len() - i >= old.len() && n[i..i + old.len()] == old[..])
        {
            let new: Vec<String> = dn::split_rdns(new)
                .into_iter()
                .map(|r| r.trim().to_string())
                .collect();
            rdns.splice(at..at + old.len(), new.iter().cloned());
            n.splice(at..at + old.len(), new.iter().map(|r| norm(r)));
        }
    }
    rdns.join(",")
}

/// objectGUID bytes as the usual GUID string (the first three fields are little-endian).
pub fn guid(b: &[u8]) -> Option<String> {
    let b: [u8; 16] = b.try_into().ok()?;
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

fn is_group(r: &Record) -> bool {
    ["groupofnames", "groupofuniquenames", "posixgroup", "group"]
        .iter()
        .any(|c| r.has_class(c))
}

fn drop_attrs(r: &mut Record, out: &mut Mapped, keep: impl Fn(&str) -> bool) {
    r.attrs.retain(|(name, values)| {
        let k = keep(&name.to_ascii_lowercase());
        if !k {
            *out.dropped_attributes.entry(name.clone()).or_default() += values.len();
        }
        k
    });
}

fn skip(out: &mut Mapped, why: &str) {
    *out.skipped.entry(why.to_string()).or_default() += 1;
}

/// Active Directory: users and groups become inetOrgPerson / groupOfNames under ou=people and
/// ou=groups of the new suffix; everything else is left behind (and counted).
fn from_ad(r: &Record, new_suffix: &str, out: &mut Mapped) -> Option<Record> {
    let s = |name: &str| r.first_str(name);
    let copy = |t: &mut Record, from: &str, to: &str| {
        if let Some(vs) = r.get(from) {
            t.set(to, vs.clone());
        }
    };
    let guid_attr = |t: &mut Record| {
        if let Some(g) = r
            .get("objectGUID")
            .and_then(|v| v.first())
            .and_then(|b| guid(b))
        {
            t.set("scimExternalId", vec![g.into_bytes()]);
        }
    };
    if r.has_class("computer") || r.has_class("foreignsecurityprincipal") {
        skip(out, "AD computers and foreign security principals");
        return None;
    }
    if r.has_class("user") && r.has_class("person") {
        let Some(sam) = s("sAMAccountName") else {
            skip(out, "AD users without sAMAccountName");
            return None;
        };
        let mut t = Record::new(format!(
            "uid={},ou=people,{new_suffix}",
            dn::escape_value(&sam)
        ));
        t.set(
            "objectClass",
            vec![b"top".to_vec(), b"inetOrgPerson".to_vec()],
        );
        t.set("uid", vec![sam.clone().into_bytes()]);
        t.set(
            "cn",
            vec![s("cn").unwrap_or_else(|| sam.clone()).into_bytes()],
        );
        t.set(
            "sn",
            vec![s("sn").unwrap_or_else(|| sam.clone()).into_bytes()],
        );
        for (from, to) in [
            ("givenName", "givenName"),
            ("mail", "mail"),
            ("displayName", "displayName"),
            ("telephoneNumber", "telephoneNumber"),
            ("mobile", "mobile"),
            ("title", "title"),
            ("description", "description"),
            ("department", "departmentNumber"),
            ("employeeID", "employeeNumber"),
            ("manager", "manager"),
            ("jpegPhoto", "jpegPhoto"),
        ] {
            copy(&mut t, from, to);
        }
        guid_attr(&mut t);
        let uac: u32 = s("userAccountControl")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if uac & 0x2 != 0 {
            t.set("pwdAccountLockedTime", vec![LOCKED_FOREVER.into()]);
        }
        count_dropped(r, &t, out);
        return Some(t);
    }
    if r.has_class("group") {
        let cn = s("cn").or_else(|| s("sAMAccountName"))?;
        let mut t = Record::new(format!(
            "cn={},ou=groups,{new_suffix}",
            dn::escape_value(&cn)
        ));
        t.set(
            "objectClass",
            vec![b"top".to_vec(), b"groupOfNames".to_vec()],
        );
        t.set("cn", vec![cn.into_bytes()]);
        copy(&mut t, "description", "description");
        copy(&mut t, "member", "member");
        copy(&mut t, "managedBy", "owner");
        guid_attr(&mut t);
        count_dropped(r, &t, out);
        return Some(t);
    }
    skip(
        out,
        "AD entries that are not users or groups (OUs, containers, domain objects)",
    );
    None
}

/// Count the source attributes an AD mapping did not carry over.
fn count_dropped(src: &Record, t: &Record, out: &mut Mapped) {
    let carried = [
        "samaccountname",
        "cn",
        "sn",
        "givenname",
        "mail",
        "displayname",
        "telephonenumber",
        "mobile",
        "title",
        "description",
        "department",
        "employeeid",
        "manager",
        "jpegphoto",
        "objectguid",
        "useraccountcontrol",
        "member",
        "managedby",
        "objectclass",
    ];
    for (name, values) in &src.attrs {
        if !carried.contains(&name.to_ascii_lowercase().as_str()) {
            *out.dropped_attributes.entry(name.clone()).or_default() += values.len();
        }
    }
    let _ = t;
}

pub fn map(records: Vec<Record>, preset: Preset, mapping: &Mapping) -> Mapped {
    let mut out = Mapped::default();
    let mut m = mapping.clone();
    if preset == Preset::Freeipa {
        m.containers
            .push(("cn=users,cn=accounts".into(), "ou=people".into()));
        m.containers
            .push(("cn=groups,cn=accounts".into(), "ou=groups".into()));
    }
    let old_suffix = m.suffix.as_ref().map(|(o, _)| norm(o));
    // AD flattens: the new suffix is the mapped one, or the source's own.
    let ad_suffix = m.suffix.as_ref().map(|(_, n)| n.clone());

    // 1. Preset per record: (source DN, record with its new DN).
    let mut mapped: Vec<(String, Record)> = Vec::new();
    for r in records {
        let src = r.dn.clone();
        let rn = norm(&src);
        if old_suffix.as_ref().is_some_and(|s| *s == rn) {
            skip(&mut out, "the source suffix entry (Talaan has its own)");
            continue;
        }
        let t = match preset {
            Preset::Ad => {
                let suffix = ad_suffix.clone().unwrap_or_else(|| {
                    // The DC part of the DN.
                    dn::split_rdns(&src)
                        .into_iter()
                        .filter(|x| norm(x).starts_with("dc="))
                        .collect::<Vec<_>>()
                        .join(",")
                });
                from_ad(&r, &suffix, &mut out)
            }
            Preset::Freeipa => {
                let inside = ["cn=users,cn=accounts,", "cn=groups,cn=accounts,"]
                    .iter()
                    .any(|c| rn.contains(c));
                if !inside {
                    skip(&mut out, "FreeIPA entries outside cn=users and cn=groups");
                    None
                } else {
                    let mut t = r.clone();
                    let locked = t
                        .first_str("nsAccountLock")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                    drop_attrs(&mut t, &mut out, |n| {
                        !(n.starts_with("ipa")
                            || n.starts_with("krb")
                            || n.starts_with("mep")
                            || OPERATIONAL.contains(&n))
                    });
                    let classes: Vec<Vec<u8>> = t.get("objectClass").cloned().unwrap_or_default();
                    let (keep, drop): (Vec<_>, Vec<_>) = classes.into_iter().partition(|c| {
                        STANDARD_CLASSES
                            .contains(&String::from_utf8_lossy(c).to_ascii_lowercase().as_str())
                    });
                    if !drop.is_empty() {
                        *out.dropped_attributes
                            .entry("objectClass (FreeIPA classes)".into())
                            .or_default() += drop.len();
                    }
                    t.set("objectClass", keep);
                    if locked {
                        t.set("pwdAccountLockedTime", vec![LOCKED_FOREVER.into()]);
                    }
                    t.dn = rewrite(&src, &m);
                    Some(t)
                }
            }
            Preset::Generic | Preset::Openldap | Preset::Ds389 => {
                let mut t = r.clone();
                let locked = t
                    .first_str("nsAccountLock")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                drop_attrs(&mut t, &mut out, |n| !OPERATIONAL.contains(&n));
                if locked {
                    t.set("pwdAccountLockedTime", vec![LOCKED_FOREVER.into()]);
                }
                t.dn = rewrite(&src, &m);
                Some(t)
            }
        };
        if let Some(t) = t {
            mapped.push((src, t));
        }
    }

    // 2. Old DN -> new DN, and collisions.
    let mut by_new: HashMap<String, Vec<String>> = HashMap::new();
    let mut dn_map: HashMap<String, String> = HashMap::new();
    for (src, t) in &mapped {
        dn_map.insert(norm(src), t.dn.clone());
        by_new.entry(norm(&t.dn)).or_default().push(src.clone());
    }
    for (new, olds) in by_new {
        if olds.len() > 1 {
            out.collisions.push((new, olds));
        }
    }
    out.collisions.sort();

    // 3. DN-valued attributes follow their entries; members that were not migrated are dropped.
    let group_dns: Vec<String> = mapped
        .iter()
        .filter(|(_, t)| is_group(t))
        .map(|(_, t)| norm(&t.dn))
        .collect();
    for (_, t) in mapped.iter_mut() {
        let me = t.dn.clone();
        for (name, values) in t.attrs.iter_mut() {
            if !DN_VALUED.contains(&name.to_ascii_lowercase().as_str()) {
                continue;
            }
            let mut kept = Vec::new();
            for v in values.drain(..) {
                let s = String::from_utf8_lossy(&v).to_string();
                match dn_map.get(&norm(&s)) {
                    Some(new) => {
                        if group_dns.contains(&norm(new))
                            && (name.eq_ignore_ascii_case("member")
                                || name.eq_ignore_ascii_case("uniqueMember"))
                        {
                            out.nested_groups = true;
                        }
                        kept.push(new.clone().into_bytes());
                    }
                    None => out.dangling.push((me.clone(), s)),
                }
            }
            *values = kept;
        }
        t.attrs.retain(|(_, v)| !v.is_empty());
    }

    // 4. Parents first, groups last (their members must exist).
    let mut records: Vec<Record> = mapped.into_iter().map(|(_, t)| t).collect();
    records.sort_by_key(|r| (is_group(r), dn::split_rdns(&r.dn).len()));
    out.records = records;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(d: &str, attrs: &[(&str, &[&str])]) -> Record {
        let mut r = Record::new(d);
        for (n, vs) in attrs {
            r.set(n, vs.iter().map(|v| v.as_bytes().to_vec()).collect());
        }
        r
    }

    #[test]
    fn suffix_and_container_rewrite_keeps_case() {
        let m = Mapping {
            suffix: Some(("dc=corp,dc=com".into(), "dc=example,dc=org".into())),
            containers: vec![("cn=users,cn=accounts".into(), "ou=people".into())],
        };
        assert_eq!(
            rewrite("uid=Juan,cn=users,cn=accounts,DC=Corp,DC=Com", &m),
            "uid=Juan,ou=people,dc=example,dc=org"
        );
        assert_eq!(
            rewrite("uid=x,ou=elsewhere,o=other", &m),
            "uid=x,ou=elsewhere,o=other"
        );
    }

    #[test]
    fn openldap_maps_members_and_reports_the_rest() {
        let m = Mapping {
            suffix: Some(("dc=corp,dc=com".into(), "dc=example,dc=org".into())),
            containers: vec![],
        };
        let input = vec![
            rec(
                "dc=corp,dc=com",
                &[("objectClass", &["domain"]), ("dc", &["corp"])],
            ),
            rec(
                "cn=devs,ou=groups,dc=corp,dc=com",
                &[
                    ("objectClass", &["groupOfNames"]),
                    ("cn", &["devs"]),
                    (
                        "member",
                        &[
                            "uid=juan,ou=people,dc=corp,dc=com",
                            "uid=gone,ou=people,dc=corp,dc=com",
                            "cn=ops,ou=groups,dc=corp,dc=com",
                        ],
                    ),
                ],
            ),
            rec(
                "cn=ops,ou=groups,dc=corp,dc=com",
                &[("objectClass", &["groupOfNames"]), ("cn", &["ops"])],
            ),
            rec(
                "uid=juan,ou=people,dc=corp,dc=com",
                &[
                    ("objectClass", &["inetOrgPerson"]),
                    ("uid", &["juan"]),
                    ("cn", &["J"]),
                    ("sn", &["D"]),
                    ("entryUUID", &["x"]),
                    ("nsAccountLock", &["TRUE"]),
                ],
            ),
        ];
        let out = map(input, Preset::Openldap, &m);
        assert_eq!(out.skipped.values().sum::<usize>(), 1, "the suffix entry");
        assert_eq!(
            out.records[0].dn, "uid=juan,ou=people,dc=example,dc=org",
            "non-groups first"
        );
        let devs = out
            .records
            .iter()
            .find(|r| r.dn.starts_with("cn=devs"))
            .unwrap();
        assert_eq!(devs.get("member").unwrap().len(), 2);
        assert_eq!(
            out.dangling,
            vec![(
                "cn=devs,ou=groups,dc=example,dc=org".into(),
                "uid=gone,ou=people,dc=corp,dc=com".into()
            )]
        );
        assert!(out.nested_groups, "devs has ops as a member");
        let juan = &out.records[0];
        assert!(juan.get("entryUUID").is_none());
        assert_eq!(
            juan.first_str("pwdAccountLockedTime").as_deref(),
            Some(LOCKED_FOREVER)
        );
        assert_eq!(out.dropped_attributes.get("entryUUID"), Some(&1));
    }

    #[test]
    fn active_directory_preset() {
        let guid_bytes: Vec<u8> = vec![
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let mut juan = rec(
            "CN=Juan Dela Cruz,OU=Staff,DC=corp,DC=com",
            &[
                (
                    "objectClass",
                    &["top", "person", "organizationalPerson", "user"],
                ),
                ("sAMAccountName", &["juan"]),
                ("cn", &["Juan Dela Cruz"]),
                ("sn", &["Dela Cruz"]),
                ("givenName", &["Juan"]),
                ("mail", &["juan@corp.com"]),
                ("userAccountControl", &["514"]),
                ("whenCreated", &["20200101000000.0Z"]),
            ],
        );
        juan.set("objectGUID", vec![guid_bytes]);
        let input = vec![
            juan,
            rec(
                "CN=Engineers,OU=Groups,DC=corp,DC=com",
                &[
                    ("objectClass", &["top", "group"]),
                    ("cn", &["Engineers"]),
                    (
                        "member",
                        &[
                            "CN=Juan Dela Cruz,OU=Staff,DC=corp,DC=com",
                            "CN=PC1,CN=Computers,DC=corp,DC=com",
                        ],
                    ),
                ],
            ),
            rec(
                "CN=PC1,CN=Computers,DC=corp,DC=com",
                &[("objectClass", &["top", "person", "user", "computer"])],
            ),
            rec(
                "OU=Staff,DC=corp,DC=com",
                &[("objectClass", &["organizationalUnit"])],
            ),
        ];
        let m = Mapping {
            suffix: Some(("dc=corp,dc=com".into(), "dc=example,dc=org".into())),
            containers: vec![],
        };
        let out = map(input, Preset::Ad, &m);
        let u = &out.records[0];
        assert_eq!(u.dn, "uid=juan,ou=people,dc=example,dc=org");
        assert_eq!(
            u.first_str("scimExternalId").as_deref(),
            Some("00112233-4455-6677-8899-aabbccddeeff")
        );
        assert_eq!(
            u.first_str("pwdAccountLockedTime").as_deref(),
            Some(LOCKED_FOREVER),
            "514 = disabled"
        );
        assert!(u.has_class("inetOrgPerson"));
        let g = &out.records[1];
        assert_eq!(g.dn, "cn=Engineers,ou=groups,dc=example,dc=org");
        assert_eq!(
            g.get("member").unwrap(),
            &vec![b"uid=juan,ou=people,dc=example,dc=org".to_vec()]
        );
        assert_eq!(out.dangling.len(), 1, "the computer");
        assert_eq!(out.skipped.values().sum::<usize>(), 2);
        assert!(out.dropped_attributes.contains_key("whenCreated"));
    }

    #[test]
    fn freeipa_preset() {
        let input = vec![
            rec(
                "uid=juan,cn=users,cn=accounts,dc=ipa,dc=test",
                &[
                    (
                        "objectClass",
                        &[
                            "top",
                            "inetOrgPerson",
                            "posixAccount",
                            "ipaObject",
                            "krbPrincipalAux",
                        ],
                    ),
                    ("uid", &["juan"]),
                    ("cn", &["J"]),
                    ("sn", &["D"]),
                    ("uidNumber", &["10001"]),
                    ("gidNumber", &["10001"]),
                    ("homeDirectory", &["/home/juan"]),
                    ("ipaUniqueID", &["x"]),
                    ("krbPrincipalName", &["juan@IPA.TEST"]),
                ],
            ),
            rec(
                "cn=admins,cn=groups,cn=accounts,dc=ipa,dc=test",
                &[
                    (
                        "objectClass",
                        &["groupOfNames", "posixGroup", "ipaUserGroup"],
                    ),
                    ("cn", &["admins"]),
                    ("gidNumber", &["20001"]),
                    ("member", &["uid=juan,cn=users,cn=accounts,dc=ipa,dc=test"]),
                ],
            ),
            rec(
                "fqdn=host1,cn=computers,cn=accounts,dc=ipa,dc=test",
                &[("objectClass", &["ipaHost"])],
            ),
        ];
        let m = Mapping {
            suffix: Some(("dc=ipa,dc=test".into(), "dc=example,dc=org".into())),
            containers: vec![],
        };
        let out = map(input, Preset::Freeipa, &m);
        assert_eq!(out.records.len(), 2);
        let u = &out.records[0];
        assert_eq!(u.dn, "uid=juan,ou=people,dc=example,dc=org");
        assert!(u.get("krbPrincipalName").is_none() && u.get("ipaUniqueID").is_none());
        assert!(!u.has_class("ipaObject") && u.has_class("posixAccount"));
        assert_eq!(
            out.records[1].get("member").unwrap(),
            &vec![b"uid=juan,ou=people,dc=example,dc=org".to_vec()]
        );
    }
}
