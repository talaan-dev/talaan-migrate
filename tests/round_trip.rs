//! Talaan -> LDIF -> a second Talaan, over real LDAP sockets, and a write through a read-only
//! replica that refers the tool to the writer.

use std::sync::Arc;
use talaan_core::{Directory, Entry, Filter, NoObserver, Principal, Scope};
use talaan_migrate::{Report, ldap, ldif, map};

const SUFFIX: &str = "dc=example,dc=org";
const ADMIN: &str = "cn=admin,dc=example,dc=org";
const PW: &str = "admin-password-long";

async fn server(
    dir: tempfile::TempDir,
    read_only_of: Option<String>,
) -> (Arc<Directory>, String, tempfile::TempDir) {
    let store = talaan_store_redb::RedbStore::open(&dir.path().join("t.redb")).unwrap();
    let mut d = Directory::new(Arc::new(store), vec![], SUFFIX, ADMIN, PW).unwrap();
    if let Some(primary) = read_only_of {
        d = d.read_only(primary);
    } else {
        d.bootstrap(&[SUFFIX.to_string()]).unwrap();
    }
    let d = Arc::new(d);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldap://{}", l.local_addr().unwrap());
    tokio::spawn(talaan_ldap::serve(
        l,
        d.clone(),
        Arc::new(NoObserver),
        Default::default(),
    ));
    (d, url, dir)
}

fn admin() -> Principal {
    Principal::Admin(ADMIN.into())
}

fn seed(d: &Directory) {
    let a = admin();
    d.add(
        &a,
        Entry::new("ou=branch,dc=example,dc=org")
            .with("objectClass", &["organizationalUnit"])
            .with("description", &["Cebu office"]),
    )
    .unwrap();
    for (uid, cn) in [("juan", "Juan Dela Cruz"), ("maria", "María Clara")] {
        d.add(
            &a,
            Entry::new(format!("uid={uid},ou=people,{SUFFIX}"))
                .with("objectClass", &["inetOrgPerson", "posixAccount"])
                .with("uid", &[uid])
                .with("cn", &[cn])
                .with("sn", &[cn.split(' ').next_back().unwrap()])
                .with("mail", &[&format!("{uid}@example.org")])
                .with("uidNumber", &["10001"])
                .with("gidNumber", &["10001"])
                .with("homeDirectory", &[&format!("/home/{uid}")])
                .with("userPassword", &["secret-123"])
                .with("jpegPhoto", &["/9j/4AAQ"]),
        )
        .unwrap();
    }
    d.add(
        &a,
        Entry::new(format!("cn=devs,ou=groups,{SUFFIX}"))
            .with("objectClass", &["groupOfNames"])
            .with("cn", &["devs"])
            .with("member", &[&format!("uid=juan,ou=people,{SUFFIX}")]),
    )
    .unwrap();
    d.add(
        &a,
        Entry::new(format!("cn=staff,ou=groups,{SUFFIX}"))
            .with("objectClass", &["groupOfNames"])
            .with("cn", &["staff"])
            .with(
                "member",
                &[
                    &format!("cn=devs,ou=groups,{SUFFIX}"),
                    &format!("uid=maria,ou=people,{SUFFIX}"),
                ],
            ),
    )
    .unwrap();
}

/// Every entry with its user attributes (what a migration carries).
fn content(d: &Directory) -> Vec<Entry> {
    let mut v = d
        .search(
            &admin(),
            SUFFIX,
            Scope::Sub,
            &Filter::Present("objectClass".into()),
            &[],
            None,
        )
        .unwrap();
    v.sort_by(|a, b| a.dn.cmp(&b.dn));
    v
}

fn server_args(url: &str) -> ldap::Server {
    ldap::Server {
        url: url.into(),
        bind_dn: Some(ADMIN.into()),
        password: Some(PW.into()),
        starttls: false,
        ca_file: None,
        follow_referrals: true,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn talaan_to_ldif_to_another_talaan() {
    let (a, a_url, _ta) = server(tempfile::tempdir().unwrap(), None).await;
    let (b, b_url, _tb) = server(tempfile::tempdir().unwrap(), None).await;
    seed(&a);

    // The ldap3 client runs its own runtime: keep it off this one.
    let (au, bu) = (a_url.clone(), b_url.clone());
    let (records, report_text, ldif_text, first, again) = tokio::task::spawn_blocking(move || {
        let records = ldap::read(&server_args(&au), SUFFIX).unwrap();
        let n = records.len();
        let mapped = map::map(records, map::Preset::Generic, &map::Mapping::default());
        let report = Report::new(n, mapped, false);
        assert!(!report.blocking(), "{}", report.text());
        let text = ldif::write(&report.mapped.records);
        let back = ldif::parse(&text).unwrap();
        assert_eq!(back, report.mapped.records, "LDIF keeps every byte");
        let first = ldap::write(&server_args(&bu), &back, ldap::Update::default()).unwrap();
        let again = ldap::write(&server_args(&bu), &back, ldap::Update::default()).unwrap();
        (back, report.text(), text, first, again)
    })
    .await
    .unwrap();

    assert!(first.failed.is_empty(), "{:?}", first.failed);
    assert_eq!(
        first.added, 5,
        "the branch OU, 2 users and 2 groups: {first:?}"
    );
    assert_eq!(
        first.skipped,
        records.len() - 5,
        "the suffix, ou=people and ou=groups exist already"
    );
    assert_eq!(
        (again.added, again.skipped),
        (0, records.len()),
        "a second run changes nothing"
    );
    assert!(
        report_text.contains("users without a password"),
        "Talaan never hands out password hashes:\n{report_text}"
    );
    assert!(report_text.contains("nested_groups"), "staff contains devs");
    assert!(
        ldif_text.contains("cn:: "),
        "non-ASCII names are base64 in LDIF"
    );

    let strip = |v: Vec<Entry>| {
        v.into_iter()
            .map(|mut e| {
                e.attrs.retain(|k, _| k != "userpassword");
                // LDAP values are sets; the order a server returns them in is not data.
                for at in e.attrs.values_mut() {
                    at.values.sort();
                }
                e
            })
            .collect::<Vec<_>>()
    };
    let (got, want) = (strip(content(&b)), strip(content(&a)));
    assert_eq!(got.len(), want.len());
    for (g, w) in got.iter().zip(&want) {
        assert_eq!(g, w, "entry {} differs", w.dn);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_referral_sends_the_tool_to_the_writer() {
    let (primary, p_url, _tp) = server(tempfile::tempdir().unwrap(), None).await;
    let (_replica, r_url, _tr) = server(tempfile::tempdir().unwrap(), Some(p_url.clone())).await;
    let mut r = talaan_migrate::Record::new(format!("uid=via,ou=people,{SUFFIX}"));
    for (n, v) in [
        ("objectClass", "inetOrgPerson"),
        ("uid", "via"),
        ("cn", "Via"),
        ("sn", "Referral"),
    ] {
        r.add(n, v.as_bytes().to_vec());
    }
    let w = tokio::task::spawn_blocking(move || {
        ldap::write(&server_args(&r_url), &[r], ldap::Update::default()).unwrap()
    })
    .await
    .unwrap();
    assert_eq!((w.added, w.failed.len()), (1, 0), "{w:?}");
    assert!(
        primary
            .store()
            .get(&format!("uid=via,ou=people,{SUFFIX}"))
            .unwrap()
            .is_some()
    );
}
