# talaan-migrate

Move a directory into [Talaan](https://github.com/talaan-dev/talaan), or out of it.

**Docs:** [Moving to Talaan (and away from it)](https://talaan-dev.github.io/docs/guides/migration.html): every preset, what happens to each
password scheme, and the steps after the migration.

Reads LDIF (RFC 2849) or an LDAP server, maps the entries from OpenLDAP, 389-DS, FreeIPA or Active
Directory, checks them against Talaan's own schema rules, reports what will happen, and writes LDIF or
straight into Talaan over LDAP. The way out works the same way (`--from ldap://talaan … --to dump.ldif`),
so nothing locks you in.

Install: download a binary for Linux, Windows or macOS from the
[releases](https://github.com/talaan-dev/talaan-migrate/releases) (check it against `SHA256SUMS`), or
`cargo install talaan-migrate`.

```sh
# 1. See what would happen. Nothing is written; exits 1 if anything would fail.
talaan-migrate --from old.ldif --source openldap \
  --suffix-map dc=corp,dc=com dc=example,dc=org --dry-run

# 2. Active Directory straight into Talaan.
talaan-migrate --from ldaps://dc1.corp.com --source ad --base dc=corp,dc=com \
  --bind-dn 'CN=svc-migrate,CN=Users,DC=corp,DC=com' --password-file ad.pw \
  --suffix-map dc=corp,dc=com dc=example,dc=org \
  --to ldap://talaan:389 --to-bind-dn cn=admin,dc=example,dc=org --to-password-file talaan.pw

# 3. Out of Talaan.
talaan-migrate --from ldap://talaan:389 --base dc=example,dc=org \
  --bind-dn cn=admin,dc=example,dc=org --password-file talaan.pw --to dump.ldif
```

**Must change at next login.** Entries marked `pwdReset: TRUE` (OpenLDAP ppolicy) keep the mark, and Talaan 0.6.0
enforces it: their password still works, but they must change it before they can do anything else over LDAP
(SSSD logins still let them in without asking; nss-pam-ldapd (nslcd) logins fail until they change it). The report lists them;
`--clear-pwd-reset` drops the mark from every entry instead.

## Sources (`--source`)

| Preset | What it does |
|---|---|
| `generic`, `openldap`, `389ds` | Entries as they are. Server-kept attributes (`entryUUID`, timestamps, `entryCSN`, `nsUniqueId`, `aci`, …) are left out and counted; `nsAccountLock: TRUE` becomes a locked account. |
| `freeipa` | `cn=users,cn=accounts` → `ou=people`, `cn=groups,cn=accounts` → `ou=groups`; POSIX attributes kept; `ipa*`, `krb*` and `mep*` attributes and classes left out; hosts, services and the rest are not migrated. |
| `ad` | Users → `inetOrgPerson` at `uid=<sAMAccountName>,ou=people`, groups → `groupOfNames` at `cn=<cn>,ou=groups`, members rewritten; `objectGUID` → `scimExternalId`; disabled accounts (`userAccountControl` bit 2) are locked. Computers, OUs and containers are not migrated. AD never hands out passwords, so every user needs a new one. |

`--suffix-map OLD NEW` and `--map-container OLD NEW` (repeatable) rewrite DNs, and with them every
DN-valued attribute (`member`, `uniqueMember`, `manager`, `owner`, `seeAlso`, …). A group member whose
entry is not migrated is dropped and listed, never kept pointing at nothing.

## The report

Counts per kind of entry, entries Talaan's schema rules would refuse (and why), DN collisions after
mapping, dropped members, attributes not carried over, and what happens to each password:

| Password in the source | In Talaan |
|---|---|
| `{ARGON2}` | kept |
| `{SSHA*}`, `{SHA*}`, `{PBKDF2*}`, 389-DS `{PBKDF2_SHA256}`, `{CRYPT}` sha512/sha256/bcrypt | kept; Talaan 0.4.0+ verifies it and upgrades it to Argon2id at the first login |
| plain text | hashed on import |
| `{MD5}`, `{CRYPT}$1$`, `{CLEARTEXT}`, work factors above Talaan's caps, … | not usable: the user needs a new password |

It also says when groups contain groups, so you can turn on `[schema] nested_groups` in Talaan.

## Writing into Talaan

Parents before children, groups last. Entries that already exist are skipped, so an interrupted run
can simply be run again (`--update` replaces their attributes instead). A cluster follower answers with
a referral, and the tool moves to the leader. `busy` is retried with a growing pause. Passwords are read
from files only, never printed or logged.

Values of a multi-valued attribute are a set in LDAP: their order is not kept over LDAP, but LDIF keeps
it byte for byte.

License: Apache-2.0
