# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- crates.io metadata: homepage and categories.
- Dependencies on talaan-core, talaan-ldap and talaan-store-redb now come from crates.io (talaan-core 0.4.24,
  talaan-ldap 0.6.0, talaan-store-redb 0.4.5) instead of the v0.4.0 git tags.

### Fixed
- The password report lists an `{ARGON2}` hash whose cost is above Talaan's ceiling (1 GiB of memory per check) as needing a new password: Talaan refuses such a hash on import. It was listed as kept.

## [0.4.1] - 2026-12-03

### Added
- **The report warns about `pwdReset: TRUE`** (OpenLDAP ppolicy's "must change at next login"): how many entries
  carry it, the first 20 DNs, and that Talaan 0.6.0 enforces the mark (their password still works, but they must
  change it before they can do anything else over LDAP; SSSD logins still let them in without asking, nss-pam-ldapd (nslcd) logins
  fail until they change it), with a link to "Check these first" in "Upgrading to 0.6.0". It's a warning: the migration still runs, with the marks kept.
- `--clear-pwd-reset` drops `pwdReset` from every entry, and the report says how many marks it cleared.

## [0.4.0] - 2026-11-30

### Added
- LDIF reader and writer (RFC 2849: base64, folding, comments; change records, controls and `:<` URLs refused).
- LDAP source (paged search, StartTLS) and target (ordered adds, skip or `--update`, follows referrals to the
  leader, retries busy, per-operation timeouts).
- Presets for OpenLDAP, 389-DS, FreeIPA and Active Directory; suffix and container mapping that also rewrites
  DN-valued attributes; dangling members dropped and reported.
- Depends on talaan-core 0.4.0 (with `legacy-hashes`); password fates come from core's own
  `password::scheme()`, work-factor caps included, so the report matches a 0.4.0 server.
- Dry-run report: classes, schema refusals (Talaan's own check), collisions, dropped attributes, password fates
  with Talaan's work-factor caps, nested-group hint; non-zero exit when something would fail.
