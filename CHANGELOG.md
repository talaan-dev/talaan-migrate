# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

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
