//! LDIF (RFC 2849) content records, read and written.

use crate::Record;
use base64::Engine;
use std::fmt::Write;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Parse LDIF content records. Change records other than `changetype: add` are refused, and
/// `attr:< URL` values are refused (reading local files or URLs is not this tool's business).
pub fn parse(text: &str) -> Result<Vec<Record>, String> {
    // Unfold: a line starting with one space continues the previous line (RFC 2849 note 2).
    let mut lines: Vec<(usize, String)> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(cont) = raw.strip_prefix(' ') {
            match lines.last_mut() {
                Some((_, prev)) => prev.push_str(cont),
                None => {
                    return Err(format!(
                        "line {}: continuation with nothing before it",
                        i + 1
                    ));
                }
            }
        } else {
            lines.push((i + 1, raw.to_string()));
        }
    }
    let mut out = Vec::new();
    let mut cur: Option<Record> = None;
    for (n, line) in lines {
        if line.is_empty() {
            if let Some(r) = cur.take() {
                out.push(r);
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let (name, value) = attr_value(&line).map_err(|e| format!("line {n}: {e}"))?;
        match cur.as_mut() {
            None => {
                if name.eq_ignore_ascii_case("version") {
                    continue;
                }
                if !name.eq_ignore_ascii_case("dn") {
                    return Err(format!("line {n}: a record must start with dn:"));
                }
                let dn = String::from_utf8(value)
                    .map_err(|_| format!("line {n}: the DN is not UTF-8"))?;
                cur = Some(Record::new(dn));
            }
            Some(r) => {
                if name.eq_ignore_ascii_case("changetype") {
                    if value.eq_ignore_ascii_case(b"add") {
                        continue;
                    }
                    return Err(format!(
                        "line {n}: changetype {} records are not supported (give content records)",
                        String::from_utf8_lossy(&value)
                    ));
                }
                if name.eq_ignore_ascii_case("control") {
                    return Err(format!("line {n}: controls are not supported"));
                }
                r.add(name.split(';').next().unwrap_or(name), value);
            }
        }
    }
    if let Some(r) = cur {
        out.push(r);
    }
    Ok(out)
}

fn attr_value(line: &str) -> Result<(&str, Vec<u8>), String> {
    let (name, rest) = line.split_once(':').ok_or("expected `name: value`")?;
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == ';' || c == '.')
    {
        return Err(format!("`{name}` is not an attribute name"));
    }
    if let Some(b) = rest.strip_prefix(':') {
        return B64
            .decode(b.trim())
            .map(|v| (name, v))
            .map_err(|e| format!("bad base64: {e}"));
    }
    if rest.starts_with('<') {
        return Err("`:<` URL values are not supported".into());
    }
    Ok((
        name,
        rest.strip_prefix(' ').unwrap_or(rest).as_bytes().to_vec(),
    ))
}

/// RFC 2849 SAFE-STRING: printable ASCII, not starting with space, `:` or `<`, not ending in space.
fn safe(v: &[u8]) -> bool {
    v.iter().all(|b| (0x20..0x7f).contains(b))
        && !matches!(v.first(), Some(b' ' | b':' | b'<'))
        && v.last() != Some(&b' ')
}

fn line(out: &mut String, name: &str, v: &[u8]) {
    let l = if safe(v) {
        format!("{name}: {}", String::from_utf8_lossy(v))
    } else {
        format!("{name}:: {}", B64.encode(v))
    };
    // Fold at 76 columns.
    let bytes = l.as_bytes();
    let mut first = true;
    let mut i = 0;
    while i < bytes.len() {
        let width = if first { 76 } else { 75 };
        let end = (i + width).min(bytes.len());
        if !first {
            out.push(' ');
        }
        out.push_str(&l[i..end]);
        out.push('\n');
        first = false;
        i = end;
    }
}

pub fn write(records: &[Record]) -> String {
    let mut out = String::from("version: 1\n");
    for r in records {
        out.push('\n');
        line(&mut out, "dn", r.dn.as_bytes());
        for (name, values) in &r.attrs {
            for v in values {
                line(&mut out, name, v);
            }
        }
    }
    let _ = write!(out, "");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_folding_base64_comments_and_options() {
        let text = "version: 1\n# a comment\n\ndn: uid=juan,ou=people,\n dc=corp,dc=com\nobjectClass: inetOrgPerson\ncn:: SnXDoW4gRGVsYSBDcnV6\ndescription: one\n two\nuserCertificate;binary:: AAEC\nchangetype: add\n\ndn: cn=g,dc=corp,dc=com\ncn: g\n";
        let r = parse(text).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].dn, "uid=juan,ou=people,dc=corp,dc=com");
        assert_eq!(r[0].get("cn").unwrap()[0], "Juán Dela Cruz".as_bytes());
        assert_eq!(r[0].get("description").unwrap()[0], b"onetwo");
        assert_eq!(r[0].get("userCertificate").unwrap()[0], vec![0, 1, 2]);
        assert_eq!(r[1].get("cn").unwrap()[0], b"g");
    }

    #[test]
    fn refuses_what_it_does_not_do() {
        assert!(
            parse("dn: cn=x\nchangetype: modify\n")
                .unwrap_err()
                .contains("modify")
        );
        assert!(
            parse("dn: cn=x\njpegPhoto:< file:///etc/passwd\n")
                .unwrap_err()
                .contains("URL")
        );
        assert!(parse("cn: x\n").is_err());
        assert!(parse("dn: cn=x\nbad name: y\n").is_err());
        assert!(parse("dn: cn=x\ncn:: !!!\n").is_err());
    }

    #[test]
    fn writes_what_it_reads() {
        let mut r = Record::new("uid=juan,ou=people,dc=example,dc=org");
        r.add("cn", "Juán Dela Cruz".into());
        r.add("description", b" starts with a space".to_vec());
        r.add("jpegPhoto", vec![0xff, 0xd8, 0x00]);
        r.add("note", "x".repeat(200).into_bytes());
        let text = write(std::slice::from_ref(&r));
        assert!(text.contains("cn:: "));
        assert!(text.lines().all(|l| l.len() <= 76), "folded");
        let back = parse(&text).unwrap();
        assert_eq!(back, vec![r]);
    }
}
