// SPDX-License-Identifier: AGPL-3.0-only
//! Input checks for names, ids, addresses and ban text.

use std::net::{IpAddr, Ipv6Addr};

use crate::{invalid, PlayersError};

const MAX_TEXT: usize = 256;

pub(crate) fn java_name(name: &str) -> Result<(), PlayersError> {
    let ok = (3..=16).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if ok {
        Ok(())
    } else {
        invalid("a Java name is 3 to 16 letters, digits or underscores")
    }
}

/// Returns the UUID dashed and lowercase.
pub(crate) fn java_uuid(s: &str) -> Result<String, PlayersError> {
    let hex: String = match s.len() {
        32 => s.to_string(),
        36 => {
            let b = s.as_bytes();
            if [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') {
                return invalid("the UUID is not valid");
            }
            s.replace('-', "")
        }
        _ => return invalid("the UUID is not valid"),
    };
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return invalid("the UUID is not valid");
    }
    let h = hex.to_ascii_lowercase();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

pub(crate) fn bedrock_name(name: &str) -> Result<(), PlayersError> {
    let chars = name.chars().count();
    let ok = (1..=32).contains(&chars)
        && !name.starts_with(' ')
        && !name.ends_with(' ')
        && name
            .chars()
            .all(|c| c.is_alphabetic() || c.is_ascii_digit() || matches!(c, ' ' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        invalid("a Bedrock name is 1 to 32 letters, digits, spaces, _ or -, with no space at either end")
    }
}

pub(crate) fn xuid(x: &str) -> Result<(), PlayersError> {
    if x.len() == 16 && x.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        invalid("an XUID is 16 digits")
    }
}

pub(crate) fn permission(p: &str) -> Result<(), PlayersError> {
    if matches!(p, "visitor" | "member" | "operator") {
        Ok(())
    } else {
        invalid("the permission must be visitor, member or operator")
    }
}

/// Parses an IP and returns it the way Java writes it: IPv4 dotted, IPv6 as
/// eight lowercase groups without zero compression (IPv4-mapped IPv6 becomes
/// IPv4).
pub(crate) fn ip_for_file(s: &str) -> Result<String, PlayersError> {
    match parse_ip(s) {
        Some(IpAddr::V4(a)) => Ok(a.to_string()),
        Some(IpAddr::V6(a)) => {
            let g = a.segments();
            Ok(g.iter()
                .map(|x| format!("{x:x}"))
                .collect::<Vec<_>>()
                .join(":"))
        }
        None => invalid("that is not a valid IPv4 or IPv6 address"),
    }
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    if s.len() > 45 {
        return None;
    }
    match s.parse::<IpAddr>().ok()? {
        IpAddr::V6(a) => Some(match a.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(a.octets())),
        }),
        v4 => Some(v4),
    }
}

pub(crate) fn same_ip(a: &str, b: &str) -> bool {
    match (parse_ip(a), parse_ip(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a.eq_ignore_ascii_case(b),
    }
}

pub(crate) fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn text(s: &str, what: &str, allow_empty: bool) -> Result<(), PlayersError> {
    if s.is_empty() && !allow_empty {
        return Err(PlayersError::Invalid(format!("the {what} is required")));
    }
    if s.chars().count() > MAX_TEXT {
        return Err(PlayersError::Invalid(format!("the {what} is too long")));
    }
    if s.chars().any(char::is_control) {
        return Err(PlayersError::Invalid(format!(
            "the {what} must not contain control characters or new lines"
        )));
    }
    Ok(())
}

pub(crate) fn ban_fields(
    created: &str,
    source: &str,
    expires: &str,
    reason: &str,
) -> Result<(), PlayersError> {
    text(created, "creation time", false)?;
    if !timestamp(created) {
        return invalid("the creation time must look like 2024-01-31 12:00:00 +0000");
    }
    text(source, "source", false)?;
    text(expires, "expiry", false)?;
    if expires != "forever" && !timestamp(expires) {
        return invalid("the expiry must be forever or look like 2024-01-31 12:00:00 +0000");
    }
    text(reason, "reason", true)
}

/// `yyyy-MM-dd HH:mm:ss Z`, the format Minecraft uses.
fn timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 25 {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| b[r.clone()].iter().all(u8::is_ascii_digit);
    let num = |r: std::ops::Range<usize>| s[r].parse::<u32>().unwrap_or(99);
    b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b' '
        && matches!(b[20], b'+' | b'-')
        && digits(0..4)
        && digits(5..7)
        && digits(8..10)
        && digits(11..13)
        && digits(14..16)
        && digits(17..19)
        && digits(21..25)
        && (1..=12).contains(&num(5..7))
        && (1..=31).contains(&num(8..10))
        && num(11..13) < 24
        && num(14..16) < 60
        && num(17..19) < 60
        && num(21..23) < 24
        && num(23..25) < 60
}
