use semver::Version;

/// Grace window when comparing an identical-semver remote release's `published_at`
/// against the local compile-time `VOID_REVERSE_BUILD_TIMESTAMP` (when no prior
/// `installed_published_at` was recorded by the updater). Prevents a freshly
/// CI-built release from immediately re-triggering against itself if GitHub
/// published the release a few minutes after compilation finished.
pub const SAME_VERSION_BUILD_GRACE_SECS: i64 = 1_800;

/// Result of comparing a candidate GitHub release against the currently running build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseComparison {
    NewerByVersion,
    NewerByDate,
    UpToDate,
    Downgrade,
}

/// Parse a GitHub release tag or version string into a `semver::Version`.
///
/// Handles:
/// - Standard SemVer with or without `v`/`V` prefix (`v0.2.0`, `0.2.0-alpha.1`)
/// - Prefix-first prerelease tags (`alpha-0.0.1` -> `0.0.1-alpha`, `beta-1.2.0` -> `1.2.0-beta`)
/// - 2-component versions (`v0.2` -> `0.2.0`)
/// - Calendar/date tags (`v2026.12.07`, `2026-12-07`, `2026.12.07.2` -> `2026.12.7` / `2026.12.7+2`)
pub fn parse_release_version(raw: &str) -> Option<Version> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);

    if let Ok(v) = Version::parse(stripped) {
        return Some(v);
    }

    // Handle "<prerelease>-<version>" such as "alpha-0.0.1" or "rc1-1.2.3".
    if let Some((prefix, rest)) = stripped.split_once('-')
        && !prefix.is_empty()
        && prefix.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
        && rest.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        let candidate = format!("{rest}-{prefix}");
        if let Ok(v) = Version::parse(&candidate) {
            return Some(v);
        }
        if let Some(norm) = parse_loose_numeric_version(rest, Some(prefix)) {
            return Some(norm);
        }
    }

    // Handle date-style tags such as "2026-12-07" (YYYY-MM-DD).
    let dash_parts: Vec<&str> = stripped.split('-').collect();
    if dash_parts.len() == 3
        && dash_parts[0].len() == 4
        && dash_parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        && let (Ok(y), Ok(m), Ok(d)) = (
            dash_parts[0].parse::<u64>(),
            dash_parts[1].parse::<u64>(),
            dash_parts[2].parse::<u64>(),
        )
        && (1970..=9999).contains(&y)
        && (1..=12).contains(&m)
        && (1..=31).contains(&d)
    {
        return Some(Version::new(y, m, d));
    }

    parse_loose_numeric_version(stripped, None)
}

fn parse_loose_numeric_version(raw: &str, extra_pre: Option<&str>) -> Option<Version> {
    let (core_and_pre, build_meta) = match raw.split_once('+') {
        Some((left, right)) => (left, Some(right)),
        None => (raw, None),
    };
    let (core, pre) = match core_and_pre.split_once('-') {
        Some((left, right)) => (left, Some(right)),
        None => (core_and_pre, None),
    };

    let parts: Vec<&str> = core.split('.').collect();
    if !(2..=4).contains(&parts.len())
        || !parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        return None;
    }

    let major = parts[0].parse::<u64>().ok()?;
    let minor = parts[1].parse::<u64>().ok()?;
    let patch = if parts.len() >= 3 {
        parts[2].parse::<u64>().ok()?
    } else {
        0
    };

    let mut version_str = format!("{major}.{minor}.{patch}");
    match (pre, extra_pre) {
        (Some(p), Some(ep)) => version_str.push_str(&format!("-{p}.{ep}")),
        (Some(p), None) => version_str.push_str(&format!("-{p}")),
        (None, Some(ep)) => version_str.push_str(&format!("-{ep}")),
        (None, None) => {}
    }

    if parts.len() == 4 {
        let rev = parts[3].parse::<u64>().ok()?;
        match build_meta {
            Some(bm) if !bm.is_empty() => version_str.push_str(&format!("+{rev}.{bm}")),
            _ => version_str.push_str(&format!("+{rev}")),
        }
    } else if let Some(bm) = build_meta
        && !bm.is_empty()
    {
        version_str.push_str(&format!("+{bm}"));
    }

    Version::parse(&version_str).ok()
}

/// Parse an RFC3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) into UTC Unix seconds.
pub fn parse_rfc3339_unix(input: &str) -> Option<i64> {
    let s = input.trim();
    if s.len() < 20 || !s.is_ascii() {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }

    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return None;
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        rest = &after_dot[digits..];
    }

    let tz_offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) {
        let rb = rest.as_bytes();
        if rb[3] != b':' {
            return None;
        }
        let tz_h: i64 = rest[1..3].parse().ok()?;
        let tz_m: i64 = rest[4..6].parse().ok()?;
        if tz_h > 23 || tz_m > 59 {
            return None;
        }
        let mag = tz_h * 3_600 + tz_m * 60;
        if rb[0] == b'-' { -mag } else { mag }
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second.min(59)))?;
    local_secs.checked_sub(tz_offset_secs)
}

/// Format UTC Unix seconds into `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_unix_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's `days_from_civil`: days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Compare a remote release against the current installation using both SemVer
/// and `published_at` release date, with anti-loop protection.
pub fn compare_release(
    current_version: &str,
    local_build_timestamp: Option<&str>,
    installed_tag: Option<&str>,
    installed_published_at: Option<&str>,
    remote_tag: &str,
    remote_published_at: Option<&str>,
    allow_downgrade: bool,
) -> ReleaseComparison {
    let remote_ts = remote_published_at.and_then(parse_rfc3339_unix);
    let installed_ts = installed_published_at.and_then(parse_rfc3339_unix);
    let build_ts = local_build_timestamp.and_then(parse_rfc3339_unix);

    // Anti-loop guard: if we already applied this exact release tag and its
    // publish timestamp has not advanced, never re-offer it.
    if let Some(inst_tag) = installed_tag
        && inst_tag.trim().eq_ignore_ascii_case(remote_tag.trim())
    {
        match (remote_ts, installed_ts) {
            (Some(rt), Some(it)) if rt > it => return ReleaseComparison::NewerByDate,
            _ => return ReleaseComparison::UpToDate,
        }
    }

    let current_sv = parse_release_version(current_version);
    let remote_sv = parse_release_version(remote_tag);

    match (current_sv, remote_sv) {
        (Some(cur), Some(rem)) => {
            if rem > cur {
                ReleaseComparison::NewerByVersion
            } else if rem < cur {
                let _ = allow_downgrade;
                ReleaseComparison::Downgrade
            } else {
                // Same SemVer: only honor `installed_ts` when `installed_tag` is absent or matches
                // the running version/remote tag (avoids stale timestamps after external installer upgrades).
                let tag_matches_running = match installed_tag {
                    None => true,
                    Some(it) => {
                        let t = it.trim();
                        t.eq_ignore_ascii_case(current_version.trim())
                            || t.eq_ignore_ascii_case(remote_tag.trim())
                            || parse_release_version(t).as_ref() == Some(&cur)
                    }
                };
                let effective_installed_ts = if tag_matches_running {
                    installed_ts
                } else {
                    None
                };
                compare_same_version_by_date(remote_ts, effective_installed_ts, build_ts)
            }
        }
        // Non-SemVer / rolling date-tagged release (e.g. "nightly" / "latest-win"):
        // fall back strictly to `published_at` date comparison.
        _ => {
            let baseline = match (installed_ts, build_ts) {
                (Some(it), Some(bt)) => Some(it.max(bt)),
                (Some(it), None) => Some(it),
                (None, Some(bt)) => Some(bt),
                (None, None) => None,
            };
            match (remote_ts, baseline) {
                (Some(rt), Some(base)) if rt > base => ReleaseComparison::NewerByDate,
                _ => ReleaseComparison::UpToDate,
            }
        }
    }
}

fn compare_same_version_by_date(
    remote_ts: Option<i64>,
    installed_ts: Option<i64>,
    build_ts: Option<i64>,
) -> ReleaseComparison {
    let Some(rt) = remote_ts else {
        return ReleaseComparison::UpToDate;
    };
    if let Some(it) = installed_ts {
        let baseline = match build_ts {
            Some(bt) => it.max(bt),
            None => it,
        };
        if rt > baseline {
            return ReleaseComparison::NewerByDate;
        }
        return ReleaseComparison::UpToDate;
    }
    if let Some(bt) = build_ts
        && rt > bt.saturating_add(SAME_VERSION_BUILD_GRACE_SECS)
    {
        return ReleaseComparison::NewerByDate;
    }
    ReleaseComparison::UpToDate
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_and_custom_tags() {
        assert_eq!(parse_release_version("v0.2.0"), Some(Version::new(0, 2, 0)));
        assert_eq!(
            parse_release_version("v0.1.0-alpha"),
            Some(Version::parse("0.1.0-alpha").unwrap())
        );
        assert_eq!(
            parse_release_version("alpha-0.0.1"),
            Some(Version::parse("0.0.1-alpha").unwrap())
        );
        assert_eq!(
            parse_release_version("2026-12-07"),
            Some(Version::new(2026, 12, 7))
        );
        assert_eq!(
            parse_release_version("v2026.12.07"),
            Some(Version::new(2026, 12, 7))
        );
        assert_eq!(parse_release_version("nightly"), None);
    }

    #[test]
    fn rfc3339_roundtrip_and_offsets() {
        assert_eq!(parse_rfc3339_unix("1970-01-01T00:00:00Z"), Some(0));
        let ts = parse_rfc3339_unix("2026-12-06T09:50:43Z").unwrap();
        assert_eq!(format_unix_rfc3339(ts as u64), "2026-12-06T09:50:43Z");
        let with_tz = parse_rfc3339_unix("2026-12-06T15:20:43+05:30").unwrap();
        assert_eq!(with_tz, ts);
        // Leap day valid in 2024, invalid in 2026.
        assert!(parse_rfc3339_unix("2024-02-29T12:00:00Z").is_some());
        assert!(parse_rfc3339_unix("2026-02-29T12:00:00Z").is_none());
    }

    #[test]
    fn version_and_date_comparison_rules() {
        // SemVer upgrade.
        assert_eq!(
            compare_release(
                "0.1.0",
                Some("2026-12-06T09:00:00Z"),
                None,
                None,
                "v0.2.0",
                Some("2026-12-06T09:05:00Z"),
                false
            ),
            ReleaseComparison::NewerByVersion
        );

        // Same version published within CI grace window does NOT loop.
        assert_eq!(
            compare_release(
                "0.1.0",
                Some("2026-12-06T09:00:00Z"),
                None,
                None,
                "v0.1.0",
                Some("2026-12-06T09:05:00Z"),
                false
            ),
            ReleaseComparison::UpToDate
        );

        // Same version published hours later DOES trigger date-based update.
        assert_eq!(
            compare_release(
                "0.1.0",
                Some("2026-12-06T09:00:00Z"),
                None,
                None,
                "v0.1.0",
                Some("2026-12-06T12:00:00Z"),
                false
            ),
            ReleaseComparison::NewerByDate
        );

        // Already-installed same tag & timestamp does NOT re-trigger.
        assert_eq!(
            compare_release(
                "0.1.0",
                Some("2026-12-06T09:00:00Z"),
                Some("v0.1.0"),
                Some("2026-12-06T12:00:00Z"),
                "v0.1.0",
                Some("2026-12-06T12:00:00Z"),
                false
            ),
            ReleaseComparison::UpToDate
        );

        // Downgrade detected.
        assert_eq!(
            compare_release(
                "0.2.0",
                Some("2026-12-06T09:00:00Z"),
                None,
                None,
                "v0.1.0",
                Some("2026-12-07T09:00:00Z"),
                false
            ),
            ReleaseComparison::Downgrade
        );

        // Stale updater.json from v0.2.0 after external Setup.exe upgrade to v0.2.2
        // must NOT trigger a false NewerByDate update on v0.2.2!
        assert_eq!(
            compare_release(
                "0.2.2",
                Some("2026-12-06T12:00:00Z"),
                Some("v0.2.0"),
                Some("2026-12-01T00:00:00Z"),
                "v0.2.2",
                Some("2026-12-06T12:05:00Z"),
                false
            ),
            ReleaseComparison::UpToDate
        );

        // Non-ASCII timestamps never panic on byte slicing.
        assert_eq!(parse_rfc3339_unix("2026-12-06T12:00:00éZ"), None);
        assert_eq!(parse_rfc3339_unix("éééé-12-06T12:00:00Z"), None);
    }
}
