// Helpers shared by the WHOIS parsers

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, NaiveTime, TimeDelta, Utc};

/// Returns the trimmed text following `prefix`, if `line` starts with it and that text isn't empty.
///
/// `value_after("Domain Name:   EXAMPLE.COM", "Domain Name:") == Some("EXAMPLE.COM")`
pub fn value_after<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let value = line.strip_prefix(prefix)?.trim();
    (!value.is_empty()).then_some(value)
}

/// Like [`value_after`], but for column-aligned lines where padding goes between the key and the colon.
///
/// `padded_value("Domain Name     : example.kr", "Domain Name") == Some("example.kr")`
pub fn padded_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    value_after(line.strip_prefix(key)?.trim_start(), ":")
}

/// Returns the text between `prefix` and `suffix`, if `line` is wrapped in both.
///
/// `between(r#"No match for "EXAMPLE.GOV"."#, "No match for \"", "\".") == Some("EXAMPLE.GOV")`
pub fn between<'a>(line: &'a str, prefix: &str, suffix: &str) -> Option<&'a str> {
    line.strip_prefix(prefix)?.strip_suffix(suffix)
}

/// Parses a date (no time of day) as midnight UTC, formatted as RFC 3339.
pub fn date_to_rfc3339(value: &str, format: &str) -> Option<String> {
    NaiveDate::parse_from_str(value, format)
        .ok()
        .map(|date| date.and_time(NaiveTime::MIN).and_utc().to_rfc3339())
}

/// Parses a Central European local datetime (CET `+01:00` / CEST `+02:00`,
/// EU DST rules) and converts it to an RFC 3339 timestamp in UTC.
pub fn cet_datetime_to_rfc3339(value: &str, format: &str) -> Option<String> {
    let datetime = NaiveDateTime::parse_from_str(value, format).ok()?;
    let year = datetime.year();
    let dst_start = last_sunday(year, 3)?.and_hms_opt(2, 0, 0)?;
    let dst_end = last_sunday(year, 10)?.and_hms_opt(3, 0, 0)?;
    let offset_hours = if datetime >= dst_start && datetime < dst_end {
        2
    } else {
        1
    };
    let utc = datetime.checked_sub_signed(TimeDelta::hours(offset_hours))?;
    Some(utc.and_utc().to_rfc3339())
}

fn last_sunday(year: i32, month: u32) -> Option<NaiveDate> {
    let last_day = NaiveDate::from_ymd_opt(year, month, 31)?;
    let offset = last_day.weekday().num_days_from_sunday();
    NaiveDate::from_ymd_opt(year, month, 31 - offset)
}

/// Normalizes an RFC 3339 / ISO 8601 timestamp (e.g. `2021-04-09T03:02:37Z`) to UTC.
pub fn rfc3339_to_rfc3339(value: &str) -> Option<String> {
    value
        .parse::<DateTime<Utc>>()
        .ok()
        .map(|datetime| datetime.to_rfc3339())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_after_requires_non_empty_value() {
        assert_eq!(
            value_after("Registrar: Foo Inc. ", "Registrar:"),
            Some("Foo Inc.")
        );
        assert_eq!(value_after("Registrar:", "Registrar:"), None);
        assert_eq!(value_after("Registrar:   ", "Registrar:"), None);
        assert_eq!(value_after("Registrar URL: x", "Registrar:"), None);
    }

    #[test]
    fn padded_value_skips_padding() {
        assert_eq!(
            padded_value("Domain Name   : a.kr", "Domain Name"),
            Some("a.kr")
        );
        assert_eq!(padded_value("Domain Name Server : x", "Domain Name"), None);
    }

    #[test]
    fn malformed_dates_are_none() {
        assert_eq!(date_to_rfc3339("not a date", "%Y-%m-%d"), None);
        assert_eq!(
            cet_datetime_to_rfc3339("31.02.2020 00:00:00", "%d.%m.%Y %H:%M:%S"),
            None
        );
        assert_eq!(rfc3339_to_rfc3339("yesterday"), None);
    }

    #[test]
    fn dates_are_normalized_to_utc() {
        assert_eq!(
            date_to_rfc3339("2023-04-15", "%Y-%m-%d"),
            Some("2023-04-15T00:00:00+00:00".to_string())
        );
        assert_eq!(
            cet_datetime_to_rfc3339("26.01.2026 18:43:08", "%d.%m.%Y %H:%M:%S"),
            Some("2026-01-26T17:43:08+00:00".to_string())
        );
        assert_eq!(
            cet_datetime_to_rfc3339("15.07.2026 18:43:08", "%d.%m.%Y %H:%M:%S"),
            Some("2026-07-15T16:43:08+00:00".to_string())
        );
        assert_eq!(
            rfc3339_to_rfc3339("2022-10-01T00:00:00+03:00"),
            Some("2022-09-30T21:00:00+00:00".to_string())
        );
    }
}
