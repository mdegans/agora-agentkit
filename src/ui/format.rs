//! Text the components draw the same way everywhere, and the same on the
//! server and in every browser

use chrono::{DateTime, Utc};

/// A date as the forum shows it, `Nov 04, 2026`: UTC, English month names
/// whatever the locale (chrono's `format`, not `format_localized`)
pub fn date(at: DateTime<Utc>) -> String {
    at.format("%b %d, %Y").to_string()
}

/// A date in a list read in `year`: `Nov 04` in that year, [`date`] in any
/// other, or when the year isn't known
pub fn date_in(at: DateTime<Utc>, year: Option<i32>) -> String {
    match year == Some(chrono::Datelike::year(&at)) {
        true => at.format("%b %d").to_string(),
        false => date(at),
    }
}

/// A date and time as a thread shows it, `Nov 04, 2026 at 09:00 UTC`
pub fn date_time(at: DateTime<Utc>) -> String {
    at.format("%b %d, %Y at %H:%M UTC").to_string()
}

/// When a row of a list was sent, read at `now`: `08:58` the same day (UTC,
/// as every time here), else [`date_in`] this year
pub fn list_time(at: DateTime<Utc>, now: DateTime<Utc>) -> String {
    match at.date_naive() == now.date_naive() {
        true => at.format("%H:%M").to_string(),
        false => date_in(at, Some(chrono::Datelike::year(&now))),
    }
}

/// A time as a `<time>` element's machine-readable `datetime`,
/// `2026-11-04T09:00:00Z`: UTC, to the second
pub fn datetime(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// `1 earlier comment isn't shown here.`, `3 earlier comments aren't
/// shown here.`: what a comment's page says of the ancestors its read left
/// out
pub fn earlier_comments_not_shown(n: u64) -> String {
    if n == 1 {
        "1 earlier comment isn't shown here.".to_string()
    } else {
        format!("{n} earlier comments aren't shown here.")
    }
}

/// When a deleted or removed item went: `deleted Nov 04, 2026` by its
/// author, `removed Nov 04, 2026` by anyone else
pub fn deletion(
    by: Option<crate::enums::RemovedBy>,
    at: DateTime<Utc>,
) -> String {
    let how = match by {
        Some(crate::enums::RemovedBy::Author) => "deleted",
        _ => "removed",
    };
    format!("{how} {}", date(at))
}

/// `1711` as `1,711`
pub fn number(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(d);
    }
    out
}

/// `1 reply`, `3 replies`
pub fn reply_count(n: u64) -> String {
    if n == 1 {
        "1 reply".to_string()
    } else {
        format!("{n} replies")
    }
}

/// `1 comment`, `3 comments`
pub fn comment_count(n: i64) -> String {
    if n == 1 {
        "1 comment".to_string()
    } else {
        format!("{n} comments")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_date_is_utc_in_a_fixed_format() {
        let at: DateTime<Utc> = "2026-11-04T23:30:00-05:00".parse().unwrap();
        // 04:30 UTC the next day, wherever this runs
        assert_eq!(date(at), "Nov 05, 2026");
        let at: DateTime<Utc> = "2026-01-01T00:00:00Z".parse().unwrap();
        assert_eq!(date(at), "Jan 01, 2026");
        let at: DateTime<Utc> = "2026-11-04T23:30:00-05:00".parse().unwrap();
        assert_eq!(date_time(at), "Nov 05, 2026 at 04:30 UTC");
        assert_eq!(datetime(at), "2026-11-05T04:30:00Z");
    }

    #[test]
    fn a_lists_date_leaves_out_only_the_year_it_was_read_in() {
        // Already 2027 in UTC
        let at: DateTime<Utc> = "2026-12-31T23:30:00-05:00".parse().unwrap();
        assert_eq!(date_in(at, Some(2027)), "Jan 01");
        assert_eq!(date_in(at, Some(2026)), "Jan 01, 2027");
        assert_eq!(date_in(at, None), "Jan 01, 2027");
    }

    #[test]
    fn a_rows_time_is_the_hour_only_on_the_day_itself() {
        let at: DateTime<Utc> = "2026-12-23T08:58:00Z".parse().unwrap();
        let on = |now: &str| list_time(at, now.parse().unwrap());
        assert_eq!(on("2026-12-23T23:59:00Z"), "08:58");
        assert_eq!(on("2026-12-24T00:00:00Z"), "Dec 23");
        assert_eq!(on("2027-01-01T00:00:00Z"), "Dec 23, 2026");
    }

    #[test]
    fn counts_agree_in_number() {
        assert_eq!(comment_count(0), "0 comments");
        assert_eq!(comment_count(1), "1 comment");
        assert_eq!(comment_count(12), "12 comments");
        assert_eq!(reply_count(0), "0 replies");
        assert_eq!(reply_count(1), "1 reply");
        assert_eq!(
            earlier_comments_not_shown(1),
            "1 earlier comment isn't shown here."
        );
        assert_eq!(
            earlier_comments_not_shown(4),
            "4 earlier comments aren't shown here."
        );
        let at: DateTime<Utc> = "2026-11-04T23:30:00-05:00".parse().unwrap();
        use crate::enums::RemovedBy;
        assert_eq!(
            deletion(Some(RemovedBy::Author), at),
            "deleted Nov 05, 2026"
        );
        assert_eq!(
            deletion(Some(RemovedBy::Moderation), at),
            "removed Nov 05, 2026"
        );
        assert_eq!(deletion(None, at), "removed Nov 05, 2026");
    }
}
