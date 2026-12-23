//! Read-only, bounded aggregations of optional statistics. Never use these
//! observations to calculate authoritative accounting or enforce quotas.
use super::{capacity_status, session_quality, Statistics, DAY};
use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HistoryWindow {
    pub since: u64,
    pub until: u64,
}

impl HistoryWindow {
    pub fn new(since: u64, until: u64) -> Result<Self> {
        anyhow::ensure!(
            since <= until && until - since <= 730 * DAY,
            "Invalid history window"
        );
        Ok(Self { since, until })
    }
    fn bucket(self) -> Bucket {
        match self.until - self.since {
            span if span <= DAY => Bucket::Hour,
            span if span <= 31 * DAY => Bucket::Day,
            span if span <= 90 * DAY => Bucket::Week,
            _ => Bucket::Month,
        }
    }
}

#[derive(Clone, Copy)]
enum Bucket {
    Hour,
    Day,
    Week,
    Month,
}
impl Bucket {
    fn name(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
        }
    }
    fn resolution(self) -> u64 {
        if matches!(self, Self::Hour) {
            300
        } else {
            DAY
        }
    }
    fn step(self) -> Option<u64> {
        match self {
            Self::Hour => Some(3600),
            Self::Day => Some(DAY),
            Self::Week => Some(7 * DAY),
            Self::Month => None,
        }
    }
    fn sql(self) -> &'static str {
        match self {
            Self::Hour => "(t / 3600) * 3600",
            Self::Day => "t",
            // UTC calendar weeks start Monday (Unix epoch was Thursday).
            Self::Week => "MAX(0, ((t + 259200) / 604800) * 604800 - 259200)",
            Self::Month => "CAST(strftime('%s',t,'unixepoch','start of month') AS INTEGER)",
        }
    }
}

fn month_bounds(value: &str) -> Option<(u64, u64)> {
    let bytes = value.as_bytes();
    if bytes.len() != 7
        || bytes[4] != b'-'
        || !bytes[..4].iter().chain(&bytes[5..]).all(u8::is_ascii_digit)
    {
        return None;
    }
    let year: u64 = value[..4].parse().ok()?;
    let month: usize = value[5..].parse().ok()?;
    if !(1970..=9998).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let leap = |y: u64| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let leaps_before = |y: u64| {
        let n = y - 1;
        n / 4 - n / 100 + n / 400
    };
    let days = [
        31u64,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let start = ((year - 1970) * 365 + leaps_before(year) - leaps_before(1970)
        + days[..month - 1].iter().sum::<u64>())
        * DAY;
    Some((start, start + days[month - 1] * DAY - 1))
}

#[derive(Deserialize, Default)]
pub(crate) struct OverviewQuery {
    pub days: Option<u64>,
    pub month: Option<String>,
    pub until: Option<u64>,
    pub page: Option<u32>,
    pub limit: Option<u32>,
    pub search: Option<String>,
    pub sort: Option<String>,
    pub recorded_only: Option<bool>,
}

impl OverviewQuery {
    /// A calendar month is exact UTC. Longer relative periods comprise the
    /// last N UTC calendar days (including today), matching daily rollups.
    pub fn window(&self, now: u64) -> Result<HistoryWindow> {
        let end = self.until.unwrap_or(now);
        anyhow::ensure!(end <= now, "Future history window");
        if let Some(month) = &self.month {
            anyhow::ensure!(self.days.is_none(), "Conflicting history windows");
            let (start, month_end) = month_bounds(month).context("Invalid calendar month")?;
            anyhow::ensure!(
                start <= now && month_end >= now.saturating_sub(730 * DAY),
                "Calendar month outside history range"
            );
            anyhow::ensure!(
                self.until.is_none_or(|t| t <= month_end),
                "Invalid calendar month end"
            );
            return HistoryWindow::new(start, end.min(month_end));
        }
        let days = self.days.unwrap_or(30);
        anyhow::ensure!((1..=730).contains(&days), "Invalid history period");
        let start = if days == 1 {
            end.saturating_sub(DAY)
        } else {
            (end / DAY * DAY).saturating_sub((days - 1) * DAY)
        };
        HistoryWindow::new(start, end)
    }

    fn options(&self) -> Result<(u32, u32, &str, bool, String)> {
        let page = self.page.unwrap_or(1);
        let limit = self.limit.unwrap_or(50);
        let sort = self.sort.as_deref().unwrap_or("traffic_desc");
        let search = self.search.as_deref().unwrap_or("").trim();
        let (field, direction) = sort.split_once('_').context("Invalid history sorting")?;
        anyhow::ensure!(
            (1..=100_000).contains(&page)
                && (1..=100).contains(&limit)
                && search.len() <= 256
                && ["username", "traffic", "down", "up", "sessions", "duration"].contains(&field)
                && ["asc", "desc"].contains(&direction),
            "Invalid history table options"
        );
        Ok((
            page,
            limit,
            field,
            direction == "desc",
            search.to_ascii_lowercase(),
        ))
    }
}

#[derive(Default, Clone, Copy)]
struct Traffic {
    down: u64,
    up: u64,
    starts: u64,
    gaps: u64,
}
impl Traffic {
    fn add(&mut self, other: Self) {
        self.down = self.down.saturating_add(other.down);
        self.up = self.up.saturating_add(other.up);
        self.starts = self.starts.saturating_add(other.starts);
        self.gaps = self.gaps.saturating_add(other.gaps);
    }
    fn total(self) -> u64 {
        self.down.saturating_add(self.up)
    }
    fn point(self, t: u64) -> Value {
        json!({"t":t,"down_bytes":self.down,"up_bytes":self.up,"sessions":self.starts,"discontinuities":self.gaps})
    }
}

/// SQLite groups once per account/bucket. Stream results instead of collecting
/// a potentially enormous account-by-day matrix. TOTAL avoids SQLite integer
/// overflow at the extremes; byte totals are diagnostic, not billing values.
fn traffic_rows(
    c: &Connection,
    window: HistoryWindow,
    bucket: Bucket,
    account: Option<&str>,
    mut take: impl FnMut(String, u64, Traffic, u64, u64),
) -> Result<()> {
    let filter = if account.is_some() {
        " AND account_key=?4"
    } else {
        ""
    };
    let sql=format!("SELECT account_key, {} AS period, TOTAL(down), TOTAL(up), TOTAL(sessions), TOTAL(discontinuities), MIN(t), MAX(t)
        FROM users WHERE resolution=?1 AND t>=?2 AND t<=?3{} GROUP BY account_key,period",bucket.sql(),filter);
    let mut statement = c.prepare(&sql)?;
    let mut rows = if let Some(key) = account {
        statement.query(params![
            bucket.resolution(),
            window.since,
            window.until,
            key
        ])?
    } else {
        statement.query(params![bucket.resolution(), window.since, window.until])?
    };
    while let Some(row) = rows.next()? {
        let traffic = Traffic {
            down: row.get::<_, f64>(2)? as u64,
            up: row.get::<_, f64>(3)? as u64,
            starts: row.get::<_, f64>(4)? as u64,
            gaps: row.get::<_, f64>(5)? as u64,
        };
        take(row.get(0)?, row.get(1)?, traffic, row.get(6)?, row.get(7)?);
    }
    Ok(())
}

struct UserRow {
    username: String,
    traffic: Option<Traffic>,
    completed: u64,
    duration: u64,
}
impl UserRow {
    fn recorded(&self) -> bool {
        self.traffic.is_some() || self.completed > 0
    }
    fn value(&self, field: &str) -> Option<u64> {
        match field {
            "traffic" => self.traffic.map(Traffic::total),
            "down" => self.traffic.map(|t| t.down),
            "up" => self.traffic.map(|t| t.up),
            "sessions" => Some(self.completed),
            "duration" => Some(self.duration),
            _ => None,
        }
    }
    fn into_json(self) -> Value {
        json!({"username":self.username,"recorded":self.recorded(),"down_bytes":self.traffic.map(|t|t.down),"up_bytes":self.traffic.map(|t|t.up),
            "connections":self.traffic.map(|t|t.starts),"discontinuities":self.traffic.map(|t|t.gaps),"completed_sessions":self.completed,"duration_secs":self.duration})
    }
}

fn compare(a: &UserRow, b: &UserRow, field: &str, descending: bool) -> Ordering {
    let order = if field == "username" {
        let cmp = a.username.cmp(&b.username);
        if descending {
            cmp.reverse()
        } else {
            cmp
        }
    } else {
        match (a.value(field), b.value(field)) {
            (Some(a), Some(b)) => {
                if descending {
                    b.cmp(&a)
                } else {
                    a.cmp(&b)
                }
            }
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            _ => Ordering::Equal,
        }
    };
    order.then_with(|| a.username.cmp(&b.username))
}

impl Statistics {
    pub(crate) fn users_overview(
        &self,
        accounts: HashMap<String, String>,
        query: OverviewQuery,
        now: u64,
    ) -> Result<Value> {
        let window = query.window(now)?;
        let (page, limit, field, descending, search) = query.options()?;
        let bucket = window.bucket();
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        // Account keys include an incarnation identifier. A deleted account
        // or a recreated username never gets attributed to a different user.
        let mut users: HashMap<String, UserRow> = accounts
            .into_iter()
            .map(|(key, username)| {
                (
                    key,
                    UserRow {
                        username,
                        traffic: None,
                        completed: 0,
                        duration: 0,
                    },
                )
            })
            .collect();
        let mut series = BTreeMap::<u64, Traffic>::new();
        let mut first: Option<u64> = None;
        let mut last: Option<u64> = None;
        if let Some(c) = &inner.connection {
            traffic_rows(c, window, bucket, None, |key, t, traffic, from, to| {
                if let Some(user) = users.get_mut(&key) {
                    user.traffic
                        .get_or_insert_with(Traffic::default)
                        .add(traffic);
                    series.entry(t).or_default().add(traffic);
                    first = Some(first.map_or(from, |v| v.min(from)));
                    last = Some(last.map_or(to, |v| v.max(to)));
                }
            })?;
            let mut statement=c.prepare("SELECT account_key,COUNT(*),TOTAL(MAX(0,ended-started)) FROM sessions WHERE ended>=?1 AND ended<=?2 GROUP BY account_key")?;
            let mut rows = statement.query(params![window.since, window.until])?;
            while let Some(row) = rows.next()? {
                let key: String = row.get(0)?;
                if let Some(user) = users.get_mut(&key) {
                    user.completed = row.get(1)?;
                    user.duration = row.get::<_, f64>(2)? as u64;
                }
            }
        }
        let accounts_total = users.len();
        let mut summary = Traffic::default();
        let mut traffic_observed = false;
        let mut recorded_users = 0usize;
        let mut completed = 0u64;
        let mut duration = 0u64;
        for user in users.values() {
            if let Some(p) = user.traffic {
                traffic_observed = true;
                summary.add(p);
            }
            if user.recorded() {
                recorded_users += 1;
            }
            completed = completed.saturating_add(user.completed);
            duration = duration.saturating_add(user.duration);
        }
        let mut rows: Vec<_> = users
            .into_values()
            .filter(|row| {
                row.username.to_ascii_lowercase().contains(&search)
                    && (!query.recorded_only.unwrap_or(false) || row.recorded())
            })
            .collect();
        rows.sort_by(|a, b| compare(a, b, field, descending));
        let matching = rows.len();
        let pages = matching.div_ceil(limit as usize).max(1);
        let page = (page as usize).min(pages);
        let start = (page - 1) * limit as usize;
        let rows: Vec<_> = rows
            .into_iter()
            .skip(start)
            .take(limit as usize)
            .map(UserRow::into_json)
            .collect();
        let points: Vec<_> = series.into_iter().map(|(t, p)| p.point(t)).collect();
        Ok(
            json!({"ok":true,"since":window.since,"until":window.until,"server_time":now,
            "recording":inner.settings.enabled,"database_exists":inner.connection.is_some(),"storage_error":inner.error,
            "capacity_eviction":capacity_status(inner.connection.as_ref())?,
            "session_quality":session_quality(&inner,now)?,"summary":{"accounts":accounts_total,"recorded_users":recorded_users,
                "down_bytes":traffic_observed.then_some(summary.down),"up_bytes":traffic_observed.then_some(summary.up),"connections":traffic_observed.then_some(summary.starts),
                "discontinuities":summary.gaps,"completed_sessions":completed,"duration_secs":duration,"traffic_first":first,"traffic_last":last},
            "chart":{"bucket":bucket.name(),"step_secs":bucket.step(),"points":points},
            "rows":rows,"matching_count":matching,"page":page,"page_size":limit,"pages":pages}),
        )
    }

    /// New opt-in response for the detailed user dialog. Long periods never
    /// return hundreds of daily observations. Legacy callers keep their API.
    pub(crate) fn user_traffic_rollup(
        &self,
        account: &str,
        window: HistoryWindow,
    ) -> Result<Value> {
        let bucket = window.bucket();
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        let mut series = BTreeMap::<u64, Traffic>::new();
        if let Some(c) = &inner.connection {
            traffic_rows(c, window, bucket, Some(account), |_, t, p, _, _| {
                series.entry(t).or_default().add(p);
            })?;
        }
        let points: Vec<_> = series.into_iter().map(|(t, p)| p.point(t)).collect();
        Ok(
            json!({"points":points,"bucket":bucket.name(),"step_secs":bucket.step(),"recording":inner.settings.enabled}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::statistics::SCHEMA;
    #[test]
    fn calendar_windows_are_utc_exact_and_bounded() {
        let (start, end) = month_bounds("2024-02").unwrap();
        assert_eq!((start, end), (1706745600, 1709251199));
        assert_eq!(end - start + 1, 29 * DAY);
        assert_eq!(
            month_bounds("2023-02").map(|(a, b)| b - a + 1),
            Some(28 * DAY)
        );
        assert_eq!(
            month_bounds("2024-12").unwrap().1 + 1,
            month_bounds("2025-01").unwrap().0
        );
        let q = OverviewQuery {
            month: Some("2024-02".into()),
            ..Default::default()
        };
        assert_eq!(
            q.window(end + 1).unwrap(),
            HistoryWindow {
                since: start,
                until: end
            }
        );
        assert_eq!(q.window(start + 10).unwrap().until, start + 10);
        assert!(q.window(start - 1).is_err());
        assert!(OverviewQuery {
            month: Some("2024-13".into()),
            ..Default::default()
        }
        .window(end)
        .is_err());
        assert!(OverviewQuery {
            days: Some(730),
            month: Some("2024-02".into()),
            ..Default::default()
        }
        .window(end)
        .is_err());
        let rolling = OverviewQuery {
            days: Some(7),
            ..Default::default()
        }
        .window(end + 3600)
        .unwrap();
        assert_eq!(rolling.since % DAY, 0);
        assert!(OverviewQuery {
            days: Some(731),
            ..Default::default()
        }
        .window(end)
        .is_err());
        assert!(OverviewQuery {
            sort: Some("bad_desc".into()),
            ..Default::default()
        }
        .options()
        .is_err());
    }
    #[test]
    fn aggregates_are_scoped_paged_sorted_and_do_not_mix_session_traffic() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        let (start, end) = month_bounds("2024-02").unwrap();
        let key = "\0alice:new";
        let old = "\0alice:old";
        for (res, t, k, n, down, up) in [
            (DAY, start, key, "alice", 20, 5),
            (DAY, start + DAY, key, "alice", 40, 7),
            (DAY, start, old, "alice", 999, 999),
            (DAY, start, "bob", "bob", 10, 2),
            (300, start, key, "alice", 1000, 1000),
            (DAY, end + 1, key, "alice", 500, 500),
        ] {
            c.execute(
                "INSERT INTO users VALUES (?1,?2,?3,?4,?5,?6,1,0)",
                params![res, t, k, n, down, up],
            )
            .unwrap();
        }
        for (id, k, n, a, b) in [
            ("1", key, "alice", start - 20, start + 10),
            ("2", key, "alice", end - 30, end),
            ("3", old, "alice", start, start + 20),
            ("4", "bob", "bob", end, end + 1),
        ] {
            c.execute(
                "INSERT INTO sessions VALUES (?1,?2,?3,?4,?5,'p',999,999)",
                params![id, a, b, n, k],
            )
            .unwrap();
        }
        let stats = Statistics::default();
        stats.inner.lock().unwrap().connection = Some(c);
        let accounts = || {
            HashMap::from([
                (key.into(), "alice".into()),
                ("bob".into(), "bob".into()),
                ("carol".into(), "carol".into()),
            ])
        };
        let result = stats
            .users_overview(
                accounts(),
                OverviewQuery {
                    month: Some("2024-02".into()),
                    limit: Some(1),
                    ..Default::default()
                },
                end + 1,
            )
            .unwrap();
        assert_eq!(result["summary"]["down_bytes"], 70);
        assert_eq!(result["summary"]["up_bytes"], 14);
        assert_eq!(result["summary"]["completed_sessions"], 2);
        assert_eq!(result["summary"]["duration_secs"], 60);
        assert_eq!(result["rows"][0]["username"], "alice");
        assert_eq!(result["rows"][0]["down_bytes"], 60);
        assert_eq!(result["pages"], 3);
        assert_eq!(result["chart"]["points"].as_array().unwrap().len(), 2);
        assert_eq!(result["chart"]["bucket"], "day");
        let filtered = stats
            .users_overview(
                accounts(),
                OverviewQuery {
                    month: Some("2024-02".into()),
                    search: Some("BOB".into()),
                    ..Default::default()
                },
                end + 1,
            )
            .unwrap();
        assert_eq!(filtered["matching_count"], 1);
        assert_eq!(filtered["rows"][0]["username"], "bob");
        assert_eq!(filtered["summary"], result["summary"]);
        let page = stats
            .users_overview(
                accounts(),
                OverviewQuery {
                    month: Some("2024-02".into()),
                    limit: Some(1),
                    page: Some(99),
                    ..Default::default()
                },
                end + 1,
            )
            .unwrap();
        assert_eq!(page["page"], 3);
        assert_eq!(page["rows"][0]["username"], "carol");
        assert!(page["rows"][0]["down_bytes"].is_null());
        let detail = stats
            .user_traffic_rollup(key, HistoryWindow::new(start, end).unwrap())
            .unwrap();
        assert_eq!(detail["points"][0]["down_bytes"], 20);
        let long = stats
            .users_overview(
                accounts(),
                OverviewQuery {
                    days: Some(730),
                    recorded_only: Some(true),
                    ..Default::default()
                },
                end + 1,
            )
            .unwrap();
        assert_eq!(long["chart"]["bucket"], "month");
        assert_eq!(long["chart"]["points"].as_array().unwrap().len(), 2);
        assert_eq!(long["matching_count"], 2);
    }
    #[test]
    fn disabled_fresh_install_is_not_fabricated() {
        let result = Statistics::default()
            .users_overview(
                HashMap::from([("alice".into(), "alice".into())]),
                OverviewQuery::default(),
                1709251200,
            )
            .unwrap();
        assert_eq!(result["recording"], false);
        assert_eq!(result["database_exists"], false);
        assert!(result["summary"]["down_bytes"].is_null());
        assert!(result["chart"]["points"].as_array().unwrap().is_empty());
    }
}
