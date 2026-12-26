//! Read-only, bounded aggregations of optional statistics. Never use these
//! observations to calculate authoritative accounting or enforce quotas.
use super::{capacity_status, session_quality, Statistics, CALENDAR_DETAIL, DAY};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OpenFlags};
use serde::Deserialize;
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::Duration;

mod profiles;
mod report;
pub(crate) mod snapshot;

pub(crate) fn validate_report_offset(minutes: i16) -> Result<()> {
    anyhow::ensure!(
        (-720..=840).contains(&minutes) && minutes % 15 == 0,
        "Report UTC offset must be -12:00 to +14:00 in 15-minute increments"
    );
    Ok(())
}

#[derive(Clone, Copy, Default)]
struct CalendarZone(i16);
impl CalendarZone {
    fn new(minutes: i16) -> Result<Self> {
        validate_report_offset(minutes)?;
        Ok(Self(minutes))
    }
    fn seconds(self) -> i64 {
        i64::from(self.0) * 60
    }
    fn local(self, t: u64) -> i64 {
        (t.min(i64::MAX as u64) as i64).saturating_add(self.seconds())
    }
    fn utc(self, t: i64) -> u64 {
        t.saturating_sub(self.seconds()).max(0) as u64
    }
    fn day_start(self, t: u64) -> u64 {
        self.utc(self.local(t).div_euclid(DAY as i64) * DAY as i64)
    }
    fn period_sql(self, bucket: Bucket, column: &str) -> String {
        let shift = self.seconds();
        let local = format!("({column}+({shift}))");
        let start = match bucket {
            Bucket::Hour => format!("({local}/3600)*3600"),
            Bucket::Day => format!("({local}/86400)*86400"),
            Bucket::Week => format!("(({local}+259200)/604800)*604800-259200"),
            Bucket::Month => {
                format!("CAST(strftime('%s',{local},'unixepoch','start of month') AS INTEGER)")
            }
        };
        format!("MAX(0,({start})-({shift}))")
    }
    fn month_end_sql(self, column: &str) -> String {
        let shift = self.seconds();
        format!("CAST(strftime('%s',({column}+({shift})),'unixepoch','start of month','+1 month') AS INTEGER)-({shift})-1")
    }
}

/// A quarter-hour bucket wins over its constituent five-minute rows. Older
/// detailed data remains usable until its retention expires; UTC daily totals
/// cannot be split and are deliberately never mixed into non-UTC reports.
fn traffic_source(resolution: u64) -> &'static str {
    if resolution == CALENDAR_DETAIL {
        "(SELECT resolution,t,account_key,username,down,up,sessions,discontinuities FROM users WHERE resolution=900
          UNION ALL SELECT 900,t,account_key,username,down,up,sessions,discontinuities FROM users f
          WHERE f.resolution=300 AND NOT EXISTS(SELECT 1 FROM users d WHERE d.resolution=900 AND d.account_key=f.account_key AND d.t=(f.t/900)*900))"
    } else {
        "users"
    }
}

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
    fn step(self) -> Option<u64> {
        match self {
            Self::Hour => Some(3600),
            Self::Day => Some(DAY),
            Self::Week => Some(7 * DAY),
            Self::Month => None,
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
    let leap = |y: u64| y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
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

fn day_bounds(value: &str) -> Option<(u64, u64)> {
    let b = value.as_bytes();
    if b.len() != 10 || b[7] != b'-' || !b[8..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let (month_start, month_end) = month_bounds(value.get(..7)?)?;
    let day: u64 = value.get(8..)?.parse().ok()?;
    if day == 0 || day > (month_end - month_start + 1) / DAY {
        return None;
    }
    let start = month_start + (day - 1) * DAY;
    Some((start, start + DAY - 1))
}

#[derive(Clone, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct OverviewQuery {
    pub snapshot: Option<String>,
    pub days: Option<u64>,
    pub profile: Option<String>,
    pub month: Option<String>,
    pub until: Option<u64>,
    pub page: Option<u32>,
    pub limit: Option<u32>,
    pub search: Option<String>,
    pub sort: Option<String>,
    pub recorded_only: Option<bool>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub selected: Option<String>,
    pub mode: Option<String>,
    pub group: Option<String>,
    pub chart_group: Option<String>,
    pub utc_offset_minutes: Option<i16>,
}

impl OverviewQuery {
    /// Month, custom and multi-day windows use the chosen civil calendar.
    #[cfg(test)]
    pub fn window(&self, now: u64) -> Result<HistoryWindow> {
        self.window_in_zone(
            now,
            CalendarZone::new(self.utc_offset_minutes.unwrap_or(0))?,
        )
    }
    fn window_in_zone(&self, now: u64, zone: CalendarZone) -> Result<HistoryWindow> {
        let end = self.until.unwrap_or(now);
        anyhow::ensure!(end <= now, "Future history window");
        if self.from.is_some() || self.to.is_some() {
            anyhow::ensure!(
                self.days.is_none() && self.month.is_none(),
                "Conflicting history windows"
            );
            let (local_start, _) = day_bounds(self.from.as_deref().context("Start date required")?)
                .context("Invalid start date")?;
            let (local_last_start, local_last_end) =
                day_bounds(self.to.as_deref().context("End date required")?)
                    .context("Invalid end date")?;
            let (start, last_start, last_end) = (
                zone.utc(local_start as i64),
                zone.utc(local_last_start as i64),
                zone.utc(local_last_end as i64),
            );
            anyhow::ensure!(
                start <= last_start
                    && last_start - start <= 729 * DAY
                    && last_start <= now
                    && start >= zone.day_start(now).saturating_sub(730 * DAY)
                    && self.until.is_none_or(|t| t <= last_end),
                "Date range outside available history"
            );
            return HistoryWindow::new(start, end.min(last_end));
        }
        if let Some(month) = &self.month {
            anyhow::ensure!(self.days.is_none(), "Conflicting history windows");
            let (local_start, local_end) = month_bounds(month).context("Invalid calendar month")?;
            let (start, month_end) = (zone.utc(local_start as i64), zone.utc(local_end as i64));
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
            zone.day_start(end).saturating_sub((days - 1) * DAY)
        };
        HistoryWindow::new(start, end)
    }

    fn options(&self) -> Result<(u32, u32, &str, bool, String)> {
        let page = self.page.unwrap_or(1);
        let limit = self.limit.unwrap_or(50);
        let sort = self.sort.as_deref().unwrap_or("traffic_desc");
        let search = self.search.as_deref().unwrap_or("");
        let (field, direction) = sort.split_once('_').context("Invalid history sorting")?;
        anyhow::ensure!(
            (1..=100_000).contains(&page)
                && (1..=100).contains(&limit)
                && search.chars().count() <= 256
                && (["username", "traffic", "down", "up", "sessions", "duration"].contains(&field)
                    || field == "period" && self.mode()? != "users")
                && ["asc", "desc"].contains(&direction),
            "Invalid history table options"
        );
        Ok((
            page,
            limit,
            field,
            direction == "desc",
            search.trim().to_ascii_lowercase(),
        ))
    }

    fn mode(&self) -> Result<&str> {
        let mode = self.mode.as_deref().unwrap_or("users");
        anyhow::ensure!(
            ["users", "periods", "user_periods"].contains(&mode),
            "Invalid report mode"
        );
        Ok(mode)
    }

    fn source_resolution(&self, zone: CalendarZone) -> u64 {
        if self.days == Some(1) {
            300
        } else if zone.0 != 0 {
            CALENDAR_DETAIL
        } else {
            DAY
        }
    }

    fn group_bucket(&self, window: HistoryWindow, chart: bool) -> Result<Bucket> {
        let adaptive = if self.days == Some(1) {
            Bucket::Hour
        } else if window.until - window.since <= 31 * DAY {
            Bucket::Day
        } else if window.until - window.since <= 90 * DAY {
            Bucket::Week
        } else {
            Bucket::Month
        };
        let name = if chart {
            self.chart_group.as_deref()
        } else {
            self.group.as_deref()
        };
        let bucket = match name.unwrap_or("auto") {
            "auto" => adaptive,
            "hour" if self.days == Some(1) => Bucket::Hour,
            "day" => Bucket::Day,
            "week" => Bucket::Week,
            "month" => Bucket::Month,
            _ => anyhow::bail!("Invalid statistics grouping"),
        };
        // The chart is always bounded; the report itself keeps the requested
        // day/week/month grouping and paginates all recorded rows.
        if chart
            && bucket
                .step()
                .is_some_and(|step| (window.until - window.since) / step + 2 > 100)
        {
            Ok(adaptive)
        } else {
            Ok(bucket)
        }
    }

    fn scoped_accounts(
        &self,
        mut accounts: HashMap<String, String>,
    ) -> Result<HashMap<String, String>> {
        if let Some(selected) = &self.selected {
            anyhow::ensure!(selected.len() <= 8192, "Too many selected users");
            let names: Vec<String> =
                serde_json::from_str(selected).context("Invalid selected users")?;
            anyhow::ensure!(
                names.len() <= 50 && names.iter().all(|n| crate::util::is_valid_ident(n)),
                "Invalid selected users"
            );
            if !names.is_empty() {
                let names: std::collections::HashSet<_> = names.into_iter().collect();
                accounts.retain(|_, username| names.contains(username));
            }
        }
        Ok(accounts)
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
    resolution: u64,
    zone: CalendarZone,
    account: Option<&str>,
    mut take: impl FnMut(String, u64, Traffic, u64, u64),
) -> Result<()> {
    let filter = if account.is_some() {
        " AND account_key=?4"
    } else {
        ""
    };
    let sql=format!("SELECT account_key, {} AS period, TOTAL(down), TOTAL(up), TOTAL(sessions), TOTAL(discontinuities), MIN(t), MAX(t)
        FROM {} WHERE resolution=?1 AND t>=?2 AND t<=?3{} GROUP BY account_key,period",zone.period_sql(bucket,"t"),traffic_source(resolution),filter);
    let mut statement = c.prepare(&sql)?;
    let mut rows = if let Some(key) = account {
        statement.query(params![resolution, window.since, window.until, key])?
    } else {
        statement.query(params![resolution, window.since, window.until])?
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

/// Persistent reports use an independent read-only WAL connection. The
/// potentially expensive grouping/export does not hold the sampler mutex.
pub(super) fn open_report_reader(path: &Path) -> Result<Connection> {
    anyhow::ensure!(
        std::fs::symlink_metadata(path)?.file_type().is_file(),
        "Invalid statistics path"
    );
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    c.busy_timeout(Duration::from_secs(2))?;
    Ok(c)
}

impl Statistics {
    pub(crate) fn report_offset_minutes(&self, requested: Option<i16>) -> Result<i16> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        let offset = requested.unwrap_or(inner.settings.report_utc_offset_minutes);
        validate_report_offset(offset)?;
        Ok(offset)
    }
    pub(crate) fn users_overview(
        &self,
        accounts: HashMap<String, String>,
        query: OverviewQuery,
        now: u64,
    ) -> Result<Value> {
        anyhow::ensure!(
            query.profile.is_none(),
            "Use a profile report for profile filters"
        );
        let (page, limit, field, descending, search) = query.options()?;
        let mode = query.mode()?;
        let accounts = query.scoped_accounts(accounts)?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        let configured_offset = inner.settings.report_utc_offset_minutes;
        let zone = CalendarZone::new(query.utc_offset_minutes.unwrap_or(configured_offset))
            .context("Invalid statistics period")?;
        let window = query
            .window_in_zone(now, zone)
            .context("Invalid statistics period")?;
        if let Some(snapshot) = self.reports.find(&query, window, zone)? {
            drop(inner);
            return snapshot.page(page, limit);
        }
        let bucket = query.group_bucket(window, true)?;
        let report_bucket = query.group_bucket(window, false)?;
        let resolution = query.source_resolution(zone);
        let recording = inner.settings.enabled;
        let database_exists = inner.connection.is_some();
        let storage_error = inner.error.clone();
        let capacity_eviction = capacity_status(inner.connection.as_ref())?;
        let session_quality = session_quality(&inner, now)?;
        let reader = if database_exists {
            inner.path.as_deref().map(open_report_reader).transpose()?
        } else {
            None
        };
        // In-memory fixtures can keep using the existing connection; normal
        // filesystem reports drop the supervisor mutex before reading history.
        let held = if reader.is_some() {
            drop(inner);
            None
        } else {
            Some(inner)
        };
        let connection = reader
            .as_ref()
            .or_else(|| held.as_ref().and_then(|i| i.connection.as_ref()));
        // The summary, chart, rows and CSV must come from the same read
        // transaction. Limit the TEMP database and release the WAL immediately
        // after materialization. No snapshots hold a sampler lock.
        let mut tx = reader
            .as_ref()
            .map(|c| {
                c.execute_batch(
                    "PRAGMA temp_store=FILE; PRAGMA temp.cache_size=-256; PRAGMA temp.max_page_count=32768;",
                )?;
                report::scoped(c, &accounts)
            })
            .transpose()?;
        // Account keys include an incarnation identifier. A deleted account
        // or a recreated username never gets attributed to a different user.
        let mut users: HashMap<String, UserRow> = accounts
            .iter()
            .map(|(key, username)| {
                (
                    key.clone(),
                    UserRow {
                        username: username.clone(),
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
        if let Some(c) = connection {
            traffic_rows(
                c,
                window,
                bucket,
                resolution,
                zone,
                None,
                |key, t, traffic, from, to| {
                    if let Some(user) = users.get_mut(&key) {
                        user.traffic
                            .get_or_insert_with(Traffic::default)
                            .add(traffic);
                        series.entry(t).or_default().add(traffic);
                        first = Some(first.map_or(from, |v| v.min(from)));
                        last = Some(last.map_or(to, |v| v.max(to)));
                    }
                },
            )?;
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
        let (rows, matching, page, pages) = if let Some(tx) = tx.take() {
            let count = report::freeze(&tx, &query, window, report_bucket, zone)?;
            tx.commit()?;
            (Vec::new(), count, page as usize, 0)
        } else if mode == "users" {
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
            (rows, matching, page, pages)
        } else if let Some(c) = connection {
            report::page(c, &accounts, &query, window, report_bucket, zone)?
        } else {
            (Vec::new(), 0, 1, 1)
        };
        let points: Vec<_> = series.into_iter().map(|(t, p)| p.point(t)).collect();
        let response = json!({"ok":true,"since":window.since,"until":window.until,"server_time":now,
            "utc_offset_minutes":zone.0,"configured_utc_offset_minutes":configured_offset,
            "recording":recording,"database_exists":database_exists,"storage_error":storage_error,
            "capacity_eviction":capacity_eviction,
            "session_quality":session_quality,"summary":{"accounts":accounts_total,"recorded_users":recorded_users,
                "down_bytes":traffic_observed.then_some(summary.down),"up_bytes":traffic_observed.then_some(summary.up),"connections":traffic_observed.then_some(summary.starts),
                "discontinuities":summary.gaps,"completed_sessions":completed,"duration_secs":duration,"traffic_first":first,"traffic_last":last},
            "chart":{"bucket":bucket.name(),"step_secs":bucket.step(),"points":points},
            "report":{"mode":mode,"bucket":report_bucket.name()},
            "rows":rows,"matching_count":matching,"page":page,"page_size":limit,"pages":pages});
        drop(tx);
        if let Some(reader) = reader {
            let snapshot = snapshot::Snapshot::new(&query, window, zone, response, reader)?;
            let result = snapshot.page(page as u32, limit)?;
            self.reports.insert(snapshot)?;
            return Ok(result);
        }
        Ok(response)
    }

    /// New opt-in response for the detailed user dialog. Long periods never
    /// return hundreds of daily observations. Legacy callers keep their API.
    #[cfg(test)]
    pub(crate) fn user_traffic_rollup(
        &self,
        account: &str,
        window: HistoryWindow,
    ) -> Result<Value> {
        self.user_traffic_rollup_source(account, window, false, 0)
    }

    pub(crate) fn user_traffic_rollup_source(
        &self,
        account: &str,
        window: HistoryWindow,
        calendar: bool,
        offset: i16,
    ) -> Result<Value> {
        let zone = CalendarZone::new(offset)?;
        let bucket = if calendar && window.until - window.since <= DAY {
            Bucket::Day
        } else {
            window.bucket()
        };
        let resolution = if !calendar && matches!(bucket, Bucket::Hour) {
            300
        } else if zone.0 != 0 {
            CALENDAR_DETAIL
        } else {
            DAY
        };
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        let mut series = BTreeMap::<u64, Traffic>::new();
        if let Some(c) = &inner.connection {
            traffic_rows(
                c,
                window,
                bucket,
                resolution,
                zone,
                Some(account),
                |_, t, p, _, _| {
                    series.entry(t).or_default().add(p);
                },
            )?;
        }
        let points: Vec<_> = series.into_iter().map(|(t, p)| p.point(t)).collect();
        Ok(
            json!({"points":points,"bucket":bucket.name(),"step_secs":bucket.step(),"recording":inner.settings.enabled}),
        )
    }

    pub(crate) fn users_report_csv(
        &self,
        accounts: HashMap<String, String>,
        query: OverviewQuery,
        now: u64,
    ) -> Result<Value> {
        anyhow::ensure!(
            query.profile.is_none(),
            "Use a profile report for profile filters"
        );
        let accounts = query.scoped_accounts(accounts)?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        let zone = CalendarZone::new(
            query
                .utc_offset_minutes
                .unwrap_or(inner.settings.report_utc_offset_minutes),
        )
        .context("Invalid statistics period")?;
        let window = query
            .window_in_zone(now, zone)
            .context("Invalid statistics period")?;
        let bucket = query.group_bucket(window, false)?;
        if let Some(snapshot) = self.reports.find(&query, window, zone)? {
            drop(inner);
            return snapshot.csv();
        }
        if inner.connection.is_some() {
            if let Some(path) = inner.path.clone() {
                let reader = open_report_reader(&path)?;
                drop(inner);
                return report::csv(&reader, &accounts, &query, window, bucket, zone);
            }
        }
        if let Some(c) = &inner.connection {
            report::csv(c, &accounts, &query, window, bucket, zone)
        } else {
            let c = Connection::open_in_memory()?;
            c.execute_batch(super::SCHEMA)?;
            report::csv(&c, &accounts, &query, window, bucket, zone)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::statistics::SCHEMA;

    #[test]
    fn search_limit_counts_unicode_scalars_not_utf8_bytes() {
        for character in ["a", "я", "🚲", " "] {
            let mut query = OverviewQuery {
                search: Some(character.repeat(256)),
                ..Default::default()
            };
            assert!(query.options().is_ok());
            query.search = Some(character.repeat(257));
            assert!(query.options().is_err());
        }
    }

    #[test]
    fn pinned_pages_and_csv_share_one_snapshot_across_writes() {
        let dir = std::env::temp_dir().join(format!("qeli-report-{}", rand::random::<u64>()));
        let path = dir.join("statistics.sqlite3");
        let stats = Statistics::default();
        stats.configure_path(path).unwrap();
        stats
            .save(
                super::super::Settings {
                    enabled: true,
                    ..Default::default()
                },
                0,
            )
            .unwrap();
        let now = 1_798_151_155;
        let accounts = || HashMap::from([("a".into(), "ann".into()), ("b".into(), "bob".into())]);
        let data = |amount| {
            stats
                .inner
                .lock()
                .unwrap()
                .connection
                .as_ref()
                .unwrap()
                .execute(
                    "INSERT OR REPLACE INTO users VALUES (86400,?1,'a','ann',100,0,1,0),
                (86400,?1,'b','bob',?2,0,1,0)",
                    params![now / DAY * DAY, amount],
                )
                .unwrap();
        };
        data(90);
        for mode in ["users", "user_periods", "periods"] {
            let mut query = OverviewQuery {
                days: Some(30),
                mode: Some(mode.into()),
                limit: Some(1),
                ..Default::default()
            };
            data(90);
            let first = stats
                .users_overview(accounts(), query.clone(), now)
                .unwrap();
            assert_eq!(first["summary"]["down_bytes"], 190);
            query.until = Some(now);
            let csv = stats
                .users_report_csv(accounts(), query.clone(), now)
                .unwrap();
            data(140);
            query.page = Some(2);
            let legacy = stats
                .users_overview(accounts(), query.clone(), now + 300)
                .unwrap();
            assert_eq!(legacy["snapshot"], first["snapshot"]);
            query.snapshot = Some(first["snapshot"].as_str().unwrap().into());
            let next = stats
                .users_overview(accounts(), query.clone(), now + 300)
                .unwrap();
            assert_eq!(next["summary"], first["summary"]);
            if mode != "periods" {
                assert_eq!(first["rows"][0]["username"], "ann");
                assert_eq!(next["rows"][0]["username"], "bob");
            }
            assert_eq!(
                stats
                    .users_report_csv(accounts(), query.clone(), now + 300)
                    .unwrap(),
                csv
            );
            query.search = Some("changed".into());
            assert!(stats
                .users_overview(accounts(), query.clone(), now + 300)
                .is_err());
            query.search = None;
            query.snapshot = Some("expired".into());
            assert!(stats
                .users_report_csv(accounts(), query.clone(), now + 300)
                .is_err());
            query.snapshot = None;
            query.until = None;
            let fresh = stats.users_overview(accounts(), query, now + 300).unwrap();
            assert_eq!(fresh["summary"]["down_bytes"], 240);
        }
        drop(stats);
        std::fs::remove_dir_all(dir).unwrap();
    }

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
            month_bounds("2000-02").map(|(a, b)| b - a + 1),
            Some(29 * DAY)
        );
        assert_eq!(
            month_bounds("2100-02").map(|(a, b)| b - a + 1),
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
