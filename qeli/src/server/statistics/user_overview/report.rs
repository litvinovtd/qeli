//! Paginated historical reports and bounded CSV extraction. All account
//! identities come from the current configuration; never join only by name.
use super::{traffic_source, Bucket, CalendarZone, HistoryWindow, OverviewQuery};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, Row, Transaction};
use serde_json::{json, Value};
use std::collections::HashMap;

pub(super) const EXPORT_ROWS: usize = 100_000;
pub(super) const EXPORT_BYTES: usize = 16 * 1024 * 1024;
pub(super) const EXPORT_ERROR: &str =
    "Report is too large. Narrow the date range or select fewer users.";

/// A temporary account table avoids SQLite parameter-count limits and keeps
/// embedded NULs in incarnation keys intact. Dropping this transaction rolls
/// back only temporary state; the main history database is never modified.
pub(super) fn scoped<'a>(
    c: &'a Connection,
    accounts: &HashMap<String, String>,
) -> Result<Transaction<'a>> {
    let tx = c.unchecked_transaction()?;
    tx.execute_batch("CREATE TEMP TABLE report_accounts(account_key TEXT PRIMARY KEY, username TEXT NOT NULL) WITHOUT ROWID")?;
    {
        let mut insert = tx.prepare("INSERT INTO temp.report_accounts VALUES(?1,?2)")?;
        for (key, name) in accounts {
            insert.execute(params![key, name])?;
        }
    }
    Ok(tx)
}

struct Plan {
    query: String,
    order: String,
    search: String,
    recorded: bool,
    resolution: u64,
    page: u32,
    limit: u32,
}

fn plan(query: &OverviewQuery, bucket: Bucket, zone: CalendarZone) -> Result<Plan> {
    let (page, limit, field, descending, search) = query.options()?;
    let mode = query.mode()?;
    let name = if mode == "periods" {
        "''"
    } else {
        "a.username"
    };
    let traffic_period = if mode == "users" {
        "0".into()
    } else {
        zone.period_sql(bucket, "u.t")
    };
    let session_period = if mode == "users" {
        "0".into()
    } else {
        zone.period_sql(bucket, "s.ended")
    };
    let keys = if mode == "users" {
        "SELECT username,0 AS t FROM temp.report_accounts"
    } else {
        "SELECT username,t FROM traffic UNION SELECT username,t FROM finished"
    };
    let (begin, end): (&str, String) = if mode == "users" {
        ("?2", "?3".into())
    } else {
        let end = match bucket.step() {
            Some(step) => format!("MIN(?3,k.t+{}-1)", step),
            None => format!("MIN(?3,{})", zone.month_end_sql("k.t")),
        };
        ("MAX(?2,k.t)", end)
    };
    let resolution = query.source_resolution(zone);
    let source = traffic_source(resolution);
    let sql = format!("WITH traffic AS (
        SELECT {name} AS username,{traffic_period} AS t,TOTAL(u.down) AS down,TOTAL(u.up) AS up,
            TOTAL(u.sessions) AS starts,TOTAL(u.discontinuities) AS gaps
        FROM {source} u JOIN temp.report_accounts a ON a.account_key=u.account_key
        WHERE u.resolution=?1 AND u.t>=?2 AND u.t<=?3 GROUP BY 1,2
    ), finished AS (
        SELECT {name} AS username,{session_period} AS t,COUNT(*) AS completed,TOTAL(MAX(0,s.ended-s.started)) AS duration
        FROM sessions s JOIN temp.report_accounts a ON a.account_key=s.account_key
        WHERE s.ended>=?2 AND s.ended<=?3 GROUP BY 1,2
    ), keys AS ({keys}), report AS (
        SELECT k.username,k.t,traffic.down,traffic.up,traffic.starts,traffic.gaps,
            COALESCE(finished.completed,0) AS completed,COALESCE(finished.duration,0) AS duration,
            {begin} AS start_time,{end} AS end_time
        FROM keys k LEFT JOIN traffic ON k.username=traffic.username AND k.t=traffic.t
        LEFT JOIN finished ON k.username=finished.username AND k.t=finished.t
        WHERE (?4='' OR instr(lower(k.username),?4)>0)
          AND (?5=0 OR traffic.down IS NOT NULL OR finished.completed>0)
    )");
    let field = match field {
        "username" => "username COLLATE NOCASE",
        "period" => "t",
        "traffic" => "(down+up)",
        "down" => "down",
        "up" => "up",
        "sessions" => "completed",
        "duration" => "duration",
        _ => anyhow::bail!("Invalid report sorting"),
    };
    let direction = if descending { "DESC" } else { "ASC" };
    Ok(Plan {
        query:sql,
        order:format!("({field}) IS NULL ASC,{field} {direction},username COLLATE NOCASE ASC,username ASC,t ASC"),
        search:if mode=="periods"{String::new()}else{search},
        recorded:query.recorded_only.unwrap_or(false),
        resolution,
        page,
        limit,
    })
}

struct ReportRow {
    name: String,
    t: u64,
    down: Option<u64>,
    up: Option<u64>,
    starts: Option<u64>,
    gaps: Option<u64>,
    completed: u64,
    duration: u64,
    since: u64,
    until: u64,
    start_iso: String,
    end_iso: String,
}

impl ReportRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        let read_num = |i| -> rusqlite::Result<Option<u64>> {
            Ok(row.get::<_, Option<f64>>(i)?.map(|v| v as u64))
        };
        Ok(Self {
            name: row.get(0)?,
            t: row.get(1)?,
            down: read_num(2)?,
            up: read_num(3)?,
            starts: read_num(4)?,
            gaps: read_num(5)?,
            completed: row.get(6)?,
            duration: row.get::<_, f64>(7)? as u64,
            since: row.get(8)?,
            until: row.get(9)?,
            start_iso: row.get(10)?,
            end_iso: row.get(11)?,
        })
    }
    fn json(self) -> Value {
        json!({"username":self.name,"t":self.t,"since":self.since,"until":self.until,
            "recorded":self.down.is_some()||self.completed>0,"down_bytes":self.down,"up_bytes":self.up,
            "connections":self.starts,"discontinuities":self.gaps,"completed_sessions":self.completed,"duration_secs":self.duration})
    }
}

const COLUMNS: &str = "username,t,down,up,starts,gaps,completed,duration,start_time,end_time,
    strftime('%Y-%m-%dT%H:%M:%SZ',start_time,'unixepoch'),
    strftime('%Y-%m-%dT%H:%M:%SZ',end_time,'unixepoch')";

/// Materialize just this filtered, ordered result on the private reader.
/// SQLite assigns rowids in SELECT order for CREATE TABLE AS SELECT.
pub(super) fn freeze(
    tx: &Transaction<'_>,
    query: &OverviewQuery,
    window: HistoryWindow,
    bucket: Bucket,
    zone: CalendarZone,
) -> Result<usize> {
    let plan = plan(query, bucket, zone)?;
    tx.execute(
        &format!(
            "CREATE TEMP TABLE frozen AS {} SELECT * FROM report ORDER BY {}",
            plan.query, plan.order
        ),
        params![
            plan.resolution,
            window.since,
            window.until,
            plan.search,
            plan.recorded
        ],
    )?;
    tx.execute_batch("DROP TABLE temp.report_accounts")?;
    Ok(
        tx.query_row("SELECT COALESCE(MAX(rowid),0) FROM temp.frozen", [], |r| {
            r.get(0)
        })?,
    )
}

pub(super) fn frozen_page(c: &Connection, offset: u64, limit: u32) -> Result<Vec<Value>> {
    let mut statement = c.prepare(&format!(
        "SELECT {COLUMNS} FROM temp.frozen WHERE rowid>?1 ORDER BY rowid LIMIT ?2"
    ))?;
    let mut rows = statement.query(params![offset, limit])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        result.push(ReportRow::read(row)?.json());
    }
    Ok(result)
}

pub(super) fn page(
    c: &Connection,
    accounts: &HashMap<String, String>,
    query: &OverviewQuery,
    window: HistoryWindow,
    bucket: Bucket,
    zone: CalendarZone,
) -> Result<(Vec<Value>, usize, usize, usize)> {
    let plan = plan(query, bucket, zone)?;
    let (page, limit) = (plan.page, plan.limit);
    let tx = scoped(c, accounts)?;
    // COUNT OVER avoids a second full aggregation on ordinary pages. Count
    // separately only when a previously valid page vanished due to retention.
    let read_page = |page: usize| -> Result<(Vec<Value>, usize)> {
        let mut statement = tx.prepare(&format!(
            "{} SELECT {COLUMNS},COUNT(*) OVER() FROM report ORDER BY {} LIMIT ?6 OFFSET ?7",
            plan.query, plan.order
        ))?;
        let mut cursor = statement.query(params![
            plan.resolution,
            window.since,
            window.until,
            plan.search,
            plan.recorded,
            limit,
            (page - 1) * limit as usize
        ])?;
        let mut rows = Vec::new();
        let mut matching = 0usize;
        while let Some(row) = cursor.next()? {
            matching = row.get(12)?;
            rows.push(ReportRow::read(row)?.json());
        }
        Ok((rows, matching))
    };
    let (mut rows, mut matching) = read_page(page as usize)?;
    let mut page = page as usize;
    if page > 1 && rows.is_empty() {
        matching = tx.query_row(
            &format!("{} SELECT COUNT(*) FROM report", plan.query),
            params![
                plan.resolution,
                window.since,
                window.until,
                plan.search,
                plan.recorded
            ],
            |r| r.get(0),
        )?;
        page = page.min(matching.div_ceil(limit as usize).max(1));
        if matching > 0 {
            (rows, matching) = read_page(page)?;
        }
    }
    Ok((
        rows,
        matching,
        page,
        matching.div_ceil(limit as usize).max(1),
    ))
}

pub(super) fn csv_field(value: &str) -> String {
    // Spreadsheet applications can evaluate a username as a formula even in
    // quoted CSV; prefix the potentially executable forms with a literal quote.
    let prefix = if value
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@'))
    {
        "'"
    } else {
        ""
    };
    format!("\"{prefix}{}\"", value.replace('"', "\"\""))
}

fn optional_number(value: Option<u64>) -> String {
    value.map_or_else(String::new, |v| v.to_string())
}

pub(super) fn csv(
    c: &Connection,
    accounts: &HashMap<String, String>,
    query: &OverviewQuery,
    window: HistoryWindow,
    bucket: Bucket,
    zone: CalendarZone,
) -> Result<Value> {
    let plan = plan(query, bucket, zone)?;
    let tx = scoped(c, accounts)?;
    let mut statement = tx.prepare(&format!(
        "{} SELECT {COLUMNS} FROM report ORDER BY {} LIMIT ?6",
        plan.query, plan.order
    ))?;
    let mut rows = statement.query(params![
        plan.resolution,
        window.since,
        window.until,
        plan.search,
        plan.recorded,
        EXPORT_ROWS + 1
    ])?;
    render_csv(&mut rows, window, zone)
}

pub(super) fn frozen_csv(
    c: &Connection,
    window: HistoryWindow,
    zone: CalendarZone,
) -> Result<Value> {
    let mut statement = c.prepare(&format!(
        "SELECT {COLUMNS} FROM temp.frozen ORDER BY rowid LIMIT ?1"
    ))?;
    let mut rows = statement.query([EXPORT_ROWS + 1])?;
    render_csv(&mut rows, window, zone)
}

fn render_csv(
    rows: &mut rusqlite::Rows<'_>,
    window: HistoryWindow,
    zone: CalendarZone,
) -> Result<Value> {
    // BOM lets desktop spreadsheet programs recognise UTF-8 usernames.
    let mut csv=String::from("\u{feff}from_utc,to_utc,username,total_bytes,to_clients_bytes,from_clients_bytes,connections,completed_sessions,duration_seconds,counter_discontinuities\r\n");
    let mut count = 0usize;
    while let Some(row) = rows.next()? {
        anyhow::ensure!(count < EXPORT_ROWS, EXPORT_ERROR);
        let row = ReportRow::read(row).context("Could not read report row")?;
        let total = row.down.zip(row.up).map(|(a, b)| a.saturating_add(b));
        let line = [
            csv_field(&row.start_iso),
            csv_field(&row.end_iso),
            csv_field(&row.name),
            optional_number(total),
            optional_number(row.down),
            optional_number(row.up),
            optional_number(row.starts),
            row.completed.to_string(),
            row.duration.to_string(),
            optional_number(row.gaps),
        ]
        .join(",")
            + "\r\n";
        anyhow::ensure!(csv.len() + line.len() <= EXPORT_BYTES, EXPORT_ERROR);
        csv.push_str(&line);
        count += 1;
    }
    Ok(
        json!({"ok":true,"csv":csv,"rows":count,"since":window.since,"until":window.until,"utc_offset_minutes":zone.0}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::statistics::user_overview::{day_bounds, month_bounds};
    use crate::server::statistics::{Statistics, DAY, SCHEMA};

    fn query(mode: &str, group: &str) -> OverviewQuery {
        OverviewQuery {
            from: Some("2024-02-01".into()),
            to: Some("2024-03-31".into()),
            mode: Some(mode.into()),
            group: Some(group.into()),
            sort: Some("period_desc".into()),
            ..Default::default()
        }
    }

    #[test]
    fn exact_calendar_dates_selected_accounts_and_reports() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        let start = day_bounds("2024-02-01").unwrap().0;
        let end = day_bounds("2024-03-31").unwrap().1;
        let march = month_bounds("2024-03").unwrap().0;
        assert!(day_bounds("2024-02-30").is_none());
        assert!(day_bounds("2023-02-29").is_none());
        assert!(day_bounds("2024-02-29").is_some());
        for (res, t, key, name, down, up) in [
            (DAY, start, "\0alice:new", "alice", 10, 2),
            (DAY, start + DAY, "\0alice:new", "alice", 20, 3),
            (DAY, march, "\0alice:new", "alice", 40, 4),
            (DAY, start, "bob", "bob", 100, 5),
            (DAY, start, "\0alice:old", "alice", 999, 999),
            (300, start, "\0alice:new", "alice", 999, 999),
        ] {
            c.execute(
                "INSERT INTO users VALUES (?1,?2,?3,?4,?5,?6,1,0)",
                params![res, t, key, name, down, up],
            )
            .unwrap();
        }
        c.execute(
            "INSERT INTO sessions VALUES('1',?1,?2,'alice',?3,'p',999,999)",
            params![start, start + 30, "\0alice:new"],
        )
        .unwrap();
        let stats = Statistics::default();
        stats.inner.lock().unwrap().connection = Some(c);
        let accounts = || {
            HashMap::from([
                ("\0alice:new".into(), "alice".into()),
                ("bob".into(), "bob".into()),
                ("carol".into(), "carol".into()),
            ])
        };
        let now = end + 86400;
        let mut q = query("user_periods", "day");
        q.limit = Some(2);
        q.selected = Some("[\"alice\"]".into());
        assert_eq!(
            q.window(now).unwrap(),
            HistoryWindow {
                since: start,
                until: end
            }
        );
        let summary = stats.users_overview(accounts(), q, now).unwrap();
        assert_eq!(summary["summary"]["down_bytes"], 70);
        assert_eq!(summary["summary"]["accounts"], 1);
        assert_eq!(summary["matching_count"], 3);
        assert_eq!(summary["rows"][0]["t"], march);
        assert_eq!(summary["rows"][0]["down_bytes"], 40);
        assert_eq!(summary["rows"][1]["username"], "alice");
        let mut q = query("periods", "month");
        q.chart_group = Some("day".into());
        let result = stats.users_overview(accounts(), q, now).unwrap();
        assert_eq!(result["chart"]["bucket"], "day");
        assert_eq!(result["report"]["bucket"], "month");
        assert_eq!(result["rows"].as_array().unwrap().len(), 2);
        assert_eq!(result["rows"][1]["down_bytes"], 130);
        assert_eq!(result["rows"][1]["completed_sessions"], 1);
        assert_eq!(result["rows"][1]["duration_secs"], 30);
        let mut q = query("user_periods", "day");
        q.selected = Some("[\"alice\"]".into());
        let exported = stats.users_report_csv(accounts(), q, now).unwrap();
        assert_eq!(exported["rows"], 3);
        let csv = exported["csv"].as_str().unwrap();
        assert!(csv.contains("2024-02-01T00:00:00Z"));
        assert!(csv.contains("\"alice\",12,10,2,1,1,30,0"));
        assert!(!csv.contains("999"));
        assert!(csv.starts_with('\u{feff}'));
        let mut q = query("users", "month");
        q.sort = Some("username_asc".into());
        let csv = stats.users_report_csv(accounts(), q, now).unwrap()["csv"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(csv.contains("\"carol\",,,,,0,0,"));
        assert_eq!(csv_field("=1+1"), "\"'=1+1\"");
        assert_eq!(csv_field("a\"b"), "\"a\"\"b\"");
        // The same live read-only connection remains reusable after exports.
        let result = stats
            .users_overview(accounts(), query("periods", "day"), now)
            .unwrap();
        assert_eq!(result["summary"]["down_bytes"], 170);
        assert!(query("periods", "day").window(start - 1).is_err());
    }

    #[test]
    fn configured_offset_groups_local_calendar_and_keeps_utc_archive_separate() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        let utc_start = day_bounds("2024-02-01").unwrap().0;
        let start = utc_start - 345 * 60;
        for (res, t, down) in [
            (300, start - 300, 500),
            (900, start, 100),
            (300, start, 40),
            (300, start + 900, 30),
            (900, start + DAY, 70),
            (DAY, utc_start, 999),
        ] {
            c.execute(
                "INSERT INTO users VALUES (?1,?2,'alice','alice',?3,1,1,0)",
                params![res, t, down],
            )
            .unwrap();
        }
        for (id, ended) in [("before", start - 1), ("inside", start + 60)] {
            c.execute(
                "INSERT INTO sessions VALUES(?1,?2,?3,'alice','alice','p',500,500)",
                params![id, ended - 30, ended],
            )
            .unwrap();
        }
        let stats = Statistics::default();
        {
            let mut i = stats.inner.lock().unwrap();
            i.connection = Some(c);
            i.settings.report_utc_offset_minutes = 345;
        }
        let accounts = || HashMap::from([("alice".into(), "alice".into())]);
        let make = |offset| OverviewQuery {
            from: Some("2024-02-01".into()),
            to: Some("2024-02-01".into()),
            mode: Some("user_periods".into()),
            group: Some("day".into()),
            chart_group: Some("day".into()),
            utc_offset_minutes: offset,
            ..Default::default()
        };
        let now = utc_start + 2 * DAY;
        let result = stats.users_overview(accounts(), make(None), now).unwrap();
        assert_eq!(result["since"], start);
        assert_eq!(result["until"], start + DAY - 1);
        assert_eq!(result["utc_offset_minutes"], 345);
        assert_eq!(result["summary"]["down_bytes"], 130);
        assert_eq!(result["summary"]["completed_sessions"], 1);
        assert_eq!(result["rows"][0]["t"], start);
        assert_eq!(result["rows"][0]["down_bytes"], 130);
        assert_eq!(result["chart"]["points"][0]["down_bytes"], 130);
        let archive = stats
            .users_overview(accounts(), make(Some(0)), now)
            .unwrap();
        assert_eq!(archive["since"], utc_start);
        assert_eq!(archive["summary"]["down_bytes"], 999);
        assert_eq!(archive["configured_utc_offset_minutes"], 345);
        let export = stats
            .users_report_csv(accounts(), make(Some(345)), now)
            .unwrap();
        assert_eq!(export["utc_offset_minutes"], 345);
        assert!(export["csv"]
            .as_str()
            .unwrap()
            .contains("2024-01-31T18:15:00Z"));
        let personal = stats
            .user_traffic_rollup_source(
                "alice",
                HistoryWindow::new(start, start + DAY - 1).unwrap(),
                true,
                345,
            )
            .unwrap();
        assert_eq!(personal["points"][0]["down_bytes"], 130);
        assert!(stats
            .users_overview(accounts(), make(Some(17)), now)
            .is_err());
    }

    #[test]
    fn daily_report_for_730_days_is_paginated_independently_of_chart() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        let start = day_bounds("2024-01-01").unwrap().0;
        for day in 0..730u64 {
            c.execute(
                "INSERT INTO users VALUES(86400,?1,'alice','alice',10,1,1,0)",
                [start + day * DAY],
            )
            .unwrap();
        }
        let stats = Statistics::default();
        stats.inner.lock().unwrap().connection = Some(c);
        let accounts = || HashMap::from([("alice".into(), "alice".into())]);
        let now = start + 730 * DAY - 1;
        let make = |page| OverviewQuery {
            days: Some(730),
            mode: Some("user_periods".into()),
            group: Some("day".into()),
            chart_group: Some("day".into()),
            sort: Some("period_desc".into()),
            page: Some(page),
            limit: Some(25),
            ..Default::default()
        };
        let first = stats.users_overview(accounts(), make(1), now).unwrap();
        assert_eq!(first["matching_count"], 730);
        assert_eq!(first["pages"], 30);
        assert_eq!(first["rows"].as_array().unwrap().len(), 25);
        assert_eq!(first["chart"]["bucket"], "month");
        assert!(first["chart"]["points"].as_array().unwrap().len() < 30);
        let last = stats.users_overview(accounts(), make(999), now).unwrap();
        assert_eq!(last["page"], 30);
        assert_eq!(last["rows"].as_array().unwrap().len(), 5);
        let csv = stats.users_report_csv(accounts(), make(1), now).unwrap();
        assert_eq!(csv["rows"], 730);
    }

    #[test]
    fn persistent_reports_use_read_only_wal_connection_with_temporary_scope() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-report-readonly-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("statistics.sqlite3");
        let c = crate::server::statistics::open(&path).unwrap();
        let start = day_bounds("2024-02-01").unwrap().0;
        c.execute(
            "INSERT INTO users VALUES(86400,?1,'alice','alice',10,2,1,0)",
            [start],
        )
        .unwrap();
        drop(c);
        let stats = Statistics::default();
        stats.configure_path(path).unwrap();
        let accounts = || HashMap::from([("alice".into(), "alice".into())]);
        let now = day_bounds("2024-03-31").unwrap().1 + DAY;
        let summary = stats
            .users_overview(accounts(), query("user_periods", "day"), now)
            .unwrap();
        assert_eq!(summary["rows"][0]["down_bytes"], 10);
        let csv = stats
            .users_report_csv(accounts(), query("periods", "month"), now)
            .unwrap();
        assert_eq!(csv["rows"], 1);
        // The temporary scope and all report calculations leave history intact.
        let inner = stats.inner.lock().unwrap();
        let count: u64 = inner
            .connection
            .as_ref()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
        drop(inner);
        drop(stats);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
