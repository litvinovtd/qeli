//! Read-only completed-session reports. Only current account incarnations
//! participate; aggregate and page in SQLite, never on the packet path.
use super::{
    capacity_status, open_report_reader, report, session_quality, CalendarZone, OverviewQuery,
    Statistics,
};
use anyhow::{Context, Result};
use rusqlite::params;
use serde_json::{json, Value};
use std::collections::HashMap;

impl Statistics {
    pub(crate) fn profiles_report(
        &self,
        accounts: HashMap<String, String>,
        query: OverviewQuery,
        now: u64,
        export: bool,
    ) -> Result<Value> {
        let q = &query;
        let accounts = q.scoped_accounts(accounts)?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        let configured = inner.settings.report_utc_offset_minutes;
        let zone = CalendarZone::new(q.utc_offset_minutes.unwrap_or(configured))?;
        let range = q
            .window_in_zone(now, zone)
            .context("Invalid statistics period")?;
        let chart = q.group_bucket(range, true)?;
        let bucket = q.group_bucket(range, false)?;
        let mode = q.mode.as_deref().unwrap_or("profiles");
        let profile = query.profile.as_deref().unwrap_or("");
        let limit = q.limit.unwrap_or(50);
        let page = q.page.unwrap_or(1);
        anyhow::ensure!(
            (1..=100).contains(&limit)
                && (1..=100_000).contains(&page)
                && (profile.is_empty() || crate::util::is_valid_ident(profile))
                && q.search.as_deref().unwrap_or("").is_empty()
                && !q.recorded_only.unwrap_or(false),
            "Invalid profile report filters"
        );
        let sort = q.sort.as_deref().unwrap_or(if mode == "profiles" {
            "traffic_desc"
        } else {
            "period_desc"
        });
        let (field, direction) = sort.split_once('_').context("Invalid profile sorting")?;
        let order = match field {
            "traffic" => "(down+up)",
            "down" => "down",
            "up" => "up",
            "duration" => "duration",
            "sessions" if mode != "sessions" => "completed",
            "profile" if mode != "periods" => "profile",
            "username" if mode == "sessions" => "username",
            "started" if mode == "sessions" => "started",
            "period" if mode != "profiles" => "t",
            _ => anyhow::bail!("Invalid profile sorting"),
        };
        let direction = match direction {
            "asc" => "ASC",
            "desc" => "DESC",
            _ => anyhow::bail!("Invalid profile sorting"),
        };
        let (fields, group) = match mode {
            "profiles" => ("profile, '' AS username, 0 AS started, 0 AS t, SUM(down) AS down, SUM(up) AS up, COUNT(*) AS completed, SUM(ended-started) AS duration".to_string(), "GROUP BY profile"),
            "periods" => (format!("'' AS profile, '' AS username, 0 AS started, {} AS t, SUM(down) AS down, SUM(up) AS up, COUNT(*) AS completed, SUM(ended-started) AS duration", zone.period_sql(bucket, "ended")), "GROUP BY t"),
            "sessions" => ("profile, a.username AS username, started, ended AS t, down, up, 1 AS completed, ended-started AS duration, s.session_id AS sid, s.account_key AS account".to_string(), ""),
            _ => anyhow::bail!("Invalid profile mode"),
        };
        let capacity = capacity_status(inner.connection.as_ref())?;
        let quality = session_quality(&inner, now)?;
        let mut result = json!({"ok":true,"capacity_eviction":capacity,"session_quality":quality,
            "since":range.since,"until":range.until,"server_time":now,
            "utc_offset_minutes":zone.0,"configured_utc_offset_minutes":configured,
            "recording":inner.settings.enabled,"storage_error":inner.error,"database_exists":inner.connection.is_some(),
            "summary":{"accounts":accounts.len(),"profiles":0,"down_bytes":0,"up_bytes":0,"completed_sessions":0,"duration_secs":0},
            "chart":{"bucket":chart.name(),"points":[]},"report":{"mode":mode,"bucket":bucket.name()},
            "rows":[],"page":1,"pages":1,"page_size":limit,"matching_count":0,"profiles":[]});
        let reader = if inner.connection.is_some() {
            inner.path.as_deref().map(open_report_reader).transpose()?
        } else {
            None
        };
        let held = if reader.is_some() {
            drop(inner);
            None
        } else {
            Some(inner)
        };
        let connection = reader
            .as_ref()
            .or_else(|| held.as_ref().and_then(|i| i.connection.as_ref()));
        let mut csv = String::from("\u{feff}profile,username,started_unix,period_or_end_unix,to_clients_bytes,from_clients_bytes,total_bytes,completed_sessions,duration_seconds,utc_offset_minutes\r\n");
        let mut count = 0usize;
        if let Some(c) = connection {
            let tx = report::scoped(c, &accounts)?;
            // All reads use one snapshot. The selector alone ignores the profile
            // filter, so a missing profile never broadens the report.
            let source = "FROM sessions AS s JOIN temp.report_accounts AS a ON a.account_key=s.account_key WHERE s.ended BETWEEN ?1 AND ?2";
            let scoped = format!("{source} AND (?3='' OR s.profile=?3)");
            let args = params![range.since, range.until, profile];
            if !export {
                let mut names = tx.prepare(&format!(
                    "SELECT DISTINCT s.profile {source} ORDER BY s.profile"
                ))?;
                let list = names
                    .query_map(params![range.since, range.until], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                result["profiles"] = json!(list);
                result["summary"] = tx.query_row(&format!("SELECT COUNT(DISTINCT s.profile), COALESCE(SUM(down),0), COALESCE(SUM(up),0), COUNT(*), COALESCE(SUM(ended-started),0) {scoped}"), args, |r| {
                    Ok(json!({"accounts":accounts.len(),"profiles":r.get::<_,u64>(0)?,
                        "down_bytes":r.get::<_,u64>(1)?,"up_bytes":r.get::<_,u64>(2)?,
                        "completed_sessions":r.get::<_,u64>(3)?,"duration_secs":r.get::<_,u64>(4)?}))
                })?;
                let mut points = tx.prepare(&format!(
                    "SELECT {} AS t, SUM(down), SUM(up) {scoped} GROUP BY t ORDER BY t",
                    zone.period_sql(chart, "ended")
                ))?;
                let points = points
                    .query_map(args, |r| {
                        Ok(json!({"t":r.get::<_,u64>(0)?,
                    "down_bytes":r.get::<_,u64>(1)?,"up_bytes":r.get::<_,u64>(2)?}))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                result["chart"]["points"] = Value::Array(points);
            }
            let base = format!("SELECT {fields} {scoped} {group}");
            let (take, offset) = if export {
                (report::EXPORT_ROWS + 1, 0)
            } else {
                let n: usize =
                    tx.query_row(&format!("SELECT COUNT(*) FROM ({base})"), args, |r| {
                        r.get(0)
                    })?;
                let pages = n.div_ceil(limit as usize).max(1);
                let page = (page as usize).min(pages);
                result["matching_count"] = json!(n);
                result["pages"] = json!(pages);
                result["page"] = json!(page);
                (limit as usize, (page - 1) * limit as usize)
            };
            let tie = if mode == "sessions" {
                ",sid,account"
            } else {
                ""
            };
            let mut statement = tx.prepare(&format!("SELECT * FROM ({base}) ORDER BY {order} {direction},profile,username,t,started{tie} LIMIT ?4 OFFSET ?5"))?;
            let mut rows =
                statement.query(params![range.since, range.until, profile, take, offset])?;
            let mut data = Vec::new();
            while let Some(row) = rows.next()? {
                let name: String = row.get(0)?;
                let username: String = row.get(1)?;
                let started: u64 = row.get(2)?;
                let t: u64 = row.get(3)?;
                let down: u64 = row.get(4)?;
                let up: u64 = row.get(5)?;
                let completed: u64 = row.get(6)?;
                let duration: u64 = row.get(7)?;
                if export {
                    anyhow::ensure!(count < report::EXPORT_ROWS, report::EXPORT_ERROR);
                    let line = format!(
                        "{},{},{},{},{down},{up},{},{completed},{duration},{}\r\n",
                        report::csv_field(&name),
                        report::csv_field(&username),
                        if mode == "sessions" {
                            started.to_string()
                        } else {
                            String::new()
                        },
                        if mode == "profiles" {
                            String::new()
                        } else {
                            t.to_string()
                        },
                        down.saturating_add(up),
                        zone.0
                    );
                    anyhow::ensure!(
                        csv.len() + line.len() <= report::EXPORT_BYTES,
                        report::EXPORT_ERROR
                    );
                    csv.push_str(&line);
                } else {
                    data.push(json!({"profile":name,"username":username,"started":started,"ended":t,"t":t,
                        "down_bytes":down,"up_bytes":up,"completed_sessions":completed,"duration_secs":duration}));
                }
                count += 1;
            }
            result["rows"] = Value::Array(data);
        }
        if export {
            return Ok(
                json!({"ok":true,"since":range.since,"until":range.until,"utc_offset_minutes":zone.0,"rows":count,"csv":csv}),
            );
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::statistics::SCHEMA;
    use rusqlite::Connection;

    #[test]
    fn scoped_profiles_pagination_and_csv_never_fall_back_to_all() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        let now = 1_800_000_000u64;
        for i in 0..5101 {
            c.execute(
                "INSERT INTO sessions VALUES (?1,?2,?3,'alice','current','-branch',12,3)",
                params![i.to_string(), now - 60, now],
            )
            .unwrap();
        }
        c.execute(
            "INSERT INTO sessions VALUES ('old',1,?1,'alice','old','beta',999,999)",
            [now],
        )
        .unwrap();
        let stats = Statistics::default();
        stats.inner.lock().unwrap().connection = Some(c);
        let mut accounts: HashMap<String, String> =
            (0..101).map(|i| (i.to_string(), format!("u{i}"))).collect();
        accounts.insert("current".into(), "alice".into());
        let report = |mode: &str, profile: &str, export| {
            stats
                .profiles_report(
                    accounts.clone(),
                    OverviewQuery {
                        days: Some(1),
                        mode: Some(mode.into()),
                        page: Some(2),
                        limit: Some(50),
                        profile: Some(profile.into()),
                        ..Default::default()
                    },
                    now,
                    export,
                )
                .unwrap()
        };
        let result = report("sessions", "-branch", false);
        assert!(result["session_quality"]["worker_current"].is_boolean());
        assert_eq!(result["capacity_eviction"]["deleted_rows"], 0);
        assert_eq!(result["matching_count"], 5101);
        assert_eq!(result["rows"].as_array().unwrap().len(), 50);
        assert_eq!(result["summary"]["down_bytes"], 5101 * 12);
        assert_eq!(
            report("periods", "", false)["rows"][0]["completed_sessions"],
            5101
        );
        assert_eq!(report("profiles", "beta", false)["matching_count"], 0);
        assert_eq!(report("profiles", "beta", true)["rows"], 0);
        assert!(report("profiles", "-branch", true)["csv"]
            .as_str()
            .unwrap()
            .contains("\"'-branch\""));
    }
}
