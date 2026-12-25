//! A short-lived report owns an ordered TEMP table, never an open WAL
//! transaction. Only the authenticated administrator's users report uses this
//! cache. The handle is not an authorization credential.
use super::{report, CalendarZone, HistoryWindow, OverviewQuery};
use anyhow::{Context, Result};
use rusqlite::Connection;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(15 * 60);
const MAX_REPORTS: usize = 32;
const MAX_BYTES: u64 = 128 * 1024 * 1024;
pub(crate) const EXPIRED: &str =
    "Statistics snapshot expired or filters changed. Refresh the report.";

pub(in crate::server::statistics) struct Snapshot {
    id: String,
    created: Instant,
    bytes: u64,
    query: OverviewQuery,
    window: HistoryWindow,
    zone: CalendarZone,
    header: Value,
    reader: Mutex<Connection>,
}

fn key(query: &OverviewQuery, window: HistoryWindow, zone: CalendarZone) -> OverviewQuery {
    OverviewQuery {
        until: Some(window.until),
        utc_offset_minutes: Some(zone.0),
        page: None,
        limit: None,
        snapshot: None,
        ..query.clone()
    }
}

impl Snapshot {
    pub(super) fn new(
        query: &OverviewQuery,
        window: HistoryWindow,
        zone: CalendarZone,
        mut header: Value,
        reader: Connection,
    ) -> Result<Arc<Self>> {
        let id = format!("{:032x}", rand::random::<u128>());
        let bytes = reader.query_row("PRAGMA temp.page_count", [], |r| r.get::<_, u64>(0))?
            * reader.query_row("PRAGMA temp.page_size", [], |r| r.get::<_, u64>(0))?;
        anyhow::ensure!(bytes <= MAX_BYTES, report::EXPORT_ERROR);
        header["snapshot"] = Value::String(id.clone());
        reader.execute_batch("PRAGMA shrink_memory")?;
        Ok(Arc::new(Self {
            id,
            created: Instant::now(),
            bytes,
            query: key(query, window, zone),
            window,
            zone,
            header,
            reader: Mutex::new(reader),
        }))
    }

    pub(super) fn page(&self, page: u32, limit: u32) -> Result<Value> {
        let mut result = self.header.clone();
        let count = result["matching_count"]
            .as_u64()
            .context("Missing row count")?;
        let pages = count.div_ceil(u64::from(limit)).max(1);
        let page = u64::from(page).min(pages);
        let reader = self.reader.lock().map_err(|_| anyhow::anyhow!(EXPIRED))?;
        let rows = report::frozen_page(&reader, (page - 1) * u64::from(limit), limit)?;
        result["rows"] = Value::Array(rows);
        result["page"] = page.into();
        result["page_size"] = limit.into();
        result["pages"] = pages.into();
        Ok(result)
    }

    pub(super) fn csv(&self) -> Result<Value> {
        let reader = self.reader.lock().map_err(|_| anyhow::anyhow!(EXPIRED))?;
        let mut result = report::frozen_csv(&reader, self.window, self.zone)?;
        result["snapshot"] = Value::String(self.id.clone());
        Ok(result)
    }
}

#[derive(Default)]
pub(in crate::server::statistics) struct Cache(Mutex<VecDeque<Arc<Snapshot>>>);

impl Cache {
    pub(in crate::server::statistics) fn clear(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub(super) fn find(
        &self,
        query: &OverviewQuery,
        window: HistoryWindow,
        zone: CalendarZone,
    ) -> Result<Option<Arc<Snapshot>>> {
        if query.until.is_none() && query.snapshot.is_none() {
            return Ok(None);
        }
        let query_key = key(query, window, zone);
        let mut items = self.0.lock().map_err(|_| anyhow::anyhow!(EXPIRED))?;
        items.retain(|entry| entry.created.elapsed() < TTL);
        let hit = items.iter().rev().find(|entry| {
            entry.query == query_key
                && entry.window == window
                && query.snapshot.as_ref().is_none_or(|id| id == &entry.id)
        });
        // Legacy clients send only until. Explicit handles must never silently
        // move to a newer result, even if the request has the same end time.
        anyhow::ensure!(hit.is_some() || query.snapshot.is_none(), EXPIRED);
        Ok(hit.cloned())
    }

    pub(super) fn insert(&self, item: Arc<Snapshot>) -> Result<()> {
        let mut items = self.0.lock().map_err(|_| anyhow::anyhow!(EXPIRED))?;
        items.retain(|entry| entry.created.elapsed() < TTL);
        let mut bytes = items.iter().map(|entry| entry.bytes).sum::<u64>() + item.bytes;
        while items.len() >= MAX_REPORTS || bytes > MAX_BYTES {
            let Some(old) = items.pop_front() else { break };
            bytes -= old.bytes;
        }
        items.push_back(item);
        Ok(())
    }
}
