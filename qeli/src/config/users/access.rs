use serde::{Deserialize, Serialize};

/// Fixed-offset weekly login policy. The offset is independent of the report
/// time zone and the host's local clock. No client-supplied time is used.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AccessSchedule {
    pub utc_offset_minutes: i16,
    pub mode: ScheduleMode,
    pub windows: Vec<AccessWindow>,
    #[serde(default)]
    pub blocked_until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_from: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_until: Option<i64>,
    #[serde(default)]
    pub disconnect_active: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleMode {
    Deny,
    Allow,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AccessWindow {
    /// ISO weekdays (Monday = 1). The weekday belongs to the start of the window.
    pub days: Vec<u8>,
    pub start_minute: u16,
    pub end_minute: u16,
}

impl AccessSchedule {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            (-720..=840).contains(&self.utc_offset_minutes) && self.utc_offset_minutes % 15 == 0,
            "access_schedule: invalid UTC offset"
        );
        anyhow::ensure!(
            self.windows.len() <= 32,
            "access_schedule: at most 32 windows"
        );
        anyhow::ensure!(
            !self.windows.is_empty()
                || (self.mode == ScheduleMode::Deny
                    && (self.blocked_until.is_some()
                        || self.allowed_until.is_some()
                        || self.pause_from.is_some())),
            "access_schedule: a window or a date restriction is required"
        );
        anyhow::ensure!(
            [
                self.blocked_until,
                self.allowed_until,
                self.pause_from,
                self.pause_until
            ]
            .into_iter()
            .flatten()
            .all(|t| (1..=253_402_300_799).contains(&t)),
            "access_schedule: invalid date"
        );
        anyhow::ensure!(
            self.blocked_until
                .zip(self.allowed_until)
                .is_none_or(|(start, end)| start < end),
            "access_schedule: access must end after it starts"
        );
        anyhow::ensure!(
            matches!((self.pause_from, self.pause_until), (None, None))
                || self
                    .pause_from
                    .zip(self.pause_until)
                    .is_some_and(|(start, end)| start < end),
            "access_schedule: a pause requires an ordered start and end"
        );
        for window in &self.windows {
            anyhow::ensure!(
                !window.days.is_empty()
                    && window.days.len() <= 7
                    && window.days.iter().all(|day| (1..=7).contains(day))
                    && window
                        .days
                        .iter()
                        .enumerate()
                        .all(|(i, day)| !window.days[..i].contains(day)),
                "access_schedule: select distinct weekdays from 1 to 7"
            );
            anyhow::ensure!(
                window.start_minute < 1440
                    && window.end_minute <= 1440
                    && window.start_minute != window.end_minute,
                "access_schedule: invalid time range"
            );
        }
        Ok(())
    }

    pub fn permits(&self, now: i64) -> bool {
        if self.blocked_until.is_some_and(|start| now < start)
            || self.allowed_until.is_some_and(|end| now >= end)
            || self
                .pause_from
                .zip(self.pause_until)
                .is_some_and(|(start, end)| start <= now && now < end)
        {
            return false;
        }
        // 1970-01-01 was Thursday. Euclidean arithmetic also handles a
        // negative local offset close to midnight and the Sunday rollover.
        let local = now.div_euclid(60) + i64::from(self.utc_offset_minutes);
        let minute = local.rem_euclid(1440) as u16;
        let day = (local.div_euclid(1440) + 3).rem_euclid(7) as u8 + 1;
        let previous = if day == 1 { 7 } else { day - 1 };
        let matches = self.windows.iter().any(|w| {
            if w.start_minute < w.end_minute {
                w.days.contains(&day) && w.start_minute <= minute && minute < w.end_minute
            } else {
                (w.days.contains(&day) && minute >= w.start_minute)
                    || (w.days.contains(&previous) && minute < w.end_minute)
            }
        });
        matches == (self.mode == ScheduleMode::Allow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overnight_window_starts_on_sunday_and_ends_on_monday_in_local_time() {
        let mut policy = AccessSchedule {
            utc_offset_minutes: 345,
            mode: ScheduleMode::Deny,
            windows: vec![AccessWindow {
                days: vec![7],
                start_minute: 1320,
                end_minute: 120,
            }],
            blocked_until: None,
            allowed_until: None,
            pause_from: None,
            pause_until: None,
            disconnect_active: false,
        };
        policy.validate().unwrap();
        let start = (3 * 1440 + 1320 - 345) * 60;
        let end = start + 4 * 3600;
        assert!(policy.permits(start - 1));
        assert!(!policy.permits(start));
        assert!(!policy.permits(end - 1));
        assert!(policy.permits(end));
        policy.mode = ScheduleMode::Allow;
        assert!(policy.permits(start));
        assert!(!policy.permits(end));
        policy.blocked_until = Some(start + 60);
        assert!(!policy.permits(start));
        assert!(policy.permits(start + 60));
    }

    #[test]
    fn access_bounds_and_pause_apply_before_weekly_rules() {
        let mut policy: AccessSchedule = serde_json::from_str(
            r#"{"mode":"deny","utc_offset_minutes":0,"windows":[],"blocked_until":100,"allowed_until":500,"pause_from":200,"pause_until":300}"#,
        ).unwrap();
        policy.validate().unwrap();
        for (now, allowed) in [
            (99, false),
            (100, true),
            (199, true),
            (200, false),
            (299, false),
            (300, true),
            (499, true),
            (500, false),
        ] {
            assert_eq!(policy.permits(now), allowed, "{now}");
        }
        policy.mode = ScheduleMode::Allow;
        policy.windows.push(AccessWindow {
            days: vec![4],
            start_minute: 3,
            end_minute: 6,
        });
        policy.validate().unwrap();
        assert!(!policy.permits(100));
        assert!(policy.permits(180));
        assert!(!policy.permits(240));
        assert!(policy.permits(300));
        assert!(!policy.permits(360));
        policy.allowed_until = Some(100);
        assert!(policy.validate().is_err());
        policy.allowed_until = None;
        policy.pause_until = None;
        assert!(policy.validate().is_err());
        policy.pause_until = Some(200);
        assert!(policy.validate().is_err());
    }

    #[test]
    fn all_day_and_invalid_windows() {
        let mut policy: AccessSchedule = serde_json::from_str(
            r#"{"mode":"deny","utc_offset_minutes":0,"windows":[{"days":[4],"start_minute":0,"end_minute":1440}]}"#,
        ).unwrap();
        policy.validate().unwrap();
        assert!(!policy.permits(0));
        assert!(!policy.permits(86399));
        assert!(policy.permits(86400));
        policy.windows[0].days.push(4);
        assert!(policy.validate().is_err());
        policy.windows.clear();
        assert!(policy.validate().is_err());
        policy.blocked_until = Some(120);
        policy.validate().unwrap();
        assert!(!policy.permits(119));
        assert!(policy.permits(120));
    }
}
