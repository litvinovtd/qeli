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
                || (self.mode == ScheduleMode::Deny && self.blocked_until.is_some()),
            "access_schedule: a window or a temporary block is required"
        );
        anyhow::ensure!(
            self.blocked_until
                .is_none_or(|t| (1..=253_402_300_799).contains(&t)),
            "access_schedule: invalid blocked_until"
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
        if self.blocked_until.is_some_and(|until| now < until) {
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
