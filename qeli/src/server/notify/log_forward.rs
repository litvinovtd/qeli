//! Forward records accepted by the server logger to the existing delivery queue.
use super::{
    bounded_text, enqueue, load_cached, log_deliveries, now_unix, DeliveryQueue, NotifyConfig,
};
use crate::config::notify::{LogFilter, LogMatcher};
use portable_atomic::AtomicU64;
use std::fmt::{self, Write};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::mpsc;

const CAPACITY: usize = 128;
const MAX_MESSAGE: usize = 8192;
const MAX_TARGET: usize = 256;
const LEVEL_MASK_BITS: u32 = 8;
static INGRESS: Mutex<Weak<Ingress>> = Mutex::new(Weak::new());
static LOST: AtomicU64 = AtomicU64::new(0);

tokio::task_local! { pub(super) static SENDING_NOTIFICATION: (); }

struct Ingress {
    // The generation and accepted levels are published together, so a record
    // captured under one configuration cannot inherit the next destination.
    routing: AtomicU64,
    tx: mpsc::Sender<LogEntry>,
}

pub(super) struct LogForwarder {
    ingress: Arc<Ingress>,
    task: tokio::task::JoinHandle<()>,
}

impl LogForwarder {
    pub(super) fn start(queue: Weak<DeliveryQueue>) -> Self {
        let (tx, rx) = mpsc::channel(CAPACITY);
        let config = load_cached();
        let rules = Rules::new(&config);
        let ingress = Arc::new(Ingress {
            routing: AtomicU64::new(u64::from(rules.level_mask())),
            tx,
        });
        *INGRESS.lock().unwrap_or_else(|error| error.into_inner()) = Arc::downgrade(&ingress);
        let task = tokio::spawn(run(Arc::downgrade(&ingress), queue, rx, config, rules));
        Self { ingress, task }
    }

    pub(super) fn stop(&self) {
        self.ingress.routing.store(0, Ordering::Relaxed);
        self.task.abort();
    }
}

impl Drop for LogForwarder {
    fn drop(&mut self) {
        self.stop();
    }
}

pub(super) struct LogEntry {
    pub(super) generation: u64,
    pub level: log::Level,
    pub target: String,
    pub message: String,
    pub timestamp: i64,
}

struct Message {
    text: String,
    truncated: bool,
}
impl fmt::Write for Message {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if !self.truncated {
            let fitting = bounded_text(text, MAX_MESSAGE - self.text.len());
            self.text.push_str(fitting);
            self.truncated = fitting.len() != text.len();
        }
        Ok(())
    }
}

pub(crate) fn capture(record: &log::Record<'_>) {
    // Delivery diagnostics are written normally but cannot feed another delivery.
    if record
        .target()
        .split("::")
        .any(|part| matches!(part, "notify" | "notify_tasks" | "server_notify"))
        || SENDING_NOTIFICATION.try_with(|_| ()).is_ok()
    {
        return;
    }
    let Some(ingress) = INGRESS
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .upgrade()
    else {
        return;
    };
    enqueue_record(&ingress, record);
}

fn enqueue_record(ingress: &Ingress, record: &log::Record<'_>) {
    let routing = ingress.routing.load(Ordering::Relaxed);
    if routing & (1 << record.level() as u8) == 0 {
        return;
    }
    let permit = match ingress.tx.try_reserve() {
        Ok(permit) => permit,
        Err(mpsc::error::TrySendError::Full(_)) => {
            LOST.fetch_add(1, Ordering::Relaxed);
            return;
        }
        Err(mpsc::error::TrySendError::Closed(_)) => return,
    };
    let mut message = Message {
        text: String::new(),
        truncated: false,
    };
    let _ = write!(message, "{}", record.args());
    permit.send(LogEntry {
        generation: routing >> LEVEL_MASK_BITS,
        level: record.level(),
        target: bounded_text(record.target(), MAX_TARGET).to_owned(),
        message: message.text,
        timestamp: now_unix(),
    });
}

pub(super) fn discarded() -> u64 {
    LOST.load(Ordering::Relaxed)
}

struct Rules {
    telegram: Option<LogMatcher>,
    webhook: Option<LogMatcher>,
}

impl Rules {
    fn new(config: &NotifyConfig) -> Self {
        let compile = |enabled: bool, filters: &[LogFilter]| {
            if !enabled || filters.is_empty() {
                return None;
            }
            match LogMatcher::compile(filters) {
                Ok(matcher) => Some(matcher),
                Err(error) => {
                    log::warn!("notify: could not activate log filters: {error}");
                    None
                }
            }
        };
        Self {
            telegram: compile(config.telegram_enabled, &config.telegram_log_filters),
            webhook: compile(config.webhook_enabled, &config.webhook_log_filters),
        }
    }

    fn level_mask(&self) -> u8 {
        [
            log::Level::Error,
            log::Level::Warn,
            log::Level::Info,
            log::Level::Debug,
            log::Level::Trace,
        ]
        .into_iter()
        .filter(|level| {
            [self.telegram.as_ref(), self.webhook.as_ref()]
                .into_iter()
                .flatten()
                .any(|rules| rules.accepts(*level))
        })
        .fold(0, |mask, level| mask | (1 << level as u8))
    }

    fn matches(&self, entry: &LogEntry, generation: u64) -> Option<(bool, bool)> {
        if entry.generation != generation {
            return None;
        }
        let matches = |rules: Option<&LogMatcher>| {
            rules.is_some_and(|rules| rules.matches(entry.level, &entry.message))
        };
        Some((
            matches(self.telegram.as_ref()),
            matches(self.webhook.as_ref()),
        ))
    }
}

async fn run(
    ingress: Weak<Ingress>,
    queue: Weak<DeliveryQueue>,
    mut rx: mpsc::Receiver<LogEntry>,
    mut config: Arc<NotifyConfig>,
    mut rules: Rules,
) {
    let mut refresh = tokio::time::interval(Duration::from_secs(1));
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut generation_bits = 0u64;
    loop {
        tokio::select! {
            biased;
            _ = refresh.tick() => {
                let Some(ingress) = ingress.upgrade() else { break; };
                let current = load_cached();
                if !Arc::ptr_eq(&config, &current) {
                    rules = Rules::new(&current);
                    config = current;
                    generation_bits = generation_bits.wrapping_add(1 << LEVEL_MASK_BITS);
                    ingress.routing.store(generation_bits | u64::from(rules.level_mask()), Ordering::Relaxed);
                }
            }
            entry = rx.recv() => {
                let (Some(entry), Some(queue)) = (entry, queue.upgrade()) else { break; };
                let Some((telegram, webhook)) = rules.matches(&entry, generation_bits >> LEVEL_MASK_BITS) else {
                    LOST.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if telegram || webhook {
                    enqueue(&queue, "log_entry", log_deliveries(&config, &entry, telegram, webhook));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::notify::LogLevel;

    #[test]
    fn channels_match_independently_and_overlaps_only_select_each_channel_once() {
        let rule = |level, pattern: &str| LogFilter {
            level,
            pattern: pattern.into(),
        };
        let mut config = NotifyConfig {
            telegram_enabled: true,
            telegram_log_filters: vec![rule(LogLevel::Warn, ""), rule(LogLevel::Any, "timeout")],
            webhook_enabled: true,
            webhook_log_filters: vec![rule(LogLevel::Error, "timeout")],
            ..NotifyConfig::default()
        };
        let mut entry = LogEntry {
            generation: 0,
            level: log::Level::Warn,
            target: "fixture".into(),
            message: "timeout".into(),
            timestamp: 10,
        };
        let rules = Rules::new(&config);
        assert_eq!(rules.matches(&entry, 0), Some((true, false)));
        entry.level = log::Level::Error;
        assert_eq!(rules.matches(&entry, 0), Some((true, true)));
        assert_eq!(
            rules.matches(&entry, 1),
            None,
            "pending record belongs to the old configuration"
        );
        config.telegram_enabled = false;
        assert_eq!(Rules::new(&config).matches(&entry, 0), Some((false, true)));
        assert_eq!(Rules::new(&NotifyConfig::default()).level_mask(), 0);
    }

    #[test]
    fn capture_honors_the_level_mask_and_never_grows_the_queue() {
        let (tx, mut rx) = mpsc::channel(1);
        let ingress = Ingress {
            routing: AtomicU64::new((7 << LEVEL_MASK_BITS) | (1 << log::Level::Warn as u8)),
            tx,
        };
        enqueue_record(
            &ingress,
            &log::Record::builder()
                .level(log::Level::Error)
                .args(format_args!("skip"))
                .build(),
        );
        assert!(rx.try_recv().is_err());
        for _ in 0..2 {
            enqueue_record(
                &ingress,
                &log::Record::builder()
                    .level(log::Level::Warn)
                    .args(format_args!("take"))
                    .build(),
            );
        }
        let entry = rx.try_recv().unwrap();
        assert_eq!(entry.message, "take");
        assert_eq!(entry.generation, 7);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn bounded_message_keeps_utf8_complete() {
        let mut message = Message {
            text: "a".repeat(MAX_MESSAGE - 1),
            truncated: false,
        };
        message.write_str("ж").unwrap();
        message.write_str("b").unwrap();
        assert_eq!(message.text.len(), MAX_MESSAGE - 1);
    }
}
