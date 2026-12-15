//! Path MTU discovery for the sending direction of one authenticated UDP channel.
use std::time::{Duration, Instant};

pub(super) const BASE: usize = 1200;
pub(super) const BASE_INNER_MTU: usize = 1280;
const MAX_RECORD: usize =
    crate::protocol::packet::MAX_RECORD_SIZE + crate::protocol::packet::TLS_RECORD_HEADER;
const PROBE: u8 = 8;
const ACK: u8 = 9;
const HEADER: usize = 13;
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const CONFIRM_AFTER: Duration = Duration::from_secs(4);
const VALID_FOR: Duration = Duration::from_secs(12);
const RETRY_AFTER: Duration = Duration::from_secs(30);
const GROW_AFTER: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super) struct Message {
    pub(super) acknowledgment: bool,
    token: u64,
    pub(super) size: usize,
    receive_limit: usize,
}

impl Message {
    pub(super) fn is_control(body: &[u8]) -> bool {
        matches!(body.first(), Some(&PROBE | &ACK))
    }

    pub(super) fn decode(body: &[u8], record_len: usize, overhead: usize) -> Option<Self> {
        let header = body.first_chunk::<HEADER>()?;
        let size = usize::from(u16::from_be_bytes([header[9], header[10]]));
        let receive_limit = usize::from(u16::from_be_bytes([header[11], header[12]]));
        if !(BASE..=MAX_RECORD).contains(&size) || record_len != body.len() + overhead {
            return None;
        }
        let acknowledgment = match header[0] {
            PROBE if size == BASE && body.len() == HEADER => false,
            PROBE
                if size > BASE && size == record_len && body[HEADER..].iter().all(|&b| b == 0) =>
            {
                false
            }
            ACK if body.len() == HEADER => true,
            _ => return None,
        };
        if acknowledgment && size == BASE {
            if !(BASE..=MAX_RECORD).contains(&receive_limit) {
                return None;
            }
        } else if receive_limit != 0 {
            return None;
        }
        Some(Self {
            acknowledgment,
            receive_limit,
            token: u64::from_be_bytes(header[1..9].try_into().ok()?),
            size,
        })
    }

    pub(super) fn encode(self, overhead: usize) -> Vec<u8> {
        let len = if self.acknowledgment || self.size == BASE {
            HEADER
        } else {
            self.size - overhead
        };
        let mut body = vec![0; len];
        body[0] = if self.acknowledgment { ACK } else { PROBE };
        body[1..9].copy_from_slice(&self.token.to_be_bytes());
        body[9..11].copy_from_slice(&(self.size as u16).to_be_bytes());
        body[11..13].copy_from_slice(&(self.receive_limit as u16).to_be_bytes());
        body
    }

    pub(super) fn ack(self, receive_limit: usize) -> Self {
        Self {
            acknowledgment: true,
            receive_limit: if self.size == BASE { receive_limit } else { 0 },
            ..self
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Capability,
    Search,
    Confirm,
}

struct Pending {
    message: Message,
    purpose: Purpose,
    expires: Instant,
}

pub(super) struct Discovery {
    preferred: usize,
    local_limit: usize,
    adaptive: bool,
    remote_limit: Option<usize>,
    confirmed: Option<(usize, Instant)>,
    pending: Option<Pending>,
    // The highest candidate not yet ruled out, and the next size to try.
    upper: usize,
    candidate: Option<usize>,
    confirm_at: Instant,
    grow_at: Instant,
    retry_at: Instant,
    missed: Option<(Purpose, usize)>,
}

impl Discovery {
    pub(super) fn new(ceiling: usize, preferred: usize, adaptive: bool, now: Instant) -> Self {
        Self {
            preferred,
            local_limit: ceiling,
            adaptive,
            remote_limit: None,
            confirmed: None,
            pending: None,
            upper: BASE,
            candidate: None,
            confirm_at: now,
            grow_at: now,
            retry_at: now,
            missed: None,
        }
    }

    fn max(&self) -> usize {
        self.remote_limit
            .map_or(BASE, |remote| self.local_limit.min(remote))
    }

    fn restart(&mut self, now: Instant, upper: usize) {
        self.confirmed = None;
        self.pending = None;
        self.missed = None;
        self.upper = upper;
        let size = self.preferred.min(upper);
        self.candidate = (size > BASE).then_some(size);
        self.grow_at = now + RETRY_AFTER;
    }

    pub(super) fn budget(&mut self, now: Instant) -> usize {
        match self.confirmed {
            Some((size, until)) if now < until => size,
            Some((size, _)) => {
                self.restart(now, self.upper);
                // Idle paths stop probing. Use the stale size only for a new
                // probe, and keep data at the baseline until the peer answers.
                self.candidate = Some(size);
                BASE
            }
            None => BASE,
        }
    }

    pub(super) fn probe(&mut self, now: Instant) -> Option<Message> {
        self.budget(now);
        if let Some(pending) = &self.pending {
            if now < pending.expires {
                return None;
            }
            self.failed(now);
        }
        let (size, purpose) = if self.remote_limit.is_none() {
            if now < self.retry_at || self.local_limit <= BASE {
                return None;
            }
            (BASE, Purpose::Capability)
        } else if let Some((size, _)) = self.confirmed.filter(|_| now >= self.confirm_at) {
            (size, Purpose::Confirm)
        } else {
            if self.candidate.is_none() && now >= self.grow_at {
                let max = self.max();
                let lower = self.confirmed.map_or(BASE, |(size, _)| size);
                self.upper = max;
                if max > lower {
                    self.candidate = Some(if lower == BASE {
                        self.preferred.min(max)
                    } else {
                        max
                    });
                }
                self.grow_at = now + GROW_AFTER;
            }
            (self.candidate?, Purpose::Search)
        };

        let message = Message {
            acknowledgment: false,
            receive_limit: 0,
            token: rand::random(),
            size,
        };
        self.pending = Some(Pending {
            message,
            purpose,
            expires: now + PROBE_TIMEOUT,
        });
        Some(message)
    }

    pub(super) fn acknowledge(&mut self, ack: Message, now: Instant) {
        let Some(pending) = self.pending.take_if(|pending| {
            ack.acknowledgment
                && pending.message.token == ack.token
                && pending.message.size == ack.size
                && now < pending.expires
        }) else {
            return;
        };
        if self.missed == Some((pending.purpose, ack.size)) {
            self.missed = None;
        }
        if pending.purpose == Purpose::Capability {
            self.remote_limit = Some(ack.receive_limit);
            self.restart(now, self.max());
            return;
        }

        let first = self.confirmed.is_none();
        self.confirmed = Some((ack.size, now + VALID_FOR));
        self.confirm_at = now + CONFIRM_AFTER;
        if pending.purpose == Purpose::Search {
            self.candidate = if ack.size < self.upper {
                Some(if first {
                    self.upper
                } else {
                    (ack.size + self.upper).div_ceil(2)
                })
            } else {
                None
            };
            self.grow_at = now + GROW_AFTER;
        }
    }

    pub(super) fn failed(&mut self, now: Instant) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let attempt = (pending.purpose, pending.message.size);
        if self.missed.take() != Some(attempt) {
            self.missed = Some(attempt);
            return;
        }
        match pending.purpose {
            Purpose::Capability => self.retry_at = now + RETRY_AFTER,
            Purpose::Confirm => self.restart(now, self.lower_limit(pending.message.size)),
            Purpose::Search => {
                self.upper = self.lower_limit(pending.message.size);
                let lower = self.confirmed.map_or(BASE, |(size, _)| size);
                self.candidate = (self.upper > lower).then(|| (self.upper + lower).div_ceil(2));
                self.grow_at = now + GROW_AFTER;
            }
        }
    }

    fn lower_limit(&self, rejected: usize) -> usize {
        if self.adaptive {
            self.max().min(rejected - 1)
        } else {
            BASE
        }
    }

    pub(super) fn downshift(&mut self, now: Instant) {
        let upper = self
            .confirmed
            .map_or(self.max(), |(size, _)| self.lower_limit(size));
        self.restart(now, upper);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFERRED: usize = 1332;
    const CEILING: usize = 1452;

    fn start(adaptive: bool, now: Instant) -> Discovery {
        Discovery::new(
            if adaptive { CEILING } else { PREFERRED },
            PREFERRED,
            adaptive,
            now,
        )
    }

    fn negotiate(path: &mut Discovery, limit: usize, now: Instant) {
        let capability = path.probe(now).unwrap();
        assert_eq!(capability.size, BASE);
        assert!(capability.encode(43).len() + 43 < BASE);
        path.acknowledge(capability.ack(limit), now);
    }

    #[test]
    fn legacy_peers_never_receive_an_expanded_probe() {
        let now = Instant::now();
        let mut path = start(true, now);
        assert_eq!(path.probe(now).unwrap().size, BASE);
        assert_eq!(path.probe(now + PROBE_TIMEOUT).unwrap().size, BASE);
        assert!(path.probe(now + PROBE_TIMEOUT * 2).is_none());
        assert_eq!(path.budget(now + PROBE_TIMEOUT * 2), BASE);
    }

    #[test]
    fn starts_with_inner_1280_then_finds_the_exact_udp_ceiling() {
        let now = Instant::now();
        let mut path = start(true, now);
        negotiate(&mut path, CEILING, now);
        let first = path.probe(now).unwrap();
        assert_eq!(first.size, PREFERRED);
        path.acknowledge(first.ack(0), now);
        assert_eq!(path.budget(now), PREFERRED);
        assert_eq!(path.probe(now).unwrap().size, CEILING);

        let actual_max = 1417;
        let mut next = path.pending.as_ref().map(|pending| pending.message);
        for _ in 0..24 {
            let Some(probe) = next.take().or_else(|| path.probe(now)) else {
                break;
            };
            if probe.size <= actual_max {
                path.acknowledge(probe.ack(0), now);
            } else {
                path.failed(now);
            }
        }
        assert_eq!(path.budget(now), actual_max);
        assert!(path.probe(now).is_none());
    }

    #[test]
    fn a_new_growth_attempt_preserves_the_confirmed_budget() {
        let now = Instant::now();
        let mut path = start(true, now);
        negotiate(&mut path, CEILING, now);
        let preferred = path.probe(now).unwrap();
        path.acknowledge(preferred.ack(0), now);
        let now = now + CONFIRM_AFTER;
        let confirm = path.probe(now).unwrap();
        assert_eq!(confirm.size, PREFERRED);
        path.acknowledge(confirm.ack(0), now);
        assert_eq!(path.probe(now).unwrap().size, CEILING);
        assert_eq!(path.budget(now), PREFERRED);
    }

    #[test]
    fn peer_limit_and_the_local_opt_out_both_cap_discovery() {
        let now = Instant::now();
        for adaptive in [false, true] {
            let mut path = start(adaptive, now);
            negotiate(&mut path, PREFERRED, now);
            let probe = path.probe(now).unwrap();
            assert_eq!(probe.size, PREFERRED);
            path.acknowledge(probe.ack(0), now);
            assert_eq!(path.budget(now), PREFERRED);
            assert!(path.probe(now).is_none());
        }
    }

    #[test]
    fn after_idle_revalidates_the_last_size_and_searches_lower_if_it_fails() {
        let opened = Instant::now();
        let mut path = start(true, opened);
        negotiate(&mut path, CEILING, opened);
        let preferred = path.probe(opened).unwrap();
        path.acknowledge(preferred.ack(0), opened);
        let largest = path.probe(opened).unwrap();
        path.acknowledge(largest.ack(0), opened);
        assert_eq!(path.budget(opened), CEILING);

        let now = opened + VALID_FOR;
        assert_eq!(path.budget(now), BASE);
        let probe = path.probe(now).unwrap();
        assert_eq!(probe.size, CEILING);
        path.acknowledge(largest.ack(0), now);
        assert_eq!(path.budget(now), BASE);
        path.acknowledge(probe.ack(0), now);
        assert_eq!(path.budget(now), CEILING);

        let now = now + VALID_FOR;
        assert_eq!(path.probe(now).unwrap().size, CEILING);
        assert_eq!(path.probe(now + PROBE_TIMEOUT).unwrap().size, CEILING);
        let now = now + 2 * PROBE_TIMEOUT;
        assert!(path.probe(now).unwrap().size < CEILING);
        assert_eq!(path.budget(now), BASE);
    }

    #[test]
    fn stale_ack_and_another_direction_cannot_restore_an_old_budget() {
        let now = Instant::now();
        let mut tx = start(true, now);
        let mut reverse = start(true, now);
        negotiate(&mut tx, CEILING, now);
        negotiate(&mut reverse, CEILING, now);
        let probe = tx.probe(now).unwrap();
        reverse.acknowledge(probe.ack(0), now);
        assert_eq!(reverse.budget(now), BASE);
        tx.acknowledge(probe.ack(0), now);
        tx.downshift(now);
        tx.acknowledge(probe.ack(0), now);
        assert_eq!(tx.budget(now), BASE);
        assert!(tx.probe(now).unwrap().size < PREFERRED);
    }

    #[test]
    fn misses_at_the_confirmed_size_return_to_base_before_search_resumes() {
        let now = Instant::now();
        let mut path = start(true, now);
        negotiate(&mut path, PREFERRED, now);
        let probe = path.probe(now).unwrap();
        path.acknowledge(probe.ack(0), now);
        let confirm = now + CONFIRM_AFTER;
        assert_eq!(path.probe(confirm).unwrap().size, PREFERRED);
        assert_eq!(path.probe(confirm + PROBE_TIMEOUT).unwrap().size, PREFERRED);
        let later = confirm + 2 * PROBE_TIMEOUT;
        assert!(path.probe(later).unwrap().size < PREFERRED);
        assert_eq!(path.budget(later), BASE);
    }

    #[test]
    fn probe_must_match_the_actual_record_size() {
        let now = Instant::now();
        let mut path = start(true, now);
        negotiate(&mut path, CEILING, now);
        let probe = path.probe(now).unwrap();
        let body = probe.encode(43);
        assert_eq!(Message::decode(&body, PREFERRED, 43), Some(probe));
        assert_eq!(Message::decode(&body, PREFERRED - 1, 43), None);
        let ack = probe.ack(0);
        assert_eq!(Message::decode(&ack.encode(43), 56, 43), Some(ack));
        assert_eq!(Message::decode(&ack.encode(43), 57, 43), None);
    }
}
