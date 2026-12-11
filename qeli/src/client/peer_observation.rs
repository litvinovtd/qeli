use crate::protocol::control_v2::peer::{ExchangeId, Message};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Retries {
    sends: u8,
    next: Option<Instant>,
}

impl Retries {
    fn due(&mut self, now: Instant) -> bool {
        if self.sends >= 5 || self.next.is_some_and(|next| next > now) {
            return false;
        }
        self.sends += 1;
        self.next = Some(now + Duration::from_millis(650));
        true
    }
}

#[derive(Default)]
pub(super) struct Observation {
    active: bool,
    request: Retries,
    probe: Retries,
    challenge: Option<(bool, [u8; 32])>,
    first_port_this_round: Option<u16>,
    pub(super) peer_port: Option<u16>,
}

impl Observation {
    pub(super) fn renew(&mut self) {
        let last = self.peer_port;
        *self = Self {
            active: self.active,
            peer_port: last,
            ..Self::default()
        };
    }
    pub(super) fn request(&mut self, id: ExchangeId, round: u32, now: Instant) -> Option<Message> {
        (self.active && self.challenge.is_none() && self.request.due(now))
            .then_some(Message::RequestObservation { id, round })
    }
    pub(super) fn challenge(&mut self, confirm: bool, token: [u8; 32]) {
        if self.challenge.is_none() || matches!(self.challenge, Some((false, _))) && confirm {
            self.challenge = Some((confirm, token));
            self.probe = Retries::default();
        }
    }
    pub(super) fn observed(&mut self, port: u16) {
        if self.first_port_this_round.is_none() {
            self.first_port_this_round = Some(port);
            self.peer_port = Some(port);
        }
    }
    pub(super) fn next_probe(&mut self, now: Instant) -> Option<[u8; 32]> {
        self.active = true;
        let (_, token) = self.challenge?;
        self.probe.due(now).then_some(token)
    }
    pub(super) fn retry_at(&self) -> Option<Instant> {
        self.challenge
            .and(self.probe.next)
            .filter(|_| self.probe.sends < 5)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn peer_observation_bounds_retries_and_keeps_confirmed_udp_separate_from_tcp() {
        let mut o = Observation::default();
        let now = Instant::now();
        assert!(o.request([1; 16], 0, now).is_none());
        assert!(o.next_probe(now).is_none());
        assert!(o.request([1; 16], 0, now).is_some());
        o.challenge(false, [2; 32]);
        assert_eq!(o.next_probe(now), Some([2; 32]));
        o.challenge(false, [3; 32]);
        assert!(o.next_probe(now).is_none());
        for n in 1..5 {
            assert_eq!(o.next_probe(now + Duration::from_secs(n)), Some([2; 32]));
        }
        assert!(o.next_probe(now + Duration::from_secs(6)).is_none());
        o.challenge(true, [4; 32]);
        o.challenge(false, [2; 32]);
        assert_eq!(o.next_probe(now + Duration::from_secs(6)), Some([4; 32]));
        o.observed(59123);
        o.observed(59124);
        assert_eq!(o.peer_port, Some(59123));
        o.renew();
        assert_eq!(o.peer_port, Some(59123));
        o.observed(59124);
        assert_eq!(o.peer_port, Some(59124));
    }
}
