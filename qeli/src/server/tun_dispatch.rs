//! Bounded handoff from a dedicated TUN reader thread to its async forwarder.
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{
    error::{SendError, TrySendError},
    Sender,
};

/// Only amortize channel reservation when the forwarder already has work.
/// Never hold a packet to form a batch or await a multi-slot reservation.
const BURST: usize = 8;

pub(super) struct Dispatch<'a, T> {
    sender: &'a Sender<T>,
    slots: Option<tokio::sync::mpsc::PermitIterator<'a, T>>,
}

impl<'a, T> Dispatch<'a, T> {
    pub(super) fn new(sender: &'a Sender<T>) -> Self {
        Self {
            sender,
            slots: None,
        }
    }

    pub(super) fn depth(&self) -> usize {
        let reserved = self.slots.as_ref().map_or(0, ExactSizeIterator::len);
        self.sender.max_capacity() - self.sender.capacity() - reserved
    }

    pub(super) fn send(
        &mut self,
        packet: T,
        depth: usize,
        record_wait: impl FnOnce(Duration),
    ) -> Result<(), SendError<T>> {
        if depth == 0 {
            self.slots = None;
        } else {
            if self.slots.as_ref().is_none_or(|slots| slots.len() == 0)
                && depth >= BURST
                && self.sender.max_capacity() >= BURST * 4
            {
                self.slots = self.sender.try_reserve_many(BURST).ok();
            }
            if let Some(slot) = self.slots.as_mut().and_then(Iterator::next) {
                if self.sender.is_closed() {
                    return Err(SendError(packet));
                }
                slot.send(packet);
                return Ok(());
            }
        }
        send(self.sender, packet, record_wait)
    }
}
/// Avoid Tokio's blocking-send wrapper when the queue has spare capacity.
/// A full queue still applies the same backpressure and retains the same packet;
/// neither the channel capacity nor the pool budget is enlarged. Call only from
/// a dedicated blocking reader thread: the full-queue fallback can park it.
pub(super) fn send<T>(
    sender: &Sender<T>,
    packet: T,
    record_wait: impl FnOnce(Duration),
) -> Result<(), SendError<T>> {
    match sender.try_send(packet) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(packet)) => {
            let start = Instant::now();
            let result = sender.blocking_send(packet);
            record_wait(start.elapsed());
            result
        }
        Err(TrySendError::Closed(packet)) => Err(SendError(packet)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport_core::buffer_pool::BufferPool;

    #[test]
    fn burst_reserves_only_slots_and_never_delays_a_packet() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        let mut dispatch = Dispatch::new(&tx);
        for value in 0..=BURST {
            assert_eq!(dispatch.depth(), value);
            dispatch
                .send(value, dispatch.depth(), |_| panic!("unexpected wait"))
                .unwrap();
            assert_eq!(rx.len(), value + 1);
        }
        assert_eq!(tx.capacity(), 32 - 2 * BURST);
        for value in 0..=BURST {
            assert_eq!(rx.try_recv().unwrap(), value);
        }
        assert_eq!(dispatch.depth(), 0);
        dispatch
            .send(42, dispatch.depth(), |_| unreachable!())
            .unwrap();
        assert_eq!(tx.capacity(), 31);
        assert_eq!(rx.try_recv().unwrap(), 42);
    }

    #[test]
    fn burst_falls_back_to_one_free_slot_and_returns_unsent_packet_on_close() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        for n in 0..31 {
            tx.try_send(n).unwrap();
        }
        let mut dispatch = Dispatch::new(&tx);
        dispatch
            .send(31, dispatch.depth(), |_| unreachable!())
            .unwrap();
        for n in 0..BURST {
            assert_eq!(rx.try_recv().unwrap(), n);
        }
        dispatch
            .send(32, dispatch.depth(), |_| unreachable!())
            .unwrap();
        rx.close();
        assert_eq!(
            dispatch
                .send(33, dispatch.depth(), |_| unreachable!())
                .unwrap_err()
                .0,
            33
        );
        drop(dispatch);
        for n in BURST..=32 {
            assert_eq!(rx.try_recv().unwrap(), n);
        }
        assert_eq!(tx.capacity(), 32);
    }
    #[tokio::test]
    async fn spare_capacity_does_not_enter_a_blocking_runtime() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        send(&tx, 7, |_| {
            panic!("spare capacity should not record a wait")
        })
        .unwrap();
        assert_eq!(rx.recv().await, Some(7));
        assert_eq!(tx.capacity(), 1);
    }

    #[tokio::test]
    async fn full_queue_keeps_backpressure_and_fifo_order() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(1).unwrap();
        let (finished, mut result) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            let mut waited = None;
            send(&tx, 2, |wait| waited = Some(wait)).unwrap();
            let _ = finished.send(waited.expect("full queue should record the wait"));
        });
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut result)
            .await
            .is_err());
        assert_eq!(rx.len(), 1);
        assert_eq!(rx.recv().await, Some(1));
        tokio::time::timeout(Duration::from_secs(5), result)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.recv().await, Some(2));
        assert_eq!(rx.recv().await, None);
        thread.join().unwrap();
    }

    #[test]
    fn closed_queue_returns_the_same_loan_until_caller_drops_it() {
        let pool = BufferPool::new(1, 1400).unwrap();
        let packet = pool.try_acquire().unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        let error = send(&tx, packet, |_| {
            panic!("closed queue should not record a wait")
        })
        .err()
        .unwrap();
        assert!(pool.try_acquire().is_none());
        drop(error);
        assert!(pool.try_acquire().is_some());
    }
}
