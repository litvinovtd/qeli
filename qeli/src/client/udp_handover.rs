//! Owns the UDP candidate until the tunnel publishes a successful platform commit.
use super::{
    abort_failed_udp_handover, abort_udp_platform_candidate, send_udp_path_transmit,
    spawn_client_udp_receive_pump, ClientUdpEarlyDataQueue, ClientUdpReceivedDatagram,
    PathController, PreparedPathCandidate, UdpBufferController, UdpBufferPolicy,
    AUTO_MAX_RECV_BYTES,
};
use crate::{
    config::client::ClientConfig,
    protocol::{obfs::ObfsUdp, PacketCodec},
    transport_core::{
        receive_queue::{QueuedBatch, ReceiveQueue},
        tasks::{Spawner, TaskHandle},
        udp_buffer::UdpBufferCounters,
        udp_roaming_client::UdpClientRoaming,
    },
};
use std::{mem, sync::Arc, time::Duration};
use tokio::{sync::mpsc, time::Instant};

use super::roaming_dial::{spawn_udp_dial, UdpDialResult};

struct Attempt {
    prepared: PreparedPathCandidate,
    started_at: Instant,
    deadline: Instant,
    next_address: usize,
}

pub(super) struct LiveCandidate {
    attempt: Attempt,
    pub(super) epoch: u64,
    pub(super) socket: Arc<ObfsUdp>,
    receive_task: TaskHandle,
    // Keep the epoch inline. Allocate only when a candidate enters validation.
    pub(super) udp_buffer: Box<UdpBufferController>,
}

impl LiveCandidate {
    #[cfg(test)]
    pub(super) fn for_test(
        prepared: PreparedPathCandidate,
        epoch: u64,
        socket: Arc<ObfsUdp>,
        receive_task: TaskHandle,
        udp_buffer: UdpBufferController,
    ) -> Self {
        let now = Instant::now();
        Self {
            attempt: Attempt {
                prepared,
                started_at: now,
                deadline: now,
                next_address: 0,
            },
            epoch,
            socket,
            receive_task,
            udp_buffer: Box::new(udp_buffer),
        }
    }

    pub(super) fn prepared(&self) -> &PreparedPathCandidate {
        &self.attempt.prepared
    }

    pub(super) fn into_active(
        self,
    ) -> (
        PreparedPathCandidate,
        Arc<ObfsUdp>,
        TaskHandle,
        UdpBufferController,
    ) {
        (
            self.attempt.prepared,
            self.socket,
            self.receive_task,
            *self.udp_buffer,
        )
    }

    #[cfg(test)]
    pub(super) async fn stop(self) {
        self.finish().await;
    }

    async fn finish(mut self) -> Attempt {
        self.receive_task.finish().await;
        self.attempt
    }
}

enum Phase {
    Idle,
    Dialing(Attempt, TaskHandle),
    Validating(LiveCandidate),
}

pub(super) struct CandidateTransmit<'a> {
    pub(super) codec: &'a mut PacketCodec,
    pub(super) packet_number: &'a mut u32,
}

pub(super) struct UdpHandover {
    config: Arc<ClientConfig>,
    tasks: Spawner,
    dial_tx: mpsc::Sender<UdpDialResult>,
    receive_tx: mpsc::Sender<QueuedBatch<ClientUdpReceivedDatagram>>,
    receive_queue: Arc<ReceiveQueue>,
    obfs_key: Option<[u8; 32]>,
    counters: Arc<UdpBufferCounters>,
    phase: Phase,
    pub(super) early_data: ClientUdpEarlyDataQueue,
}

impl UdpHandover {
    pub(super) fn new(
        config: &ClientConfig,
        tasks: Spawner,
        dial_tx: mpsc::Sender<UdpDialResult>,
        receive_tx: mpsc::Sender<QueuedBatch<ClientUdpReceivedDatagram>>,
        receive_queue: Arc<ReceiveQueue>,
        obfs_key: Option<[u8; 32]>,
        counters: Arc<UdpBufferCounters>,
    ) -> Self {
        Self {
            config: Arc::new(config.clone()),
            tasks,
            dial_tx,
            receive_tx,
            receive_queue,
            obfs_key,
            counters,
            phase: Phase::Idle,
            early_data: ClientUdpEarlyDataQueue::default(),
        }
    }

    pub(super) fn has_pending_path(&self, controller: &dyn PathController) -> bool {
        !matches!(self.phase, Phase::Idle) || controller.prepared_candidate().is_some()
    }

    pub(super) fn live(&self) -> Option<&LiveCandidate> {
        match &self.phase {
            Phase::Validating(candidate) => Some(candidate),
            _ => None,
        }
    }

    pub(super) fn live_mut(&mut self) -> Option<&mut LiveCandidate> {
        match &mut self.phase {
            Phase::Validating(candidate) => Some(candidate),
            _ => None,
        }
    }

    pub(super) fn take_live(&mut self) -> LiveCandidate {
        let Phase::Validating(candidate) = mem::replace(&mut self.phase, Phase::Idle) else {
            unreachable!("UDP candidate must be validating");
        };
        candidate
    }

    fn dial(&mut self, attempt: Attempt, controller: &Arc<dyn PathController>) {
        debug_assert!(matches!(self.phase, Phase::Idle));
        let task = spawn_udp_dial(
            &self.tasks,
            self.config.clone(),
            controller.clone(),
            self.dial_tx.clone(),
            attempt.prepared.clone(),
            attempt.deadline,
            attempt.next_address,
        );
        self.phase = Phase::Dialing(attempt, task);
    }

    pub(super) async fn discard_live(
        &mut self,
        roaming: &mut UdpClientRoaming,
    ) -> PreparedPathCandidate {
        self.stop_live(roaming).await.prepared
    }

    async fn stop_live(&mut self, roaming: &mut UdpClientRoaming) -> Attempt {
        let candidate = self.take_live();
        roaming.abort_candidate(candidate.prepared().candidate_id);
        self.early_data.clear();
        candidate.finish().await
    }

    pub(super) async fn reject_live(
        &mut self,
        roaming: &mut UdpClientRoaming,
        controller: &Arc<dyn PathController>,
        last_rx: Instant,
        reason: &str,
        retry: bool,
    ) -> bool {
        let attempt = self.stop_live(roaming).await;
        if retry
            && Instant::now() < attempt.deadline
            && attempt.next_address
                < attempt
                    .prepared
                    .update
                    .compatible_resolved_addresses()
                    .len()
            && controller.candidate_is_current(&attempt.prepared)
        {
            self.dial(attempt, controller);
            return false;
        }
        Self::reject_attempt(controller.as_ref(), &attempt, last_rx, reason).await
    }

    async fn reject_attempt(
        controller: &dyn PathController,
        attempt: &Attempt,
        last_rx: Instant,
        reason: &str,
    ) -> bool {
        let reconnect = abort_failed_udp_handover(
            controller,
            &attempt.prepared,
            reason,
            last_rx > attempt.started_at,
        )
        .await;
        if !reconnect {
            log::warn!(
                "UDP path candidate {} failed: {reason}",
                attempt.prepared.candidate_id
            );
        }
        reconnect
    }

    pub(super) async fn tick(
        &mut self,
        controller: &Arc<dyn PathController>,
        roaming: &mut UdpClientRoaming,
        tx: CandidateTransmit<'_>,
        last_rx: Instant,
    ) -> bool {
        if let Some(candidate) = self.live() {
            if controller.candidate_is_current(candidate.prepared()) {
                let awaiting_challenge = roaming.awaiting_first_challenge();
                if candidate.receive_task.is_finished() {
                    return self
                        .reject_live(
                            roaming,
                            controller,
                            last_rx,
                            "UDP candidate receive pump stopped",
                            awaiting_challenge,
                        )
                        .await;
                }
                let (reason, retry) = match roaming.retransmit_due(std::time::Instant::now()) {
                    Ok(Some(transmit)) => {
                        let Err(error) = send_udp_path_transmit(
                            &candidate.socket,
                            tx.codec,
                            tx.packet_number,
                            &transmit,
                        )
                        .await
                        else {
                            return false;
                        };
                        let retry = error.downcast_ref::<std::io::Error>().is_some();
                        (format!("UDP candidate retransmit failed: {error}"), retry)
                    }
                    Ok(None) => return false,
                    Err(error) => (format!("UDP candidate validation expired: {error}"), true),
                };
                return self
                    .reject_live(
                        roaming,
                        controller,
                        last_rx,
                        &reason,
                        retry && awaiting_challenge,
                    )
                    .await;
            }
            let prepared = self.discard_live(roaming).await;
            log::info!(
                "UDP candidate {} superseded before validation completed",
                prepared.candidate_id
            );
        }
        if matches!(self.phase, Phase::Idle) {
            if let Some(prepared) = controller.prepared_candidate() {
                let started_at = Instant::now();
                let timeout =
                    Duration::from_secs(self.config.server.connection_timeout_secs.max(1));
                self.dial(
                    Attempt {
                        prepared,
                        started_at,
                        deadline: started_at + timeout,
                        next_address: 0,
                    },
                    controller,
                );
            }
        }
        false
    }

    pub(super) async fn connected(
        &mut self,
        controller: &Arc<dyn PathController>,
        roaming: &mut UdpClientRoaming,
        tx: CandidateTransmit<'_>,
        result: UdpDialResult,
        active_buffer: &UdpBufferController,
        last_rx: Instant,
    ) -> bool {
        let Phase::Dialing(mut attempt, mut task) = mem::replace(&mut self.phase, Phase::Idle)
        else {
            unreachable!("only a current UDP dial can publish a result");
        };
        task.finish().await;
        let (raw_socket, next_address) = match result {
            Ok(connected) => connected,
            Err(error) => {
                return Self::reject_attempt(
                    controller.as_ref(),
                    &attempt,
                    last_rx,
                    &format!("UDP candidate connect failed: {error}"),
                )
                .await
            }
        };
        if !controller.candidate_is_current(&attempt.prepared) {
            log::info!(
                "UDP candidate {} superseded while its socket was connecting",
                attempt.prepared.candidate_id
            );
            return false;
        }
        attempt.next_address = next_address;
        // The socket's buffer reservation follows it from validation to the active path.
        let performance = &self.config.performance;
        let udp_buffer = UdpBufferController::configure_candidate(
            &raw_socket,
            UdpBufferPolicy {
                send_bytes: performance.send_buffer_size,
                receive_bytes: performance.recv_buffer_size,
                automatic_receive: performance.recv_buffer_auto,
                client: true,
                max_receive_bytes: AUTO_MAX_RECV_BYTES,
            },
            self.counters.clone(),
            "client UDP candidate",
            active_buffer,
        )
        .await;
        let socket = Arc::new(ObfsUdp::new(raw_socket, self.obfs_key));
        let candidate_id = attempt.prepared.candidate_id;
        let transmit = match roaming.begin_candidate(
            candidate_id,
            rand::random(),
            std::time::Instant::now(),
        ) {
            Ok(transmit) => transmit,
            Err(error) => {
                return Self::reject_attempt(
                    controller.as_ref(),
                    &attempt,
                    last_rx,
                    &format!("UDP candidate state rejected BIND: {error}"),
                )
                .await
            }
        };
        let epoch = roaming
            .candidate_epoch()
            .expect("begin_candidate publishes its epoch");
        self.early_data.begin(epoch);
        let receive_task = spawn_client_udp_receive_pump(
            socket.clone(),
            epoch,
            self.receive_tx.clone(),
            &self.tasks,
            self.receive_queue.clone(),
        );
        self.phase = Phase::Validating(LiveCandidate {
            attempt,
            epoch,
            socket: socket.clone(),
            receive_task,
            udp_buffer: Box::new(udp_buffer),
        });
        if let Err(error) =
            send_udp_path_transmit(&socket, tx.codec, tx.packet_number, &transmit).await
        {
            let retry = error.downcast_ref::<std::io::Error>().is_some();
            return self
                .reject_live(
                    roaming,
                    controller,
                    last_rx,
                    &format!("UDP PATH_INIT send failed: {error}"),
                    retry,
                )
                .await;
        }
        let prepared = self
            .live()
            .expect("PATH_INIT retains the candidate")
            .prepared();
        log::info!(
            "UDP PATH_INIT sent for candidate {} ({}) at epoch {epoch}",
            candidate_id,
            prepared.update.platform_path_id
        );
        false
    }

    /// Once the task group has joined, roll back the exact platform candidate we owned.
    pub(super) async fn shutdown(
        &mut self,
        controller: Option<&dyn PathController>,
        roaming: Option<&mut UdpClientRoaming>,
    ) {
        let (attempt, reason) = match mem::replace(&mut self.phase, Phase::Idle) {
            Phase::Idle => return,
            Phase::Dialing(attempt, mut task) => {
                task.finish().await;
                (attempt, "UDP tunnel actor stopped during candidate connect")
            }
            Phase::Validating(candidate) => {
                if let Some(roaming) = roaming {
                    roaming.abort_candidate(candidate.prepared().candidate_id);
                }
                (
                    candidate.finish().await,
                    "UDP tunnel actor stopped before candidate commit",
                )
            }
        };
        self.early_data.clear();
        let controller = controller.expect("pending UDP candidate retains path controller");
        abort_udp_platform_candidate(controller, &attempt.prepared, reason).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        client::PathAckFuture,
        transport_core::{path::PathUpdate, receive_queue::QueueCounters, tasks::TaskGroup},
    };
    use std::sync::Mutex;

    #[derive(Default)]
    struct BoundPath(Mutex<Vec<u64>>);

    impl PathController for BoundPath {
        fn prepared_candidate(&self) -> Option<PreparedPathCandidate> {
            // Once BIND is in flight, there is no PREPARE result to query again.
            None
        }

        fn candidate_is_current(&self, _: &PreparedPathCandidate) -> bool {
            true
        }

        fn bind_candidate_socket(
            &self,
            _: &PreparedPathCandidate,
            _: &socket2::Socket,
        ) -> anyhow::Result<PathAckFuture> {
            unreachable!("fixture starts after BIND")
        }

        fn commit_candidate_path(
            &self,
            _: &PreparedPathCandidate,
        ) -> anyhow::Result<PathAckFuture> {
            unreachable!("fixture cancels before COMMIT")
        }

        fn abort_candidate_path(
            &self,
            candidate: &PreparedPathCandidate,
            _: &str,
        ) -> anyhow::Result<PathAckFuture> {
            self.0.lock().unwrap().push(candidate.candidate_id);
            Ok(Box::pin(async { Ok(()) }))
        }
    }

    #[tokio::test]
    async fn shutdown_rolls_back_the_dial_owned_candidate_after_bind() {
        let config = crate::config::parse_client_config_strict(
            "[qeli]\nserver = 127.0.0.1:4444\nproto = udp\nuser = test\npass = secret\nkey = 1111111111111111111111111111111111111111111111111111111111111111\nmode = fake-tls\n",
        ).unwrap();
        let controller = BoundPath::default();
        let mut tasks = TaskGroup::default();
        let spawner = tasks.spawner();
        let (dial_tx, _dial_rx) = mpsc::channel(1);
        let (receive_tx, _receive_rx) = mpsc::channel(1);
        let mut handover = UdpHandover::new(
            &config,
            spawner.clone(),
            dial_tx,
            receive_tx,
            ReceiveQueue::new(Arc::new(QueueCounters::default()), "test UDP"),
            None,
            Arc::new(UdpBufferCounters::default()),
        );
        let prepared = PreparedPathCandidate {
            candidate_id: 7,
            update: PathUpdate::parse(
                r#"{"generation":1,"update_id":1,"platform_path_id":"test-path","network_token":"cellular",
                    "reason":"network_changed","local_addresses":["192.0.2.2"],
                    "resolved_addresses":[{"address":"198.51.100.1","ttl_secs":0}]}"#,
            ).unwrap(),
        };
        let now = Instant::now();
        handover.phase = Phase::Dialing(
            Attempt {
                prepared,
                started_at: now,
                deadline: now + Duration::from_secs(1),
                next_address: 0,
            },
            spawner.spawn_owned(std::future::pending()),
        );
        tasks.finish().await;
        handover.shutdown(Some(&controller), None).await;
        handover.shutdown(Some(&controller), None).await;
        assert_eq!(*controller.0.lock().unwrap(), vec![7]);
    }
}
