//! Dial alternate carrier addresses within one prepared roaming path and deadline.
use super::{PathController, PreparedPathCandidate, PATH_ACK_TIMEOUT};
use crate::config::client::ClientConfig;
use crate::transport_core::carrier::{self, ConnectedCarrier};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::Instant,
};

async fn connect(
    config: &ClientConfig,
    deadline: Instant,
    candidate: &PreparedPathCandidate,
    controller: &dyn PathController,
    skip: usize,
) -> anyhow::Result<(ConnectedCarrier, usize)> {
    let addresses = candidate.update.compatible_resolved_addresses();
    let count = addresses.len();
    let mut failures = Vec::new();
    for (index, address) in addresses.into_iter().enumerate().skip(skip) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let peer = SocketAddr::new(address, config.server.port);
        let socket = match carrier::open_candidate_for(config, address) {
            Ok(socket) => socket,
            Err(error) => {
                failures.push(format!("{peer}: {error}"));
                continue;
            }
        };
        let until = Instant::now() + (remaining / (count - index) as u32);
        let binding = controller.bind_candidate_socket(candidate, &socket)?;
        // A missing or rejected platform acknowledgement aborts the transaction.
        // Start another socket only after the previous platform operation completed.
        tokio::time::timeout_at(until.min(Instant::now() + PATH_ACK_TIMEOUT), binding)
            .await
            .map_err(|_| anyhow::anyhow!("BIND_SOCKET acknowledgement timed out"))??;
        let budget = until.saturating_duration_since(Instant::now());
        match carrier::connect_to(socket, config, peer, budget).await {
            Ok(connected) => match controller.note_candidate_connected(candidate, peer) {
                Ok(()) => return Ok((connected, index + 1)),
                Err(error) => failures.push(format!("{peer}: {error}")),
            },
            Err(error) => failures.push(format!("{peer}: {error}")),
        }
    }
    anyhow::bail!(
        "candidate {} could not connect within its carrier budget: {}",
        candidate.candidate_id,
        failures.join("; ")
    )
}

pub(crate) async fn connect_tcp_path_candidate(
    config: &ClientConfig,
    total: Duration,
    label: &str,
    candidate: &PreparedPathCandidate,
    controller: &dyn PathController,
) -> anyhow::Result<TcpStream> {
    let (connected, _) = connect(config, Instant::now() + total, candidate, controller, 0).await?;
    let ConnectedCarrier::Tcp(stream) = connected else {
        anyhow::bail!("{label} candidate unexpectedly produced a UDP carrier");
    };
    log::info!(
        "{label} connected candidate {} through {}",
        candidate.candidate_id,
        stream.peer_addr()?
    );
    Ok(stream)
}

pub(super) type UdpDialResult = anyhow::Result<(UdpSocket, usize)>;

async fn udp(
    config: &ClientConfig,
    deadline: Instant,
    candidate: &PreparedPathCandidate,
    controller: &dyn PathController,
    skip: usize,
) -> UdpDialResult {
    let (connected, next) = connect(config, deadline, candidate, controller, skip).await?;
    let ConnectedCarrier::Udp(socket) = connected else {
        anyhow::bail!("UDP candidate unexpectedly produced a TCP carrier");
    };
    Ok((socket, next))
}

#[cfg(test)]
pub(super) async fn connect_udp_path_candidate(
    config: &ClientConfig,
    total: Duration,
    candidate: &PreparedPathCandidate,
    controller: &dyn PathController,
) -> anyhow::Result<UdpSocket> {
    udp(config, Instant::now() + total, candidate, controller, 0)
        .await
        .map(|(socket, _)| socket)
}

pub(super) fn spawn_udp_dial(
    tasks: &crate::transport_core::tasks::Spawner,
    configuration: Arc<ClientConfig>,
    controller: Arc<dyn PathController>,
    sender: mpsc::Sender<UdpDialResult>,
    candidate: PreparedPathCandidate,
    deadline: Instant,
    skip: usize,
) -> crate::transport_core::tasks::TaskHandle {
    tasks.spawn_owned(async move {
        let result = udp(
            &configuration,
            deadline,
            &candidate,
            controller.as_ref(),
            skip,
        )
        .await;
        let _ = sender.send(result).await;
    })
}
