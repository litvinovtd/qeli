use super::{
    failed_udp_handover_needs_reconnect, udp_path_reconnect_without_handover, PathAckFuture,
    PathController, PreparedPathCandidate,
};
use crate::transport_core::path::{PathUpdate, PathUpdateReason};
use std::sync::{Arc, Mutex};
use tokio::sync::{oneshot, Notify};

struct TestController {
    candidate: Option<PreparedPathCandidate>,
    current: bool,
    abort_seen: Notify,
    abort_ack: Mutex<Option<oneshot::Receiver<()>>>,
}

impl PathController for TestController {
    fn prepared_candidate(&self) -> Option<PreparedPathCandidate> {
        self.candidate.clone()
    }

    fn candidate_is_current(&self, _: &PreparedPathCandidate) -> bool {
        self.current
    }

    fn bind_candidate_socket(
        &self,
        _: &PreparedPathCandidate,
        _: &socket2::Socket,
    ) -> anyhow::Result<PathAckFuture> {
        panic!("a legacy UDP session must not attempt handover")
    }

    fn commit_candidate_path(&self, _: &PreparedPathCandidate) -> anyhow::Result<PathAckFuture> {
        panic!("an unproved path must not be committed")
    }

    fn abort_candidate_path(
        &self,
        candidate: &PreparedPathCandidate,
        reason: &str,
    ) -> anyhow::Result<PathAckFuture> {
        assert_eq!(self.candidate.as_ref(), Some(candidate));
        assert!(reason.contains("UDP_ROAM_V1"));
        let ack = self
            .abort_ack
            .lock()
            .unwrap()
            .take()
            .expect("exactly one abort");
        self.abort_seen.notify_one();
        Ok(Box::pin(async move { Ok(ack.await?) }))
    }
}

fn candidate() -> PreparedPathCandidate {
    let update = PathUpdate::parse(
        r#"{"generation":1,"update_id":1,"platform_path_id":"lte","network_token":"cellular",
            "reason":"network_changed","local_addresses":["192.0.2.2"],
            "resolved_addresses":[{"address":"198.51.100.1","ttl_secs":0}]}"#,
    )
    .unwrap();
    PreparedPathCandidate {
        candidate_id: 1,
        update,
    }
}

#[tokio::test]
async fn legacy_peer_rolls_back_the_candidate_before_wifi_to_lte_reconnect() {
    let (ack, result) = oneshot::channel();
    let controller = Arc::new(TestController {
        candidate: Some(candidate()),
        current: true,
        abort_seen: Notify::new(),
        abort_ack: Mutex::new(Some(result)),
    });
    let task = tokio::spawn({
        let controller = controller.clone();
        async move { udp_path_reconnect_without_handover(controller.as_ref()).await }
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        controller.abort_seen.notified(),
    )
    .await
    .unwrap();
    assert!(
        !task.is_finished(),
        "rollback must linearize before reconnect"
    );
    ack.send(()).unwrap();
    assert!(task.await.unwrap());
}

#[tokio::test]
async fn no_current_prepared_candidate_does_not_restart_the_tunnel() {
    for candidate in [None, Some(candidate())] {
        let controller = TestController {
            candidate,
            current: false,
            abort_seen: Notify::new(),
            abort_ack: Mutex::new(None),
        };
        assert!(!udp_path_reconnect_without_handover(&controller).await);
    }
}

#[test]
fn failed_udp_handover_reconnects_only_after_a_current_network_change_without_old_rx() {
    for reason in [
        PathUpdateReason::NetworkChanged,
        PathUpdateReason::DefaultRouteChanged,
    ] {
        assert!(failed_udp_handover_needs_reconnect(reason, true, false));
        assert!(!failed_udp_handover_needs_reconnect(reason, true, true));
        assert!(!failed_udp_handover_needs_reconnect(reason, false, false));
    }
    for reason in [
        PathUpdateReason::ManualProbe,
        PathUpdateReason::SameNetworkNatFailure,
    ] {
        assert!(!failed_udp_handover_needs_reconnect(reason, true, false));
    }
}
