//! One owned socket protection request, scoped to the caller's dial deadline.
use super::ClientCore;
use socket2::Socket;
use std::sync::Mutex;
use tokio::time::Instant;

struct Request<'a> {
    core: &'a Mutex<ClientCore>,
    sequence: u64,
}

impl Drop for Request<'_> {
    fn drop(&mut self) {
        self.core
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cancel_socket_protect(self.sequence);
    }
}

pub(super) async fn protect(
    core: &Mutex<ClientCore>,
    socket: &Socket,
    deadline: Instant,
) -> anyhow::Result<()> {
    let (sequence, response) = core
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .request_owned_socket_protect(socket.try_clone()?)?;
    let _request = Request { core, sequence };
    match tokio::time::timeout_at(deadline, response).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(reason))) => Err(anyhow::anyhow!(reason)),
        Ok(Err(_)) => anyhow::bail!("socket-protect request was cancelled"),
        Err(_) => anyhow::bail!("SOCKET_PROTECT acknowledgement timed out"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport_core::platform_capability;
    use std::{os::fd::AsRawFd, time::Duration};
    use tokio::task::yield_now;

    #[tokio::test(start_paused = true)]
    async fn protection_timeout_drops_only_undelivered_socket_duplicates() {
        const CONFIG: &str = "[qeli]\nserver=192.0.2.1:443\nuser=u\npass=p\n";
        for deliver in [false, true] {
            let mut initial = ClientCore::new(
                CONFIG,
                super::super::CoreOptions {
                    platform_capabilities: platform_capability::SYSTEM_PLAN
                        | platform_capability::SOCKET_PROTECT,
                    ..Default::default()
                },
            )
            .unwrap();
            initial.start().unwrap();
            let core = Mutex::new(initial);
            let socket = Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            let wait = protect(&core, &socket, deadline);
            let poll = async {
                yield_now().await;
                let mut core = core.lock().unwrap();
                if !deliver {
                    return None;
                }
                while let Some(event) = core.poll_event() {
                    if let Some(protect) = event.socket_protect {
                        assert_ne!(protect.fd, socket.as_raw_fd());
                        return Some(event.sequence);
                    }
                }
                panic!("protection request is missing");
            };
            let (result, observed) = tokio::join!(wait, poll);
            assert!(result.unwrap_err().to_string().contains("timed out"));
            let mut core = core.lock().unwrap();
            assert_eq!(core.pending_socket_protect.len(), usize::from(deliver));
            if let Some(id) = observed {
                core.ack_socket_protect(id, true, None).unwrap();
            }
            assert!(core.pending_socket_protect.is_empty());
        }
    }
}
