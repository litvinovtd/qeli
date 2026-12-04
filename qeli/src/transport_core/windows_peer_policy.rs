//! Lifetimes of the exclusive Windows sockets named by a kill-switch permit.
use anyhow::{ensure, Result};
use serde::Serialize;
use socket2::{SockRef, Socket};
use std::net::{IpAddr, SocketAddr};
use std::os::windows::io::AsSocket;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

pub(crate) type Callback = unsafe extern "C" fn(*const u8, usize) -> i32;

const MAX_PINNED_SOCKETS: usize = 256;
static PINNED: AtomicUsize = AtomicUsize::new(0);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static QUARANTINE: OnceLock<Mutex<Vec<Socket>>> = OnceLock::new();

#[derive(Serialize)]
struct PermitRequest {
    id: u64,
    add: bool,
    interface_index: u32,
    protocol: u8,
    listen: bool,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

pub(crate) struct Permit {
    callback: Callback,
    request: PermitRequest,
    socket: Option<Socket>,
}

impl Permit {
    pub(crate) async fn open(
        callback: Callback,
        socket: &impl AsSocket,
        interface_index: u32,
        protocol: u8,
        remote: SocketAddr,
        listen: bool,
    ) -> Result<Self> {
        let socket = SockRef::from(socket).try_clone()?;
        tokio::task::spawn_blocking(move || {
            let local = socket
                .local_addr()?
                .as_socket()
                .ok_or_else(|| anyhow::anyhow!("missing Windows peer socket address"))?;
            ensure!(
                !local.ip().is_unspecified()
                    && local.port() >= 1024
                    && local.is_ipv4() == remote.is_ipv4()
                    && remote.port() >= 1024
                    && interface_index != 0
                    && matches!(protocol, 6 | 17)
                    && (!listen || protocol == 6),
                "invalid Windows peer permit scope"
            );
            let id = NEXT_ID
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .map_err(|_| anyhow::anyhow!("Windows peer permit IDs exhausted"))?;
            PINNED
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    (n < MAX_PINNED_SOCKETS).then_some(n + 1)
                })
                .map_err(|_| anyhow::anyhow!("Windows peer permit socket budget exhausted"))?;
            let mut permit = Self {
                callback,
                request: PermitRequest {
                    id,
                    add: true,
                    interface_index,
                    protocol,
                    listen,
                    local_ip: local.ip(),
                    local_port: local.port(),
                    remote_ip: remote.ip(),
                    remote_port: if listen { 0 } else { remote.port() },
                },
                socket: Some(socket),
            };
            match permit.notify() {
                0 => Ok(permit),
                1 => {
                    permit.close_pin();
                    anyhow::bail!("Windows peer permit was rejected");
                }
                _ => anyhow::bail!("Windows peer permit installation had an uncertain result"),
            }
        })
        .await?
    }

    fn notify(&self) -> i32 {
        let Ok(payload) = serde_json::to_vec(&self.request) else {
            return 2;
        };
        // SAFETY: the host registers a process-lifetime callback. The borrowed
        // payload is readable for the call, including an explicit byte length.
        unsafe { (self.callback)(payload.as_ptr(), payload.len()) }
    }

    fn close_pin(&mut self) {
        if self.socket.take().is_some() {
            PINNED.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if self.socket.is_none() {
            return;
        }
        self.request.add = false;
        if self.notify() == 0 {
            self.close_pin();
        } else if let Some(socket) = self.socket.take() {
            // A stale WinDivert rule must never outlive exclusive ownership of
            // its port. Charge failed revocations to the process-wide budget.
            crate::util::lock_or_recover(
                QUARANTINE.get_or_init(Mutex::default),
                "peer::windows_quarantine",
            )
            .push(socket);
            log::error!(
                "Windows peer permit revocation unconfirmed; socket held until process exit"
            );
        }
    }
}
