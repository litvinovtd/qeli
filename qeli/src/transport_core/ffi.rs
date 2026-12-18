//! Versioned C ABI for [`super::ClientCore`].
//!
//! Control events are copied into caller buffers. ABI 1.6 exposes one blocking
//! whole-generation runner; ABI 1.7 adds bounded caller-buffer packet batches for
//! platform TUN implementations that cannot yield a portable descriptor, and ABI 1.8
//! exposes the same UDP first-flight diagnostic to every native adapter. ABI 1.9 lets the
//! Windows core own the Wintun session and packet rings. ABI 1.10 appends UDP buffer/drop
//! telemetry while preserving the complete 64-byte stats V1 prefix. ABI 1.11 adds the
//! dual-family NetworkPlan; ABI 1.12 adds generation-scoped path commands and separate roam
//! telemetry, ABI 1.13 adds a generation-scoped no-payload path-refresh event, and ABI 1.14
//! distinguishes reversible path rejection from incomplete platform rollback. ABI 1.15 adds
//! server NOTICE/KICK events. ABI 1.16 exposes the pure configuration/policy service.
//! ABI 1.17 adds bounded caller-buffer carrier diagnostic snapshots.
//! Both fixed ABI prefixes remain unchanged.

use super::path::PathCommandOutcome;
use super::{
    core_capability, ClientCore, ClientEvent, CoreOptions, CoreStats, ErrorCode, EventKind,
    ABI_VERSION, DEFAULT_EVENT_CAPACITY,
};
use crate::protocol::realtls::registry::{Registry, RegistryAccessError};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Duration;
use zeroize::Zeroize;

pub(crate) const OK: i32 = 0;
pub(crate) const NO_EVENT: i32 = 1;
const PATH_COMMAND_ACCEPTED: i32 = 0;
const PATH_COMMAND_REJECTED: i32 = 1;
const PATH_COMMAND_PLATFORM_STATE_UNKNOWN: i32 = 2;
const PAYLOAD_NONE: u32 = 0;
const PAYLOAD_JSON: u32 = 1;
const PAYLOAD_UTF8: u32 = 2;
pub(crate) const EVENT_V1_SIZE: usize = 48;
const STATS_V1_SIZE: usize = 64;
#[cfg(test)]
const STATS_V2_SIZE: usize = 96;
const STATS_V3_SIZE: usize = 144;
const MAX_CARRIER_DIAGNOSTICS_BYTES: usize = 64 * 1024;

pub(crate) static CLIENTS: Registry<ClientCore> = Registry::new();

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QeliClientEvent {
    pub struct_size: u32,
    pub abi_version: u32,
    pub kind: u32,
    pub state: u32,
    pub payload_format: u32,
    pub reserved: u32,
    pub sequence: u64,
    pub plan_generation: u64,
    pub error_code: i32,
    pub payload_len: u32,
}

impl Default for QeliClientEvent {
    fn default() -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>() as u32,
            abi_version: ABI_VERSION,
            kind: 0,
            state: 0,
            payload_format: PAYLOAD_NONE,
            reserved: 0,
            sequence: 0,
            plan_generation: 0,
            error_code: 0,
            payload_len: 0,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QeliClientStats {
    pub struct_size: u32,
    pub abi_version: u32,
    pub state: u32,
    pub reserved: u32,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub reconnects: u64,
    pub uptime_ms: u64,
    pub udp_kernel_drops: u64,
    pub udp_internal_drops: u64,
    pub udp_buffer_grows: u64,
    pub udp_recv_buffer_bytes: u64,
    pub roam_attempts: u64,
    pub roam_successes: u64,
    pub roam_failures: u64,
    pub roam_reconnect_fallbacks: u64,
    pub roam_candidates: u64,
    pub last_roam_latency_ms: u64,
}

impl Default for QeliClientStats {
    fn default() -> Self {
        Self {
            struct_size: STATS_V3_SIZE as u32,
            abi_version: ABI_VERSION,
            state: 0,
            reserved: 0,
            tx_packets: 0,
            tx_bytes: 0,
            rx_packets: 0,
            rx_bytes: 0,
            reconnects: 0,
            uptime_ms: 0,
            udp_kernel_drops: 0,
            udp_internal_drops: 0,
            udp_buffer_grows: 0,
            udp_recv_buffer_bytes: 0,
            roam_attempts: 0,
            roam_successes: 0,
            roam_failures: 0,
            roam_reconnect_fallbacks: 0,
            roam_candidates: 0,
            last_roam_latency_ms: 0,
        }
    }
}

#[no_mangle]
pub extern "C" fn qeli_client_abi_version() -> u32 {
    ABI_VERSION
}

#[no_mangle]
pub extern "C" fn qeli_client_core_capabilities() -> u64 {
    core_capability::ALL
}

/// Run the shared UDP first-flight diagnostic without creating a tunnel handle.
///
/// The strict profile is parsed by Rust and the same fake-TLS/QUIC/obfs flight as the live
/// transport is sent. On success `out_latency_ms` receives time to the first reply.
///
/// # Safety
/// `config` must address `config_len` readable bytes and `out_latency_ms` must be writable.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_udp_probe(
    config: *const u8,
    config_len: usize,
    timeout_ms: u32,
    out_latency_ms: *mut u64,
) -> i32 {
    ffi_guard(|| {
        if out_latency_ms.is_null()
            || config.is_null()
            || config_len == 0
            || config_len > super::MAX_CONFIG_BYTES
            || !(super::diagnostic::MIN_PROBE_TIMEOUT_MS..=super::diagnostic::MAX_PROBE_TIMEOUT_MS)
                .contains(&timeout_ms)
        {
            return ErrorCode::InvalidArgument as i32;
        }
        unsafe { *out_latency_ms = 0 };
        let bytes = unsafe { std::slice::from_raw_parts(config, config_len) };
        let text = match std::str::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => return ErrorCode::InvalidConfig as i32,
        };
        let mut parsed = match super::parse_config(text) {
            Ok(config) if config.server.protocol == "udp" => config,
            Ok(mut config) => {
                wipe_config_secrets(&mut config);
                return ErrorCode::InvalidConfig as i32;
            }
            Err(_) => return ErrorCode::InvalidConfig as i32,
        };
        let host = parsed.server.address.clone();
        let result = super::diagnostic::udp_reachability(
            &parsed,
            &host,
            Duration::from_millis(timeout_ms as u64),
        );
        wipe_config_secrets(&mut parsed);
        match result {
            Ok(milliseconds) => {
                unsafe { *out_latency_ms = milliseconds };
                OK
            }
            Err(_) => ErrorCode::PlatformRejected as i32,
        }
    })
}

fn wipe_config_secrets(config: &mut crate::config::client::ClientConfig) {
    config.auth.password.zeroize();
    config.auth.password_command.zeroize();
    config.obfuscation.obfs_key.zeroize();
}

/// Create a client from strict flat INI or a `qeli://` link.
///
/// Returns zero on success and writes a non-zero generation-checked handle. A zero
/// `event_capacity` selects [`DEFAULT_EVENT_CAPACITY`].
///
/// # Safety
/// `config` must address `config_len` readable bytes and `out_handle` must be writable.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_new(
    config: *const u8,
    config_len: usize,
    platform_capabilities: u64,
    event_capacity: u32,
    out_handle: *mut u64,
) -> i32 {
    ffi_guard(|| {
        if out_handle.is_null() || (config.is_null() && config_len != 0) {
            return ErrorCode::InvalidArgument as i32;
        }
        unsafe { *out_handle = 0 };
        let bytes = if config_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(config, config_len) }
        };
        let text = match std::str::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => return ErrorCode::InvalidConfig as i32,
        };
        let event_capacity = if event_capacity == 0 {
            DEFAULT_EVENT_CAPACITY
        } else {
            event_capacity as usize
        };
        let core = match ClientCore::new(
            text,
            CoreOptions {
                platform_capabilities,
                event_capacity,
            },
        ) {
            Ok(core) => core,
            Err(error) => return error.code() as i32,
        };
        unsafe { *out_handle = CLIENTS.insert(core) };
        OK
    })
}

/// Register the Windows host's process-lifetime peer firewall callback before start.
///
/// The callback receives borrowed UTF-8 JSON. Return 0 for an applied operation,
/// 1 for a clean denial and 2 when cleanup cannot be confirmed.
///
/// # Safety
/// The callback must stay callable while the core runner or its cleanup is active.
/// It must be thread-safe and must not unwind or call back into this core handle.
#[cfg(all(target_os = "windows", feature = "experimental-peer-client"))]
#[no_mangle]
pub unsafe extern "C" fn qeli_client_set_windows_peer_policy(
    handle: u64,
    callback: Option<super::windows_peer_policy::Callback>,
) -> i32 {
    ffi_guard(|| {
        match with_client(handle, |core| {
            if core.state() != super::ClientState::Created
                || callback.is_none()
                || core.windows_peer_policy.is_some()
            {
                return ErrorCode::InvalidArgument as i32;
            }
            core.windows_peer_policy = callback;
            OK
        }) {
            Ok(result) => result,
            Err(error) => registry_error_code(error),
        }
    })
}

#[no_mangle]
pub extern "C" fn qeli_client_start(handle: u64) -> i32 {
    ffi_guard(|| with_core(handle, ClientCore::start))
}

#[no_mangle]
pub extern "C" fn qeli_client_stop(handle: u64) -> i32 {
    ffi_guard(|| with_core(handle, ClientCore::stop))
}

/// Copy the platform's stable device identity into the core before start.
///
/// # Safety
/// `device_id` must address exactly `device_id_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_set_device_id(
    handle: u64,
    device_id: *const u8,
    device_id_len: usize,
) -> i32 {
    ffi_guard(|| {
        if device_id.is_null() && device_id_len != 0 {
            return ErrorCode::InvalidArgument as i32;
        }
        let bytes = if device_id_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(device_id, device_id_len) }
        };
        with_core(handle, |core| core.set_device_id(bytes))
    })
}

/// Publish the canonical network plan derived from an authenticated platform handshake.
///
/// # Safety
/// `input` must address `input_len` readable UTF-8 bytes and `out_generation` must be
/// writable. The input is borrowed only for this call; the emitted plan owns its values.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_publish_handshake_network(
    handle: u64,
    input: *const u8,
    input_len: usize,
    out_generation: *mut u64,
) -> i32 {
    ffi_guard(|| {
        if out_generation.is_null() || (input.is_null() && input_len != 0) {
            return ErrorCode::InvalidArgument as i32;
        }
        unsafe { *out_generation = 0 };
        let bytes = if input_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(input, input_len) }
        };
        let text = match std::str::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => return ErrorCode::InvalidArgument as i32,
        };
        match with_client(handle, |core| core.publish_handshake_network(text)) {
            Ok(Ok(generation)) => {
                unsafe { *out_generation = generation };
                OK
            }
            Ok(Err(error)) => error.code() as i32,
            Err(error) => registry_error_code(error),
        }
    })
}

/// Duplicate and adopt a platform TUN descriptor for the pending network-plan generation.
///
/// The caller keeps ownership of `fd` and may close it immediately after this call succeeds.
/// The core closes only its own CLOEXEC duplicate on replacement, stop or free. Packet IO is
/// not started by this control-plane call.
#[no_mangle]
pub extern "C" fn qeli_client_set_tun_fd(handle: u64, generation: u64, fd: i32) -> i32 {
    ffi_guard(|| with_core(handle, |core| core.attach_tun_fd(generation, fd)))
}

/// Attach a platform-created Wintun adapter name to the pending plan generation.
///
/// # Safety
/// `adapter_name` must address `adapter_name_len` readable UTF-8 bytes. The name is copied;
/// the caller retains its adapter handle, while the core opens and owns a separate handle and
/// session only after the platform acknowledges the complete network plan.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_set_wintun_adapter(
    handle: u64,
    generation: u64,
    adapter_name: *const u8,
    adapter_name_len: usize,
) -> i32 {
    ffi_guard(|| {
        let adapter_name = match unsafe { optional_utf8(adapter_name, adapter_name_len) } {
            Ok(Some(name)) => name,
            Ok(None) | Err(_) => return ErrorCode::InvalidArgument as i32,
        };
        with_core(handle, |core| {
            core.attach_wintun_adapter(generation, adapter_name)
        })
    })
}

/// Acknowledge or reject the pending system network plan.
///
/// `result_code == 0` means the platform successfully applied the complete plan. Any
/// non-zero value fails closed and records `reason` as an error event.
///
/// # Safety
/// A non-empty `reason` must address `reason_len` readable UTF-8 bytes.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_network_plan_result(
    handle: u64,
    generation: u64,
    result_code: i32,
    reason: *const u8,
    reason_len: usize,
) -> i32 {
    ffi_guard(|| {
        let reason = match unsafe { optional_utf8(reason, reason_len) } {
            Ok(reason) => reason,
            Err(code) => return code as i32,
        };
        match with_client(handle, |core| {
            core.ack_network_plan(generation, result_code == 0, reason)
        }) {
            Ok(Ok(())) => OK,
            Ok(Err(error)) => error.code() as i32,
            Err(error) => registry_error_code(error),
        }
    })
}

/// Submit a bounded, generation-scoped physical path observation.
///
/// On success `out_candidate_id` receives the stable id of the new or idempotently repeated
/// candidate. The feature is compiled only with `experimental-roaming`, and the handle must
/// advertise both path transaction and exact socket-binding platform capabilities.
///
/// # Safety
/// `input` must address `input_len` readable UTF-8 JSON bytes and `out_candidate_id` must be
/// writable. The core copies every accepted value before returning.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_path_update(
    handle: u64,
    input: *const u8,
    input_len: usize,
    out_candidate_id: *mut u64,
) -> i32 {
    ffi_guard(|| {
        if out_candidate_id.is_null()
            || input.is_null()
            || input_len == 0
            || input_len > super::path::MAX_PATH_UPDATE_BYTES
        {
            return ErrorCode::InvalidArgument as i32;
        }
        unsafe { *out_candidate_id = 0 };
        let bytes = unsafe { std::slice::from_raw_parts(input, input_len) };
        let text = match std::str::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => return ErrorCode::InvalidArgument as i32,
        };
        match with_client(handle, |core| core.submit_path_update(text)) {
            Ok(Ok(candidate_id)) => {
                unsafe { *out_candidate_id = candidate_id };
                OK
            }
            Ok(Err(error)) => error.code() as i32,
            Err(error) => registry_error_code(error),
        }
    })
}

/// Acknowledge one `PathCommand` event using all three correlation dimensions.
///
/// `QELI_PATH_COMMAND_ACCEPTED` accepts the command. `QELI_PATH_COMMAND_REJECTED` is a
/// rollback-safe rejection and schedules mandatory ABORT for PREPARE/BIND/COMMIT.
/// `QELI_PATH_COMMAND_PLATFORM_STATE_UNKNOWN` reports an incomplete internal rollback and
/// terminates the generation without issuing a stale ABORT. Rejecting ABORT returns
/// `PlatformRejected` and records a reconnect fallback.
///
/// # Safety
/// A non-empty `reason` must address `reason_len` readable UTF-8 bytes.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_path_command_result(
    handle: u64,
    generation: u64,
    candidate_id: u64,
    request_sequence: u64,
    result_code: i32,
    reason: *const u8,
    reason_len: usize,
) -> i32 {
    ffi_guard(|| {
        let reason = match unsafe { optional_utf8(reason, reason_len) } {
            Ok(reason) => reason,
            Err(code) => return code as i32,
        };
        let outcome = match result_code {
            PATH_COMMAND_ACCEPTED => PathCommandOutcome::Accepted,
            PATH_COMMAND_PLATFORM_STATE_UNKNOWN => PathCommandOutcome::PlatformStateUnknown,
            PATH_COMMAND_REJECTED | -1 => PathCommandOutcome::Rejected,
            _ => return ErrorCode::InvalidArgument as i32,
        };
        match with_client(handle, |core| {
            core.ack_path_command(generation, candidate_id, request_sequence, outcome, reason)
        }) {
            Ok(Ok(())) => OK,
            Ok(Err(error)) => error.code() as i32,
            Err(error) => registry_error_code(error),
        }
    })
}

/// Acknowledge or reject one `SocketProtect` request by its event sequence.
///
/// `result_code == 0` means the platform synchronously excluded the supplied socket fd from
/// VPN routing. The request producer keeps the descriptor open until this call completes.
/// A repeated, unknown or cancelled sequence returns `StaleRequest`.
///
/// # Safety
/// A non-empty `reason` must address `reason_len` readable UTF-8 bytes.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_socket_protect_result(
    handle: u64,
    request_sequence: u64,
    result_code: i32,
    reason: *const u8,
    reason_len: usize,
) -> i32 {
    ffi_guard(|| {
        let reason = match unsafe { optional_utf8(reason, reason_len) } {
            Ok(reason) => reason,
            Err(code) => return code as i32,
        };
        match with_client(handle, |core| {
            core.ack_socket_protect(request_sequence, result_code == 0, reason)
        }) {
            Ok(Ok(())) => OK,
            Ok(Err(error)) => error.code() as i32,
            Err(error) => registry_error_code(error),
        }
    })
}

/// Acknowledge or reject one proven `ServerIdentity` request by its event sequence.
///
/// `result_code == 0` means the platform trust store matched an existing pin or persisted
/// the first-use key. The core emits this request only after the peer proved ownership of
/// the advertised key. A repeated, unknown or cancelled sequence returns `StaleRequest`.
///
/// # Safety
/// A non-empty `reason` must address `reason_len` readable UTF-8 bytes.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_server_identity_result(
    handle: u64,
    request_sequence: u64,
    result_code: i32,
    reason: *const u8,
    reason_len: usize,
) -> i32 {
    ffi_guard(|| {
        let reason = match unsafe { optional_utf8(reason, reason_len) } {
            Ok(reason) => reason,
            Err(code) => return code as i32,
        };
        match with_client(handle, |core| {
            core.ack_server_identity(request_sequence, result_code == 0, reason)
        }) {
            Ok(Ok(())) => OK,
            Ok(Err(error)) => error.code() as i32,
            Err(error) => registry_error_code(error),
        }
    })
}

/// Pop one event, copying its optional payload to caller-owned memory.
///
/// Returns `1` when the queue is empty. If the payload buffer is too small, returns
/// `BufferTooSmall`, writes the required byte count, and leaves the event queued.
/// Network plans and platform requests use UTF-8 JSON; errors use plain UTF-8; state events
/// have no payload. Platform requests are correlated by `sequence`, not plan generation.
///
/// # Safety
/// Before every call, `out_event->struct_size` must contain the caller's allocated struct
/// size. The output pointer must provide at least the ABI 1.0 prefix. A non-empty payload
/// buffer must address `payload_capacity` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_poll_event(
    handle: u64,
    out_event: *mut QeliClientEvent,
    payload: *mut u8,
    payload_capacity: usize,
    out_payload_len: *mut usize,
) -> i32 {
    ffi_guard(|| {
        if out_event.is_null() || out_payload_len.is_null() {
            return ErrorCode::InvalidArgument as i32;
        }
        let caller_event_size = match unsafe { output_size(out_event, EVENT_V1_SIZE) } {
            Ok(size) => size,
            Err(code) => return code as i32,
        };
        unsafe { *out_payload_len = 0 };
        match with_client(handle, |core| {
            let Some(event) = core.peek_event().cloned() else {
                return NO_EVENT;
            };
            let (payload_bytes, payload_format) = match event_payload(&event) {
                Ok(payload) => payload,
                Err(code) => return code as i32,
            };
            unsafe { *out_payload_len = payload_bytes.len() };
            let header = event_header(&event, payload_format, payload_bytes.len());
            unsafe { write_output(out_event, &header, caller_event_size) };
            if payload_bytes.len() > payload_capacity {
                return ErrorCode::BufferTooSmall as i32;
            }
            if !payload_bytes.is_empty() {
                if payload.is_null() {
                    return ErrorCode::InvalidArgument as i32;
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        payload_bytes.as_ptr(),
                        payload,
                        payload_bytes.len(),
                    )
                };
            }
            let popped = core.poll_event();
            debug_assert_eq!(
                popped.as_ref().map(|item| item.sequence),
                Some(event.sequence)
            );
            OK
        }) {
            Ok(code) => code,
            Err(error) => registry_error_code(error),
        }
    })
}

/// # Safety
/// `out_state` must be writable.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_state(handle: u64, out_state: *mut u32) -> i32 {
    ffi_guard(|| {
        if out_state.is_null() {
            return ErrorCode::InvalidArgument as i32;
        }
        match with_client(handle, |core| core.state() as u32) {
            Ok(state) => {
                unsafe { *out_state = state };
                OK
            }
            Err(error) => registry_error_code(error),
        }
    })
}

/// # Safety
/// `out_stats` must be writable and its `struct_size` field must contain the caller's
/// allocated struct size. The output must provide at least the ABI 1.0 prefix.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_stats(handle: u64, out_stats: *mut QeliClientStats) -> i32 {
    ffi_guard(|| {
        if out_stats.is_null() {
            return ErrorCode::InvalidArgument as i32;
        }
        let caller_stats_size = match unsafe { output_size(out_stats, STATS_V1_SIZE) } {
            Ok(size) => size,
            Err(code) => return code as i32,
        };
        match with_client(handle, |core| core.stats()) {
            Ok(stats) => {
                let output = ffi_stats(stats);
                unsafe { write_output(out_stats, &output, caller_stats_size) };
                OK
            }
            Err(error) => registry_error_code(error),
        }
    })
}

/// Copy an eventually consistent carrier diagnostic snapshot (JSON schema 1, ABI 1.17).
/// A null/zero output performs a size query. Short buffers receive no partial data, and
/// `out_len` reports the required byte count without a trailing NUL. The snapshot may change
/// between calls; a caller can instead supply the fixed 64 KiB maximum buffer.
/// Neither successful reads nor size queries consume control events or alter the session.
///
/// # Safety
/// `out_len` must be writable. A non-null `output` must address `capacity` writable bytes.
/// Output and length storage must not overlap. Capacity must not exceed 64 KiB.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_carrier_diagnostics(
    handle: u64,
    output: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(|| {
        if out_len.is_null()
            || capacity > MAX_CARRIER_DIAGNOSTICS_BYTES
            || (output.is_null() && capacity != 0)
        {
            return ErrorCode::InvalidArgument as i32;
        }
        unsafe { *out_len = 0 };
        let response = match carrier_diagnostics(handle) {
            Ok(response) => response,
            Err(code) => return code,
        };
        if response.len() > MAX_CARRIER_DIAGNOSTICS_BYTES {
            return ErrorCode::InvalidState as i32;
        }
        unsafe { *out_len = response.len() };
        if capacity < response.len() {
            return ErrorCode::BufferTooSmall as i32;
        }
        if !response.is_empty() {
            unsafe { std::ptr::copy_nonoverlapping(response.as_ptr(), output, response.len()) };
        }
        OK
    })
}

#[no_mangle]
pub extern "C" fn qeli_client_free(handle: u64) -> i32 {
    ffi_guard(|| {
        // Wake a leased blocking runner before invalidating the public handle. The runner's
        // generation-checked Arc keeps memory alive only until it observes cancellation.
        let _ = with_client(handle, |core| {
            core.runtime_cancel
                .store(true, std::sync::atomic::Ordering::Release);
        });
        if CLIENTS.remove(handle) {
            OK
        } else {
            ErrorCode::InvalidHandle as i32
        }
    })
}

/// Run one complete native transport generation. This call blocks until cancellation or
/// disconnect and must therefore be made on a platform IO worker, never the UI thread.
///
/// # Safety
/// `input` must reference `input_len` readable UTF-8 bytes for the duration of this call.
#[cfg(any(
    target_os = "android",
    target_os = "windows",
    target_os = "macos",
    target_os = "ios"
))]
#[no_mangle]
pub unsafe extern "C" fn qeli_client_run(handle: u64, input: *const u8, input_len: usize) -> i32 {
    ffi_guard(|| {
        if input_len > 16 * 1024 || (input_len > 0 && input.is_null()) {
            return ErrorCode::InvalidArgument as i32;
        }
        let text = if input_len == 0 {
            "{}"
        } else {
            let bytes = unsafe { std::slice::from_raw_parts(input, input_len) };
            match std::str::from_utf8(bytes) {
                Ok(text) => text,
                Err(_) => return ErrorCode::InvalidArgument as i32,
            }
        };
        let runtime_input = match serde_json::from_str(text) {
            Ok(input) => input,
            Err(_) => return ErrorCode::InvalidArgument as i32,
        };
        let lease = match CLIENTS.acquire(handle) {
            Ok(lease) => lease,
            Err(error) => return registry_error_code(error),
        };
        match super::runtime::run(lease, runtime_input) {
            Ok(()) => OK,
            Err(_) => ErrorCode::PlatformRejected as i32,
        }
    })
}

#[cfg(not(any(
    target_os = "android",
    target_os = "windows",
    target_os = "macos",
    target_os = "ios"
)))]
#[no_mangle]
/// Unsupported-target ABI stub; shipped Android/Windows/macOS/iOS cores execute the runner.
///
/// # Safety
/// The stub never dereferences `_input`; callers must still use the public header contract so
/// the same call remains valid when native execution is enabled on another target.
pub unsafe extern "C" fn qeli_client_run(
    _handle: u64,
    _input: *const u8,
    _input_len: usize,
) -> i32 {
    ErrorCode::Unsupported as i32
}

/// Push a contiguous batch of platform TUN packets into the native transport.
///
/// `lengths[0..packet_count]` partitions `packets[0..packets_len]`. A bounded pool may
/// accept only a prefix; that count is returned in `out_accepted` and `NO_EVENT` tells the
/// adapter to retry the remaining packets without dropping them.
/// Packets above the session's slot size are consumed and dropped before copying.
///
/// # Safety
/// Every non-empty pointer must address the corresponding readable/writable element count.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_tun_push(
    handle: u64,
    generation: u64,
    packets: *const u8,
    packets_len: usize,
    lengths: *const u32,
    packet_count: usize,
    out_accepted: *mut usize,
) -> i32 {
    ffi_guard(|| {
        if out_accepted.is_null()
            || packet_count == 0
            || packet_count > super::packet_tun::MAX_BATCH_PACKETS
            || lengths.is_null()
            || packets.is_null()
        {
            return ErrorCode::InvalidArgument as i32;
        }
        unsafe { *out_accepted = 0 };
        let packet_bytes = unsafe { std::slice::from_raw_parts(packets, packets_len) };
        let packet_lengths = unsafe { std::slice::from_raw_parts(lengths, packet_count) };
        let bridge = match with_client(handle, |core| core.packet_tun_bridge(generation)) {
            Ok(Ok(bridge)) => bridge,
            Ok(Err(error)) => return error.code() as i32,
            Err(error) => return registry_error_code(error),
        };
        match bridge.push_batch(packet_bytes, packet_lengths) {
            Ok(accepted) => {
                unsafe { *out_accepted = accepted };
                if accepted == packet_count {
                    OK
                } else {
                    NO_EVENT
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                ErrorCode::InvalidArgument as i32
            }
            Err(_) => ErrorCode::InvalidState as i32,
        }
    })
}

/// Pull a contiguous batch of native downlink packets into platform-owned storage.
///
/// The caller supplies at least one packet-sized byte buffer and `length_capacity` slots.
/// On success `out_packet_count` lengths partition the first `out_bytes` output bytes.
/// `NO_EVENT` means the bounded downlink queue is currently empty.
///
/// # Safety
/// Output pointers must be writable for their advertised capacities.
#[no_mangle]
pub unsafe extern "C" fn qeli_client_tun_pull(
    handle: u64,
    generation: u64,
    packets: *mut u8,
    packets_capacity: usize,
    lengths: *mut u32,
    length_capacity: usize,
    out_packet_count: *mut usize,
    out_bytes: *mut usize,
) -> i32 {
    ffi_guard(|| {
        if packets.is_null()
            || packets_capacity < super::packet_tun::MAX_PACKET_BYTES
            || lengths.is_null()
            || length_capacity == 0
            || length_capacity > super::packet_tun::MAX_BATCH_PACKETS
            || out_packet_count.is_null()
            || out_bytes.is_null()
        {
            return ErrorCode::InvalidArgument as i32;
        }
        unsafe {
            *out_packet_count = 0;
            *out_bytes = 0;
        }
        let packet_bytes = unsafe { std::slice::from_raw_parts_mut(packets, packets_capacity) };
        let packet_lengths = unsafe { std::slice::from_raw_parts_mut(lengths, length_capacity) };
        let bridge = match with_client(handle, |core| core.packet_tun_bridge(generation)) {
            Ok(Ok(bridge)) => bridge,
            Ok(Err(error)) => return error.code() as i32,
            Err(error) => return registry_error_code(error),
        };
        match bridge.pull_batch(packet_bytes, packet_lengths) {
            Ok((count, bytes)) => {
                unsafe {
                    *out_packet_count = count;
                    *out_bytes = bytes;
                }
                if count == 0 {
                    NO_EVENT
                } else {
                    OK
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                ErrorCode::InvalidArgument as i32
            }
            Err(_) => ErrorCode::InvalidState as i32,
        }
    })
}

// Cancel an already leased whole-generation runner before burning a panicking
// public handle. Its Arc intentionally survives removal until that worker joins.
fn with_client<R>(
    handle: u64,
    operation: impl FnOnce(&mut ClientCore) -> R,
) -> Result<R, RegistryAccessError> {
    CLIENTS.try_with(handle, |core| {
        match catch_unwind(AssertUnwindSafe(|| operation(core))) {
            Ok(result) => result,
            Err(payload) => {
                core.runtime_cancel
                    .store(true, std::sync::atomic::Ordering::Release);
                std::panic::resume_unwind(payload);
            }
        }
    })
}

fn with_core(
    handle: u64,
    operation: impl FnOnce(&mut ClientCore) -> Result<(), super::CoreError>,
) -> i32 {
    match with_client(handle, operation) {
        Ok(Ok(())) => OK,
        Ok(Err(error)) => error.code() as i32,
        Err(error) => registry_error_code(error),
    }
}

/// Shared JNI/C diagnostic snapshot. Uses the generation-safe registry without adding
/// telemetry to the control-event queue or changing the fixed stats layout.
pub(super) fn carrier_diagnostics(handle: u64) -> Result<Vec<u8>, i32> {
    with_client(handle, |core| core.carrier_diagnostics_json()).map_err(registry_error_code)
}

fn registry_error_code(error: RegistryAccessError) -> i32 {
    match error {
        RegistryAccessError::InvalidHandle => ErrorCode::InvalidHandle as i32,
        RegistryAccessError::Panicked => ErrorCode::Panic as i32,
    }
}

/// Read the first, caller-initialised `struct_size` field without assuming alignment.
/// The caller still owns the usual C responsibility to provide the number of writable bytes
/// it advertises. The stable v1 prefix remains the minimum even when Rust later appends fields.
unsafe fn output_size<T>(output: *mut T, minimum: usize) -> Result<usize, ErrorCode> {
    let size = unsafe { std::ptr::read_unaligned(output.cast::<u32>()) } as usize;
    if size < minimum {
        Err(ErrorCode::InvalidArgument)
    } else {
        Ok(size)
    }
}

/// Copy only the prefix understood by both sides. A future library can append fields while
/// continuing to serve a caller compiled against ABI 1.0 without overrunning its struct.
unsafe fn write_output<T>(output: *mut T, value: &T, caller_size: usize) {
    let bytes = caller_size.min(std::mem::size_of::<T>());
    unsafe {
        std::ptr::copy_nonoverlapping(
            std::ptr::from_ref(value).cast::<u8>(),
            output.cast::<u8>(),
            bytes,
        );
        // `struct_size` is the caller's reusable capacity marker, not the size of the
        // current library's private Rust type. Preserve it across successive polls.
        std::ptr::write_unaligned(output.cast::<u32>(), caller_size as u32);
    };
}

fn event_payload(event: &ClientEvent) -> Result<(Vec<u8>, u32), ErrorCode> {
    match event.kind {
        EventKind::StateChanged => Ok((Vec::new(), PAYLOAD_NONE)),
        EventKind::NetworkPlan => event
            .plan
            .as_ref()
            .ok_or(ErrorCode::Panic)
            .and_then(|plan| {
                serde_json::to_vec(plan)
                    .map(|payload| (payload, PAYLOAD_JSON))
                    .map_err(|_| ErrorCode::Panic)
            }),
        EventKind::Error => event
            .fault
            .as_ref()
            .ok_or(ErrorCode::Panic)
            .and_then(|fault| match &fault.socket {
                Some(socket) => serde_json::to_vec(&serde_json::json!({
                    "message": fault.message,
                    "socket": socket,
                }))
                .map(|payload| (payload, PAYLOAD_JSON))
                .map_err(|_| ErrorCode::Panic),
                None => Ok((fault.message.as_bytes().to_vec(), PAYLOAD_UTF8)),
            }),
        EventKind::SocketProtect => event
            .socket_protect
            .as_ref()
            .ok_or(ErrorCode::Panic)
            .and_then(|request| {
                serde_json::to_vec(request)
                    .map(|payload| (payload, PAYLOAD_JSON))
                    .map_err(|_| ErrorCode::Panic)
            }),
        EventKind::ServerIdentity => event
            .server_identity
            .as_ref()
            .ok_or(ErrorCode::Panic)
            .and_then(|request| {
                serde_json::to_vec(request)
                    .map(|payload| (payload, PAYLOAD_JSON))
                    .map_err(|_| ErrorCode::Panic)
            }),
        EventKind::PathCommand => event
            .path_command
            .as_ref()
            .ok_or(ErrorCode::Panic)
            .and_then(|command| {
                serde_json::to_vec(command)
                    .map(|payload| (payload, PAYLOAD_JSON))
                    .map_err(|_| ErrorCode::Panic)
            }),
        EventKind::PathRefresh => event
            .path_refresh_generation
            .map(|_| (Vec::new(), PAYLOAD_NONE))
            .ok_or(ErrorCode::Panic),
        EventKind::Notice | EventKind::Kick => event
            .management
            .as_ref()
            .ok_or(ErrorCode::Panic)
            .and_then(|management| {
                serde_json::to_vec(management)
                    .map(|payload| (payload, PAYLOAD_JSON))
                    .map_err(|_| ErrorCode::Panic)
            }),
    }
}

fn event_header(event: &ClientEvent, payload_format: u32, payload_len: usize) -> QeliClientEvent {
    QeliClientEvent {
        struct_size: std::mem::size_of::<QeliClientEvent>() as u32,
        abi_version: ABI_VERSION,
        kind: event.kind as u32,
        state: event.state as u32,
        payload_format,
        reserved: 0,
        sequence: event.sequence,
        plan_generation: event
            .plan
            .as_ref()
            .map(|plan| plan.generation)
            .or_else(|| {
                event
                    .path_command
                    .as_ref()
                    .map(|command| command.generation)
            })
            .or(event.path_refresh_generation)
            .unwrap_or(0),
        error_code: event.fault.as_ref().map_or(0, |fault| fault.code as i32),
        payload_len: payload_len.min(u32::MAX as usize) as u32,
    }
}

fn ffi_stats(stats: CoreStats) -> QeliClientStats {
    QeliClientStats {
        struct_size: std::mem::size_of::<QeliClientStats>() as u32,
        abi_version: ABI_VERSION,
        state: stats.state as u32,
        reserved: 0,
        tx_packets: stats.tx_packets,
        tx_bytes: stats.tx_bytes,
        rx_packets: stats.rx_packets,
        rx_bytes: stats.rx_bytes,
        reconnects: stats.reconnects,
        uptime_ms: stats.uptime_ms,
        udp_kernel_drops: stats.udp_kernel_drops,
        udp_internal_drops: stats.udp_internal_drops,
        udp_buffer_grows: stats.udp_buffer_grows,
        udp_recv_buffer_bytes: stats.udp_recv_buffer_bytes,
        roam_attempts: stats.roam_attempts,
        roam_successes: stats.roam_successes,
        roam_failures: stats.roam_failures,
        roam_reconnect_fallbacks: stats.roam_reconnect_fallbacks,
        roam_candidates: stats.roam_candidates,
        last_roam_latency_ms: stats.last_roam_latency_ms,
    }
}

unsafe fn optional_utf8<'a>(ptr: *const u8, len: usize) -> Result<Option<&'a str>, ErrorCode> {
    if len == 0 {
        return Ok(None);
    }
    if ptr.is_null() {
        return Err(ErrorCode::InvalidArgument);
    }
    std::str::from_utf8(unsafe { std::slice::from_raw_parts(ptr, len) })
        .map(Some)
        .map_err(|_| ErrorCode::InvalidArgument)
}

fn ffi_guard(operation: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(operation)).unwrap_or(ErrorCode::Panic as i32)
}

/// Pure editor/policy request, API v1 (ABI 1.16). No session or OS side effects.
/// Input/output are bounded UTF-8 service DTOs; exported profile text is INI.
/// A null/zero output performs a size query and returns BufferTooSmall.
/// # Safety
/// Input must address input_len readable bytes; output must address capacity writable bytes.
/// out_len must be writable. Buffers must not overlap. Caller clears secret-bearing buffers.
#[no_mangle]
pub unsafe extern "C" fn qeli_config_request(
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    capacity: usize,
    out_len: *mut usize,
) -> i32 {
    ffi_guard(|| {
        if out_len.is_null()
            || input.is_null()
            || input_len == 0
            || input_len > crate::config::editor::MAX_REQUEST
            || capacity > crate::config::editor::MAX_RESPONSE
            || (output.is_null() && capacity != 0)
        {
            return ErrorCode::InvalidArgument as i32;
        }
        unsafe {
            *out_len = 0;
        }
        let bytes = unsafe { std::slice::from_raw_parts(input, input_len) };
        let response = zeroize::Zeroizing::new(crate::config::editor::request(bytes));
        unsafe {
            *out_len = response.len();
        }
        if capacity < response.len() {
            return ErrorCode::BufferTooSmall as i32;
        }
        if !response.is_empty() {
            unsafe {
                std::ptr::copy_nonoverlapping(response.as_ptr(), output, response.len());
            }
        }
        OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport_core::{platform_capability, NetworkDns, NetworkPlan, NetworkRoute};
    #[cfg(feature = "experimental-roaming")]
    use crate::transport_core::{NetworkAddress, NetworkAddressFamily, NetworkFamilyMode};

    const CONFIG: &str = "[qeli]\nserver = 127.0.0.1:443\nproto = tcp\nuser = test\npass = secret\nkey = 1111111111111111111111111111111111111111111111111111111111111111\nmode = fake-tls\ngateway = false\n";

    unsafe fn new_handle_with_capabilities(platform_capabilities: u64) -> u64 {
        let mut handle = 0;
        let rc = unsafe {
            qeli_client_new(
                CONFIG.as_ptr(),
                CONFIG.len(),
                platform_capabilities,
                0,
                &mut handle,
            )
        };
        assert_eq!(rc, OK);
        assert_ne!(handle, 0);
        handle
    }

    unsafe fn new_handle() -> u64 {
        unsafe { new_handle_with_capabilities(platform_capability::SYSTEM_PLAN) }
    }

    #[test]
    fn socket_failure_payload_is_opt_in_and_preserves_winsock_stage() {
        for opt_in in [false, true] {
            let handle = unsafe {
                new_handle_with_capabilities(
                    platform_capability::SYSTEM_PLAN
                        | if opt_in {
                            platform_capability::SOCKET_ERROR_DETAILS
                        } else {
                            0
                        },
                )
            };
            with_client(handle, |core| {
                core.publish_runtime_failure(
                    "socket failure (os error 10022)".into(),
                    Some(crate::transport_core::SocketFailure {
                        os_error: 10022,
                        phase: "udp-server-hello",
                        operation: "recv",
                        local: Some("192.0.2.2:15555".parse().unwrap()),
                        remote: Some("192.0.2.1:8449".parse().unwrap()),
                    }),
                );
                let event = loop {
                    let event = core.poll_event().expect("error event");
                    if event.kind == EventKind::Error {
                        break event;
                    }
                };
                let (payload, format) = event_payload(&event).unwrap();
                if opt_in {
                    assert_eq!(format, PAYLOAD_JSON);
                    let details: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                    assert_eq!(details["message"], "socket failure (os error 10022)");
                    assert_eq!(details["socket"]["os_error"], 10022);
                    assert_eq!(details["socket"]["phase"], "udp-server-hello");
                    assert_eq!(details["socket"]["operation"], "recv");
                    assert_eq!(details["socket"]["remote"], "192.0.2.1:8449");
                } else {
                    assert_eq!(format, PAYLOAD_UTF8);
                    assert_eq!(payload, b"socket failure (os error 10022)");
                }
            })
            .unwrap();
            assert_eq!(qeli_client_free(handle), OK);
        }
    }

    #[cfg(all(windows, feature = "transport-core-ffi"))]
    #[test]
    fn socket_failure_preserves_raw_winsock_codes_after_context() {
        for code in [10022, 10051, 10065] {
            let error = crate::transport_core::SocketFailure::wrap(
                std::io::Error::from_raw_os_error(code),
                "udp-server-hello",
                "recv",
                None,
                Some("192.0.2.1:8449".parse().unwrap()),
            )
            .context("carrier attempt failed");
            let socket = error
                .downcast_ref::<crate::transport_core::SocketFailure>()
                .unwrap();
            assert_eq!(socket.os_error, code);
            assert_eq!(socket.operation, "recv");
            assert_eq!(socket.remote.unwrap().port(), 8449);
            assert!(format!("{error:#}").contains(&code.to_string()));
        }
    }

    #[test]
    fn abi_reports_version_and_capabilities() {
        assert_eq!(qeli_client_abi_version(), ABI_VERSION);
        assert_eq!(qeli_client_core_capabilities(), core_capability::ALL);
        #[cfg(feature = "experimental-roaming")]
        assert_ne!(
            qeli_client_core_capabilities() & core_capability::PATH_TRANSACTIONS,
            0
        );
        #[cfg(not(feature = "experimental-roaming"))]
        assert_eq!(
            qeli_client_core_capabilities() & core_capability::PATH_TRANSACTIONS,
            0
        );
        #[cfg(not(feature = "experimental-roaming"))]
        {
            let handle = unsafe {
                new_handle_with_capabilities(
                    platform_capability::SYSTEM_PLAN | platform_capability::ROAMING_PATH,
                )
            };
            let mut candidate_id = 0;
            let input = b"{}";
            assert_eq!(
                unsafe {
                    qeli_client_path_update(handle, input.as_ptr(), input.len(), &mut candidate_id)
                },
                ErrorCode::Unsupported as i32
            );
            assert_eq!(qeli_client_free(handle), OK);
        }
        assert_eq!(std::mem::size_of::<QeliClientEvent>(), 48);
        assert_eq!(std::mem::size_of::<QeliClientStats>(), 144);
        assert_eq!(std::mem::size_of::<QeliClientEvent>(), EVENT_V1_SIZE);
        assert_eq!(std::mem::size_of::<QeliClientStats>(), STATS_V3_SIZE);

        let header = include_str!("../../include/qeli_transport_core.h");
        assert!(header.contains("QELI_CLIENT_ABI_VERSION UINT32_C(0x00010011)"));
        assert!(header.contains("QELI_CLIENT_ABI_IS_COMPATIBLE"));
        assert!(header.contains("QELI_CLIENT_PLATFORM_REJECTED = -10"));
        assert!(header.contains("QELI_CLIENT_EVENT_V1_SIZE UINT32_C(48)"));
        assert!(header.contains("QELI_CLIENT_STATS_V1_SIZE UINT32_C(64)"));
        assert!(header.contains("QELI_CLIENT_STATS_V2_SIZE UINT32_C(96)"));
        assert!(header.contains("QELI_CLIENT_STATS_V3_SIZE UINT32_C(144)"));
        assert!(header.contains("QELI_CLIENT_PATH_COMMAND = 6"));
        assert!(header.contains("QELI_CLIENT_PATH_REFRESH = 7"));
        assert!(header.contains("QELI_PATH_COMMAND_REJECTED = 1"));
        assert!(header.contains("QELI_PATH_COMMAND_PLATFORM_STATE_UNKNOWN = 2"));
        assert!(header.contains("QELI_CORE_PATH_TRANSACTIONS"));
        assert!(header.contains("QELI_PLATFORM_PATH_SOCKET_BINDING"));
        assert!(header.contains("QELI_CORE_PATH_REFRESH_EVENTS"));
        assert!(header.contains("QELI_PLATFORM_PATH_REFRESH"));
        assert!(header.contains("qeli_client_path_update"));
        assert!(header.contains("qeli_client_path_command_result"));
        assert!(header.contains("qeli_client_network_plan_result"));
        assert!(header.contains("qeli_client_set_tun_fd"));
        assert!(header.contains("qeli_client_set_wintun_adapter"));
        assert!(header.contains("QELI_PLATFORM_TUN_WINTUN"));
        assert!(header.contains("QELI_CORE_WINTUN_IO"));
        assert!(header.contains("QELI_CORE_SOCKET_PROTECT_ACK"));
        assert!(header.contains("QELI_CLIENT_SOCKET_PROTECT = 4"));
        assert!(header.contains("QELI_CLIENT_STALE_REQUEST = -11"));
        assert!(header.contains("qeli_client_socket_protect_result"));
        assert!(header.contains("QELI_CORE_DEVICE_ID_INPUT"));
        assert!(header.contains("qeli_client_set_device_id"));
        assert!(header.contains("QELI_CLIENT_SERVER_IDENTITY = 5"));
        assert!(header.contains("QELI_CORE_SERVER_IDENTITY_ACK"));
        assert!(header.contains("QELI_CORE_HANDSHAKE_NETWORK_INPUT"));
        assert!(header.contains("qeli_client_publish_handshake_network"));
        assert!(header.contains("qeli_client_server_identity_result"));
        assert!(header.contains("QELI_CORE_TUN_PACKET_IO"));
        assert!(header.contains("QELI_PLATFORM_TUN_PACKET_BATCH"));
        assert!(header.contains("qeli_client_tun_push"));
        assert!(header.contains("qeli_client_tun_pull"));
        assert!(header.contains("QELI_CORE_UDP_DIAGNOSTIC"));
        assert!(header.contains("qeli_client_udp_probe"));
        assert!(header.contains("QELI_CORE_CARRIER_DIAGNOSTICS = UINT64_C(1) << 16"));
        assert!(header.contains("QELI_CLIENT_MAX_CARRIER_DIAGNOSTICS_BYTES UINT32_C(65536)"));
        assert!(header.contains("qeli_client_carrier_diagnostics"));
        assert_ne!(
            qeli_client_core_capabilities() & core_capability::CARRIER_DIAGNOSTICS,
            0
        );
    }

    #[test]
    fn carrier_diagnostics_abi_queries_and_copies_without_consuming_events() {
        let handle = unsafe { new_handle() };
        assert_eq!(qeli_client_start(handle), OK);
        let events = |core: &mut ClientCore| {
            core.events
                .iter()
                .map(|event| {
                    (
                        event.sequence,
                        event.kind as u32,
                        event_payload(event).unwrap().0,
                    )
                })
                .collect::<Vec<_>>()
        };
        let before = with_client(handle, events).unwrap();
        assert!(!before.is_empty());
        let mut required = usize::MAX;
        assert_eq!(
            unsafe {
                qeli_client_carrier_diagnostics(handle, std::ptr::null_mut(), 0, &mut required)
            },
            ErrorCode::BufferTooSmall as i32
        );
        assert!((1..=MAX_CARRIER_DIAGNOSTICS_BYTES).contains(&required));
        let mut output = vec![0xa5; required + 1];
        let mut actual = 0;
        assert_eq!(
            unsafe {
                qeli_client_carrier_diagnostics(
                    handle,
                    output.as_mut_ptr(),
                    required - 1,
                    &mut actual,
                )
            },
            ErrorCode::BufferTooSmall as i32
        );
        assert_eq!(actual, required);
        assert!(output.iter().all(|byte| *byte == 0xa5));
        assert_eq!(
            unsafe { qeli_client_carrier_diagnostics(handle, output.as_mut_ptr(), 0, &mut actual) },
            ErrorCode::BufferTooSmall as i32
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));
        assert_eq!(
            unsafe {
                qeli_client_carrier_diagnostics(handle, output.as_mut_ptr(), required, &mut actual)
            },
            OK
        );
        assert_eq!(actual, required);
        assert_eq!(
            output[required], 0xa5,
            "snapshot must not append a terminator"
        );
        let json: serde_json::Value = serde_json::from_slice(&output[..actual]).unwrap();
        assert_eq!(json["schema"], 1);
        assert_eq!(json["supported"], true);
        assert_eq!(json["runtime_available"], false);
        assert_eq!(json["scope"], "tcp_uplink");
        assert_eq!(json["completion"], "local_write_flush_not_peer_ack");
        assert_eq!(json["carriers"], serde_json::json!([]));
        assert!(json.get("server").is_none());
        assert!(json.get("password").is_none());
        assert_eq!(with_client(handle, events).unwrap(), before);
        assert_eq!(qeli_client_free(handle), OK);
    }

    #[test]
    fn carrier_diagnostics_abi_rejects_invalid_outputs_before_touching_storage() {
        let handle = unsafe { new_handle() };
        let mut length = 73;
        let mut output = vec![0x5a; MAX_CARRIER_DIAGNOSTICS_BYTES + 1];
        assert_eq!(
            unsafe {
                qeli_client_carrier_diagnostics(handle, std::ptr::null_mut(), 1, &mut length)
            },
            ErrorCode::InvalidArgument as i32
        );
        assert_eq!(length, 73);
        assert_eq!(
            unsafe {
                qeli_client_carrier_diagnostics(
                    handle,
                    output.as_mut_ptr(),
                    1,
                    std::ptr::null_mut(),
                )
            },
            ErrorCode::InvalidArgument as i32
        );
        assert_eq!(
            unsafe {
                qeli_client_carrier_diagnostics(
                    handle,
                    output.as_mut_ptr(),
                    output.len(),
                    &mut length,
                )
            },
            ErrorCode::InvalidArgument as i32
        );
        assert_eq!(length, 73);
        assert!(output.iter().all(|byte| *byte == 0x5a));
        assert_eq!(qeli_client_free(handle), OK);
    }

    #[test]
    fn carrier_diagnostics_abi_rejects_unknown_and_freed_handles() {
        let freed = unsafe { new_handle() };
        assert_eq!(qeli_client_free(freed), OK);
        let replacement = unsafe { new_handle() };
        assert_ne!(replacement, freed);
        for handle in [0, u64::MAX, freed] {
            let mut length = 73;
            let mut output = [0x5a; 16];
            assert_eq!(
                unsafe {
                    qeli_client_carrier_diagnostics(
                        handle,
                        output.as_mut_ptr(),
                        output.len(),
                        &mut length,
                    )
                },
                ErrorCode::InvalidHandle as i32
            );
            assert_eq!(length, 0);
            assert_eq!(output, [0x5a; 16]);
        }
        assert_eq!(qeli_client_free(replacement), OK);
    }

    #[test]
    fn carrier_diagnostics_abi_enforces_snapshot_limit_without_partial_output() {
        let handle = unsafe { new_handle() };
        let mut snapshot = b"{}".to_vec();
        snapshot.resize(MAX_CARRIER_DIAGNOSTICS_BYTES, b' ');
        with_client(handle, |core| {
            core.last_carrier_diagnostics = Some(snapshot.clone())
        })
        .unwrap();
        let mut output = vec![0xa5; MAX_CARRIER_DIAGNOSTICS_BYTES + 1];
        let mut length = 73;
        assert_eq!(
            unsafe {
                qeli_client_carrier_diagnostics(
                    handle,
                    output.as_mut_ptr(),
                    MAX_CARRIER_DIAGNOSTICS_BYTES,
                    &mut length,
                )
            },
            OK
        );
        assert_eq!(length, MAX_CARRIER_DIAGNOSTICS_BYTES);
        assert_eq!(&output[..length], snapshot.as_slice());
        assert_eq!(output[length], 0xa5);
        with_client(handle, |core| {
            core.last_carrier_diagnostics.as_mut().unwrap().push(b' ');
        })
        .unwrap();
        output.fill(0xa5);
        assert_eq!(
            unsafe {
                qeli_client_carrier_diagnostics(
                    handle,
                    output.as_mut_ptr(),
                    MAX_CARRIER_DIAGNOSTICS_BYTES,
                    &mut length,
                )
            },
            ErrorCode::InvalidState as i32
        );
        assert_eq!(length, 0);
        assert!(output.iter().all(|byte| *byte == 0xa5));
        assert_eq!(qeli_client_free(handle), OK);
    }

    #[test]
    fn carrier_diagnostics_abi_cannot_reuse_a_handle_invalidated_by_registry_panic() {
        let handle = unsafe { new_handle() };
        let leased = CLIENTS.acquire(handle).unwrap();
        let cancelled = leased.lock().unwrap().runtime_cancel.clone();
        let result = ffi_guard(|| {
            match with_client(handle, |_| -> Vec<u8> {
                panic!("intentional diagnostic operation panic")
            }) {
                Ok(_) => OK,
                Err(error) => registry_error_code(error),
            }
        });
        assert_eq!(result, ErrorCode::Panic as i32);
        assert!(cancelled.load(std::sync::atomic::Ordering::Acquire));
        let mut length = 73;
        assert_eq!(
            unsafe {
                qeli_client_carrier_diagnostics(handle, std::ptr::null_mut(), 0, &mut length)
            },
            ErrorCode::InvalidHandle as i32
        );
        assert_eq!(length, 0);
    }

    #[cfg(feature = "experimental-roaming")]
    #[test]
    fn path_refresh_event_reuses_the_frozen_header_without_a_payload() {
        let event = ClientEvent {
            sequence: 73,
            kind: EventKind::PathRefresh,
            state: super::super::ClientState::Running,
            plan: None,
            socket_protect: None,
            server_identity: None,
            path_command: None,
            path_refresh_generation: Some(19),
            management: None,
            fault: None,
        };
        let (payload, format) = event_payload(&event).unwrap();
        let header = event_header(&event, format, payload.len());

        assert!(payload.is_empty());
        assert_eq!(header.struct_size, EVENT_V1_SIZE as u32);
        assert_eq!(header.abi_version, ABI_VERSION);
        assert_eq!(header.kind, EventKind::PathRefresh as u32);
        assert_eq!(header.payload_format, PAYLOAD_NONE);
        assert_eq!(header.sequence, 73);
        assert_eq!(header.plan_generation, 19);
        assert_eq!(header.payload_len, 0);
    }
    #[test]
    fn udp_probe_abi_rejects_wrong_protocol_and_invalid_outputs() {
        let mut latency = 99;
        assert_eq!(
            unsafe { qeli_client_udp_probe(CONFIG.as_ptr(), CONFIG.len(), 1_000, &mut latency) },
            ErrorCode::InvalidConfig as i32
        );
        assert_eq!(latency, 0);
        assert_eq!(
            unsafe { qeli_client_udp_probe(CONFIG.as_ptr(), CONFIG.len(), 99, &mut latency) },
            ErrorCode::InvalidArgument as i32
        );
        assert_eq!(
            unsafe {
                qeli_client_udp_probe(CONFIG.as_ptr(), CONFIG.len(), 1_000, std::ptr::null_mut())
            },
            ErrorCode::InvalidArgument as i32
        );
    }

    #[test]
    fn udp_probe_abi_uses_the_shared_first_flight() {
        let server = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let port = server.local_addr().unwrap().port();
        let reply = std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let (received, peer) = server.recv_from(&mut buffer).unwrap();
            assert!(received > crate::protocol::udp_frag::FRAG_HDR_LEN);
            server.send_to(b"server hello", peer).unwrap();
            // Keep the bound port alive while the probe finishes sending the rest of its
            // fragmented ClientHello. Dropping it immediately can race a connected UDP
            // socket with ICMP Port Unreachable and hide the already queued reply.
            std::thread::sleep(Duration::from_millis(100));
        });
        let config = CONFIG
            .replace("127.0.0.1:443", &format!("127.0.0.1:{port}"))
            .replace("proto = tcp", "proto = udp");
        let mut latency = u64::MAX;
        assert_eq!(
            unsafe { qeli_client_udp_probe(config.as_ptr(), config.len(), 1_000, &mut latency) },
            OK
        );
        assert!(latency < 2_000);
        reply.join().unwrap();
    }

    #[tokio::test]
    async fn packet_batch_abi_moves_packets_and_rejects_null_storage() {
        let mut handle = 0;
        assert_eq!(
            unsafe {
                qeli_client_new(
                    CONFIG.as_ptr(),
                    CONFIG.len(),
                    platform_capability::SYSTEM_PLAN | platform_capability::TUN_PACKET_BATCH,
                    0,
                    &mut handle,
                )
            },
            OK
        );
        assert_eq!(qeli_client_start(handle), OK);
        CLIENTS
            .with(handle, |core| {
                core.publish_network_plan(NetworkPlan {
                    generation: 7,
                    family_mode: crate::transport_core::NetworkFamilyMode::Ipv4,
                    addresses: vec![crate::transport_core::NetworkAddress {
                        family: crate::transport_core::NetworkAddressFamily::Ipv4,
                        address: "10.0.0.2".into(),
                        prefix_len: 24,
                        on_link_prefix_len: 24,
                        gateway: Some("10.0.0.1".into()),
                    }],
                    tunnel_address: "10.0.0.2".into(),
                    prefix_len: 24,
                    mtu: 1400,
                    tunnel_gateway: "10.0.0.1".into(),
                    carrier_address: Some("127.0.0.1".into()),
                    routes: Vec::new(),
                    pushed_routes: Vec::new(),
                    dns_servers: Vec::new(),
                    full_tunnel: false,
                    kill_switch: false,
                    allow_ipv4_leak: false,
                    allow_ipv6_leak: false,
                    max_streams: 1,
                    adaptive: false,
                    data_plane: Default::default(),
                    connection_log: Vec::new(),
                })
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            unsafe { qeli_client_network_plan_result(handle, 7, 0, std::ptr::null(), 0) },
            OK
        );
        let mut pump = CLIENTS
            .with(handle, |core| core.take_packet_tun_pump(7))
            .unwrap()
            .unwrap();

        let lengths = [2u32, 3];
        let mut accepted = 0usize;
        assert_eq!(
            unsafe {
                qeli_client_tun_push(
                    handle,
                    7,
                    b"abcde".as_ptr(),
                    5,
                    lengths.as_ptr(),
                    lengths.len(),
                    &mut accepted,
                )
            },
            OK
        );
        assert_eq!(accepted, 2);
        assert_eq!(&*pump.recv_from_tun().await.unwrap(), b"ab");
        assert_eq!(&*pump.recv_from_tun().await.unwrap(), b"cde");

        let mut batch = vec![0; 8192];
        batch.extend_from_slice(b"ok");
        let lengths = [8192, 2];
        assert_eq!(
            unsafe {
                qeli_client_tun_push(
                    handle,
                    7,
                    batch.as_ptr(),
                    batch.len(),
                    lengths.as_ptr(),
                    lengths.len(),
                    &mut accepted,
                )
            },
            OK
        );
        assert_eq!(accepted, 2);
        assert_eq!(&*pump.recv_from_tun().await.unwrap(), b"ok");

        let writer = pump.sender_to_tun();
        let mut packet = writer.acquire().await.unwrap();
        packet.as_vec_mut().extend_from_slice(b"downlink");
        writer.try_send(packet).unwrap();
        let mut bytes = vec![0u8; super::super::packet_tun::MAX_PACKET_BYTES];
        let mut output_lengths = [0u32; 4];
        let mut count = 0usize;
        let mut used = 0usize;
        assert_eq!(
            unsafe {
                qeli_client_tun_pull(
                    handle,
                    7,
                    bytes.as_mut_ptr(),
                    bytes.len(),
                    output_lengths.as_mut_ptr(),
                    output_lengths.len(),
                    &mut count,
                    &mut used,
                )
            },
            OK
        );
        assert_eq!((count, used, output_lengths[0]), (1, 8, 8));
        assert_eq!(&bytes[..used], b"downlink");

        assert_eq!(
            unsafe {
                qeli_client_tun_push(
                    handle,
                    7,
                    std::ptr::null(),
                    0,
                    lengths.as_ptr(),
                    1,
                    &mut accepted,
                )
            },
            ErrorCode::InvalidArgument as i32
        );
        pump.shutdown().await;
        assert_eq!(qeli_client_free(handle), OK);
    }

    #[test]
    fn device_id_abi_requires_a_nonzero_fixed_size_value_before_start() {
        let handle = unsafe { new_handle() };
        let mut device_id = [7u8; crate::protocol::DEVICE_ID_LEN];
        assert_eq!(
            unsafe { qeli_client_set_device_id(handle, device_id.as_ptr(), device_id.len()) },
            OK
        );
        assert_eq!(
            CLIENTS
                .with(handle, |core| *core.device_id().unwrap())
                .unwrap(),
            device_id
        );
        assert_eq!(
            unsafe { qeli_client_set_device_id(handle, std::ptr::null(), device_id.len()) },
            ErrorCode::InvalidArgument as i32
        );
        assert_eq!(
            unsafe { qeli_client_set_device_id(handle, device_id.as_ptr(), device_id.len() - 1) },
            ErrorCode::InvalidArgument as i32
        );
        device_id.fill(0);
        assert_eq!(
            unsafe { qeli_client_set_device_id(handle, device_id.as_ptr(), device_id.len()) },
            ErrorCode::InvalidArgument as i32
        );
        assert_eq!(qeli_client_start(handle), OK);
        assert_eq!(
            unsafe { qeli_client_set_device_id(handle, device_id.as_ptr(), device_id.len()) },
            ErrorCode::InvalidState as i32
        );
        assert_eq!(qeli_client_free(handle), OK);
    }

    #[test]
    fn invalid_config_returns_code_and_no_handle() {
        let config = b"not an ini";
        let mut handle = 99;
        let rc = unsafe { qeli_client_new(config.as_ptr(), config.len(), 0, 0, &mut handle) };
        assert_eq!(rc, ErrorCode::InvalidConfig as i32);
        assert_eq!(handle, 0);
    }

    #[test]
    fn handshake_network_input_returns_the_emitted_generation() {
        let handle = unsafe { new_handle() };
        assert_eq!(qeli_client_start(handle), OK);
        let auth = serde_json::json!({
            "client_ip": "10.8.0.2",
            "server_ip": "10.8.0.1",
            "prefix": 24,
            "mtu": 1400,
            "dns": "10.8.0.1",
            "dns_port": 53,
            "routes": []
        });
        let input = serde_json::json!({
            "auth_ok": format!("OK:{auth}"),
            "effective_mtu": 1400,
            "fallback_dns_servers": ["1.1.1.1", "8.8.8.8"]
        })
        .to_string();
        let mut generation = 0;
        assert_eq!(
            unsafe {
                qeli_client_publish_handshake_network(
                    handle,
                    input.as_ptr(),
                    input.len(),
                    &mut generation,
                )
            },
            OK
        );
        assert_eq!(generation, 1);
        let plan = CLIENTS
            .with(handle, |core| {
                while let Some(event) = core.poll_event() {
                    if event.kind == EventKind::NetworkPlan {
                        return event.plan;
                    }
                }
                None
            })
            .unwrap()
            .unwrap();
        assert_eq!(plan.generation, generation);
        assert_eq!(plan.tunnel_address, "10.8.0.2");
        assert!(
            plan.connection_log
                .iter()
                .any(|line| line.contains("server push: mtu 1400 ACCEPTED")),
            "FFI NetworkPlan must carry the shared MTU decision journal"
        );
        assert!(
            plan.connection_log
                .iter()
                .any(|line| line.contains("DNS 10.8.0.1:53 ACCEPTED")),
            "FFI NetworkPlan must carry the shared DNS decision journal"
        );
        assert_eq!(
            unsafe {
                qeli_client_publish_handshake_network(
                    handle,
                    input.as_ptr(),
                    input.len(),
                    std::ptr::null_mut(),
                )
            },
            ErrorCode::InvalidArgument as i32
        );
        assert_eq!(qeli_client_free(handle), OK);
    }

    #[test]
    fn event_buffer_probe_does_not_consume_network_plan() {
        let handle = unsafe {
            new_handle_with_capabilities(
                platform_capability::SYSTEM_PLAN
                    | platform_capability::IPV6_ROUTES
                    | platform_capability::IPV6_KILL_SWITCH,
            )
        };
        assert_eq!(qeli_client_start(handle), OK);
        CLIENTS.with(handle, |core| {
            core.poll_event();
            core.poll_event();
            core.publish_network_plan(NetworkPlan {
                generation: 1,
                family_mode: crate::transport_core::NetworkFamilyMode::Ipv4,
                addresses: vec![crate::transport_core::NetworkAddress {
                    family: crate::transport_core::NetworkAddressFamily::Ipv4,
                    address: "10.0.0.2".into(),
                    prefix_len: 24,
                    on_link_prefix_len: 24,
                    gateway: Some("10.0.0.1".into()),
                }],
                tunnel_address: "10.0.0.2".into(),
                prefix_len: 24,
                mtu: 1400,
                tunnel_gateway: "10.0.0.1".into(),
                carrier_address: None,
                routes: vec![NetworkRoute {
                    cidr: "0.0.0.0/0".into(),
                    gateway: "10.0.0.1".into(),
                    metric: 100,
                }],
                pushed_routes: Vec::new(),
                dns_servers: vec![NetworkDns {
                    address: "1.1.1.1".into(),
                    port: 53,
                }],
                full_tunnel: true,
                kill_switch: true,
                allow_ipv4_leak: false,
                allow_ipv6_leak: false,
                max_streams: 1,
                adaptive: false,
                data_plane: Default::default(),
                connection_log: Vec::new(),
            })
            .unwrap();
            core.poll_event();
        });

        let mut event = QeliClientEvent::default();
        let mut required = 0;
        let rc = unsafe {
            qeli_client_poll_event(handle, &mut event, std::ptr::null_mut(), 0, &mut required)
        };
        assert_eq!(rc, ErrorCode::BufferTooSmall as i32);
        assert!(required > 0);
        assert_eq!(event.kind, EventKind::NetworkPlan as u32);

        let mut payload = vec![0; required];
        let rc = unsafe {
            qeli_client_poll_event(
                handle,
                &mut event,
                payload.as_mut_ptr(),
                payload.len(),
                &mut required,
            )
        };
        assert_eq!(rc, OK);
        assert_eq!(event.payload_format, PAYLOAD_JSON);
        let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(json["generation"], 1);
        assert_eq!(json["routes"][0]["gateway"], "10.0.0.1");
        assert_eq!(json["dns_servers"][0]["port"], 53);
        assert_eq!(qeli_client_free(handle), OK);
    }

    #[cfg(unix)]
    #[test]
    fn socket_protect_event_round_trips_through_the_frozen_abi() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        let mut handle = 0;
        let rc = unsafe {
            qeli_client_new(
                CONFIG.as_ptr(),
                CONFIG.len(),
                platform_capability::SYSTEM_PLAN | platform_capability::SOCKET_PROTECT,
                0,
                &mut handle,
            )
        };
        assert_eq!(rc, OK);
        assert_eq!(qeli_client_start(handle), OK);
        let (socket, _peer) = UnixStream::pair().unwrap();
        let fd = socket.as_raw_fd();
        let (sequence, mut result) = CLIENTS
            .with(handle, |core| {
                core.poll_event();
                core.poll_event();
                core.request_socket_protect(fd).unwrap()
            })
            .unwrap();

        let mut event = QeliClientEvent::default();
        let mut required = 0;
        assert_eq!(
            unsafe {
                qeli_client_poll_event(handle, &mut event, std::ptr::null_mut(), 0, &mut required)
            },
            ErrorCode::BufferTooSmall as i32
        );
        assert_eq!(event.kind, EventKind::SocketProtect as u32);
        assert_eq!(event.sequence, sequence);
        assert_eq!(event.plan_generation, 0);
        assert_eq!(event.payload_format, PAYLOAD_JSON);

        let mut payload = vec![0; required];
        assert_eq!(
            unsafe {
                qeli_client_poll_event(
                    handle,
                    &mut event,
                    payload.as_mut_ptr(),
                    payload.len(),
                    &mut required,
                )
            },
            OK
        );
        let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(json["fd"], fd);

        assert_eq!(
            unsafe { qeli_client_socket_protect_result(handle, sequence, 0, std::ptr::null(), 0,) },
            OK
        );
        assert_eq!(result.try_recv().unwrap(), Ok(()));
        assert_eq!(
            unsafe { qeli_client_socket_protect_result(handle, sequence, 0, std::ptr::null(), 0,) },
            ErrorCode::StaleRequest as i32
        );
        assert_eq!(qeli_client_free(handle), OK);
    }

    #[test]
    fn server_identity_event_round_trips_through_the_frozen_abi() {
        let mut handle = 0;
        let rc = unsafe {
            qeli_client_new(
                CONFIG.as_ptr(),
                CONFIG.len(),
                platform_capability::SYSTEM_PLAN | platform_capability::SERVER_IDENTITY,
                0,
                &mut handle,
            )
        };
        assert_eq!(rc, OK);
        assert_eq!(qeli_client_start(handle), OK);
        let (sequence, mut result) = CLIENTS
            .with(handle, |core| {
                core.poll_event();
                core.poll_event();
                core.request_server_identity([0xabu8; 32]).unwrap()
            })
            .unwrap();

        let mut event = QeliClientEvent::default();
        let mut required = 0;
        assert_eq!(
            unsafe {
                qeli_client_poll_event(handle, &mut event, std::ptr::null_mut(), 0, &mut required)
            },
            ErrorCode::BufferTooSmall as i32
        );
        assert_eq!(event.kind, EventKind::ServerIdentity as u32);
        assert_eq!(event.sequence, sequence);
        assert_eq!(event.plan_generation, 0);

        let mut payload = vec![0; required];
        assert_eq!(
            unsafe {
                qeli_client_poll_event(
                    handle,
                    &mut event,
                    payload.as_mut_ptr(),
                    payload.len(),
                    &mut required,
                )
            },
            OK
        );
        let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(json["server_id"], "tcp://127.0.0.1:443");
        assert_eq!(json["public_key"], "ab".repeat(32));
        assert_eq!(
            unsafe { qeli_client_server_identity_result(handle, sequence, 0, std::ptr::null(), 0) },
            OK
        );
        assert_eq!(result.try_recv().unwrap(), Ok(()));
        assert_eq!(
            unsafe { qeli_client_server_identity_result(handle, sequence, 0, std::ptr::null(), 0) },
            ErrorCode::StaleRequest as i32
        );
        assert_eq!(qeli_client_free(handle), OK);
    }

    #[cfg(feature = "experimental-roaming")]
    #[test]
    fn path_transaction_roundtrips_through_the_versioned_c_abi() {
        fn poll_json(handle: u64) -> (QeliClientEvent, serde_json::Value) {
            let mut event = QeliClientEvent::default();
            let mut required = 0usize;
            assert_eq!(
                unsafe {
                    qeli_client_poll_event(
                        handle,
                        &mut event,
                        std::ptr::null_mut(),
                        0,
                        &mut required,
                    )
                },
                ErrorCode::BufferTooSmall as i32
            );
            let mut payload = vec![0u8; required];
            assert_eq!(
                unsafe {
                    qeli_client_poll_event(
                        handle,
                        &mut event,
                        payload.as_mut_ptr(),
                        payload.len(),
                        &mut required,
                    )
                },
                OK
            );
            (event, serde_json::from_slice(&payload).unwrap())
        }

        let capabilities = platform_capability::SYSTEM_PLAN
            | platform_capability::IPV6_ROUTES
            | platform_capability::IPV6_KILL_SWITCH
            | platform_capability::ROAMING_PATH;
        let handle = unsafe { new_handle_with_capabilities(capabilities) };
        CLIENTS
            .try_with(handle, |core| {
                core.poll_event();
                core.start()?;
                core.poll_event();
                core.publish_network_plan(NetworkPlan {
                    generation: 7,
                    family_mode: NetworkFamilyMode::Ipv4,
                    addresses: vec![NetworkAddress {
                        family: NetworkAddressFamily::Ipv4,
                        address: "10.9.0.2".into(),
                        prefix_len: 24,
                        on_link_prefix_len: 24,
                        gateway: Some("10.9.0.1".into()),
                    }],
                    tunnel_address: "10.9.0.2".into(),
                    prefix_len: 24,
                    mtu: 1400,
                    tunnel_gateway: "10.9.0.1".into(),
                    carrier_address: Some("198.51.100.7".into()),
                    routes: vec![NetworkRoute {
                        cidr: "0.0.0.0/0".into(),
                        gateway: "10.9.0.1".into(),
                        metric: 100,
                    }],
                    pushed_routes: Vec::new(),
                    dns_servers: vec![NetworkDns {
                        address: "1.1.1.1".into(),
                        port: 53,
                    }],
                    full_tunnel: true,
                    kill_switch: true,
                    allow_ipv4_leak: false,
                    allow_ipv6_leak: false,
                    max_streams: 1,
                    adaptive: false,
                    data_plane: Default::default(),
                    connection_log: Vec::new(),
                })?;
                core.poll_event();
                core.poll_event();
                core.ack_network_plan(7, true, None)?;
                core.poll_event();
                Ok::<_, crate::transport_core::CoreError>(())
            })
            .unwrap()
            .unwrap();

        let update = serde_json::json!({
            "generation": 7,
            "update_id": 1,
            "platform_path_id": "wifi-primary",
            "reason": "wake",
            "network_token": "android-network-42",
            "local_addresses": ["192.0.2.8"],
            "resolved_addresses": [{"address": "198.51.100.7", "ttl_secs": 30}],
            "flags": {"wake": true}
        })
        .to_string();
        let mut candidate_id = 0u64;
        assert_eq!(
            unsafe {
                qeli_client_path_update(handle, update.as_ptr(), update.len(), &mut candidate_id)
            },
            OK
        );
        assert_ne!(candidate_id, 0);

        let (prepare, prepare_json) = poll_json(handle);
        assert_eq!(prepare.kind, EventKind::PathCommand as u32);
        assert_eq!(prepare.plan_generation, 7);
        assert_eq!(prepare_json["action"], "prepare_path");
        assert_eq!(prepare_json["candidate_id"], candidate_id);
        assert_eq!(prepare_json["path"]["flags"]["wake"], true);
        assert_eq!(
            unsafe {
                qeli_client_path_command_result(
                    handle,
                    7,
                    candidate_id,
                    prepare.sequence,
                    99,
                    std::ptr::null(),
                    0,
                )
            },
            ErrorCode::InvalidArgument as i32
        );
        assert_eq!(
            unsafe {
                qeli_client_path_command_result(
                    handle,
                    7,
                    candidate_id,
                    prepare.sequence,
                    PATH_COMMAND_ACCEPTED,
                    std::ptr::null(),
                    0,
                )
            },
            OK
        );
        assert_eq!(
            unsafe {
                qeli_client_path_command_result(
                    handle,
                    7,
                    candidate_id,
                    prepare.sequence,
                    0,
                    std::ptr::null(),
                    0,
                )
            },
            ErrorCode::StaleRequest as i32
        );

        let mut stats = QeliClientStats::default();
        assert_eq!(unsafe { qeli_client_stats(handle, &mut stats) }, OK);
        assert_eq!(stats.roam_attempts, 1);
        assert_eq!(stats.roam_candidates, 1);
        assert_eq!(stats.reconnects, 0);
        assert_eq!(qeli_client_free(handle), OK);
    }

    #[test]
    fn stale_and_double_freed_handles_are_rejected() {
        let handle = unsafe { new_handle() };
        assert_eq!(qeli_client_free(handle), OK);
        assert_eq!(qeli_client_free(handle), ErrorCode::InvalidHandle as i32);
        assert_eq!(qeli_client_start(handle), ErrorCode::InvalidHandle as i32);
    }

    #[test]
    fn output_struct_size_is_required_and_future_tail_is_preserved() {
        #[repr(C)]
        struct FutureEvent {
            event: QeliClientEvent,
            future_tail: u64,
        }

        let handle = unsafe { new_handle() };
        let mut short = QeliClientEvent {
            struct_size: (EVENT_V1_SIZE - 1) as u32,
            ..QeliClientEvent::default()
        };
        let mut required = usize::MAX;
        assert_eq!(
            unsafe {
                qeli_client_poll_event(handle, &mut short, std::ptr::null_mut(), 0, &mut required)
            },
            ErrorCode::InvalidArgument as i32
        );
        assert_eq!(required, usize::MAX, "invalid output is not touched");

        let canary = 0xA5A5_A5A5_5A5A_5A5A;
        let mut future = FutureEvent {
            event: QeliClientEvent {
                struct_size: std::mem::size_of::<FutureEvent>() as u32,
                ..QeliClientEvent::default()
            },
            future_tail: canary,
        };
        assert_eq!(
            unsafe {
                qeli_client_poll_event(
                    handle,
                    &mut future.event,
                    std::ptr::null_mut(),
                    0,
                    &mut required,
                )
            },
            OK
        );
        assert_eq!(future.event.kind, EventKind::StateChanged as u32);
        assert_eq!(
            future.event.struct_size as usize,
            std::mem::size_of::<FutureEvent>()
        );
        assert_eq!(future.future_tail, canary);

        let mut short_stats = QeliClientStats {
            struct_size: (STATS_V1_SIZE - 1) as u32,
            ..QeliClientStats::default()
        };
        assert_eq!(
            unsafe { qeli_client_stats(handle, &mut short_stats) },
            ErrorCode::InvalidArgument as i32
        );
        let mut stats = QeliClientStats::default();
        assert_eq!(unsafe { qeli_client_stats(handle, &mut stats) }, OK);
        assert_eq!(stats.struct_size as usize, STATS_V3_SIZE);

        // ABI 1.10 callers allocate only the 96-byte V2 prefix. V3 roaming fields must remain
        // untouched just as the older UDP tail remains untouched for a 64-byte V1 caller.
        let canary = 0xCCDD_EEFF_1122_3344;
        let mut v2_stats = QeliClientStats {
            struct_size: STATS_V2_SIZE as u32,
            roam_attempts: canary,
            roam_successes: canary,
            roam_failures: canary,
            roam_reconnect_fallbacks: canary,
            roam_candidates: canary,
            last_roam_latency_ms: canary,
            ..QeliClientStats::default()
        };
        v2_stats.struct_size = STATS_V2_SIZE as u32;
        assert_eq!(unsafe { qeli_client_stats(handle, &mut v2_stats) }, OK);
        assert_eq!(v2_stats.struct_size as usize, STATS_V2_SIZE);
        assert_eq!(v2_stats.roam_attempts, canary);
        assert_eq!(v2_stats.last_roam_latency_ms, canary);

        // An ABI 1.x caller that allocated only the original 64-byte prefix remains valid;
        // the four V2 counters beyond its declared size are not touched.
        let canary = 0x1122_3344_5566_7788;
        let mut v1_stats = QeliClientStats {
            struct_size: STATS_V1_SIZE as u32,
            udp_kernel_drops: canary,
            udp_internal_drops: canary,
            udp_buffer_grows: canary,
            udp_recv_buffer_bytes: canary,
            ..QeliClientStats::default()
        };
        v1_stats.struct_size = STATS_V1_SIZE as u32;
        assert_eq!(unsafe { qeli_client_stats(handle, &mut v1_stats) }, OK);
        assert_eq!(v1_stats.struct_size as usize, STATS_V1_SIZE);
        assert_eq!(v1_stats.udp_kernel_drops, canary);
        assert_eq!(v1_stats.udp_internal_drops, canary);
        assert_eq!(v1_stats.udp_buffer_grows, canary);
        assert_eq!(v1_stats.udp_recv_buffer_bytes, canary);
        assert_eq!(qeli_client_free(handle), OK);
    }

    #[test]
    fn panic_guard_returns_error_instead_of_unwinding() {
        let result = ffi_guard(|| panic!("intentional ABI test panic"));
        assert_eq!(result, ErrorCode::Panic as i32);
    }

    #[test]
    fn panic_inside_handle_operation_is_not_reported_as_invalid_handle() {
        let handle = unsafe { new_handle() };
        let leased = CLIENTS.acquire(handle).unwrap();
        let cancel = leased.lock().unwrap().runtime_cancel.clone();
        assert!(!cancel.load(std::sync::atomic::Ordering::Acquire));
        let result = with_core(handle, |_| panic!("intentional handle operation panic"));
        assert!(cancel.load(std::sync::atomic::Ordering::Acquire));
        assert!(leased.lock().is_err());
        assert_eq!(result, ErrorCode::Panic as i32);
        assert_eq!(qeli_client_start(handle), ErrorCode::InvalidHandle as i32);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn wintun_adapter_abi_validates_and_gates_positive_ack() {
        let mut handle = 0;
        let rc = unsafe {
            qeli_client_new(
                CONFIG.as_ptr(),
                CONFIG.len(),
                platform_capability::SYSTEM_PLAN | platform_capability::TUN_WINTUN,
                0,
                &mut handle,
            )
        };
        assert_eq!(rc, OK);
        assert_eq!(qeli_client_start(handle), OK);
        CLIENTS.with(handle, |core| {
            core.poll_event();
            core.poll_event();
            core.publish_network_plan(NetworkPlan {
                generation: 9,
                family_mode: crate::transport_core::NetworkFamilyMode::Ipv4,
                addresses: vec![crate::transport_core::NetworkAddress {
                    family: crate::transport_core::NetworkAddressFamily::Ipv4,
                    address: "10.0.0.2".into(),
                    prefix_len: 24,
                    on_link_prefix_len: 24,
                    gateway: Some("10.0.0.1".into()),
                }],
                tunnel_address: "10.0.0.2".into(),
                prefix_len: 24,
                mtu: 1400,
                tunnel_gateway: "10.0.0.1".into(),
                carrier_address: None,
                routes: Vec::new(),
                pushed_routes: Vec::new(),
                dns_servers: Vec::new(),
                full_tunnel: false,
                kill_switch: false,
                allow_ipv4_leak: false,
                allow_ipv6_leak: false,
                max_streams: 1,
                adaptive: false,
                data_plane: Default::default(),
                connection_log: Vec::new(),
            })
            .unwrap();
        });

        assert_eq!(
            unsafe { qeli_client_network_plan_result(handle, 9, 0, std::ptr::null(), 0) },
            ErrorCode::InvalidState as i32
        );
        assert_eq!(
            unsafe { qeli_client_set_wintun_adapter(handle, 9, std::ptr::null(), 0) },
            ErrorCode::InvalidArgument as i32
        );
        let adapter_name = b"Qeli-test";
        assert_eq!(
            unsafe {
                qeli_client_set_wintun_adapter(handle, 8, adapter_name.as_ptr(), adapter_name.len())
            },
            ErrorCode::StalePlan as i32
        );
        assert_eq!(
            unsafe {
                qeli_client_set_wintun_adapter(handle, 9, adapter_name.as_ptr(), adapter_name.len())
            },
            OK
        );
        assert_eq!(
            unsafe { qeli_client_network_plan_result(handle, 9, 0, std::ptr::null(), 0) },
            OK
        );
        assert_eq!(
            CLIENTS
                .with(handle, |core| core.take_attached_wintun(9).unwrap())
                .unwrap(),
            "Qeli-test"
        );
        assert_eq!(qeli_client_stop(handle), OK);
        assert_eq!(qeli_client_free(handle), OK);
    }

    #[cfg(unix)]
    #[test]
    fn tun_fd_abi_duplicates_the_descriptor_and_gates_positive_ack() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        let mut handle = 0;
        let rc = unsafe {
            qeli_client_new(
                CONFIG.as_ptr(),
                CONFIG.len(),
                platform_capability::SYSTEM_PLAN | platform_capability::TUN_FD,
                0,
                &mut handle,
            )
        };
        assert_eq!(rc, OK);
        assert_eq!(qeli_client_start(handle), OK);
        CLIENTS.with(handle, |core| {
            core.poll_event();
            core.poll_event();
            core.publish_network_plan(NetworkPlan {
                generation: 9,
                family_mode: crate::transport_core::NetworkFamilyMode::Ipv4,
                addresses: vec![crate::transport_core::NetworkAddress {
                    family: crate::transport_core::NetworkAddressFamily::Ipv4,
                    address: "10.0.0.2".into(),
                    prefix_len: 24,
                    on_link_prefix_len: 24,
                    gateway: Some("10.0.0.1".into()),
                }],
                tunnel_address: "10.0.0.2".into(),
                prefix_len: 24,
                mtu: 1400,
                tunnel_gateway: "10.0.0.1".into(),
                carrier_address: None,
                routes: Vec::new(),
                pushed_routes: Vec::new(),
                dns_servers: Vec::new(),
                full_tunnel: false,
                kill_switch: false,
                allow_ipv4_leak: false,
                allow_ipv6_leak: false,
                max_streams: 1,
                adaptive: false,
                data_plane: Default::default(),
                connection_log: Vec::new(),
            })
            .unwrap();
        });

        assert_eq!(
            unsafe { qeli_client_network_plan_result(handle, 9, 0, std::ptr::null(), 0) },
            ErrorCode::InvalidState as i32
        );
        let (original, peer) = UnixStream::pair().unwrap();
        assert_eq!(
            qeli_client_set_tun_fd(handle, 8, original.as_raw_fd()),
            ErrorCode::StalePlan as i32
        );
        assert_eq!(qeli_client_set_tun_fd(handle, 9, original.as_raw_fd()), OK);
        let duplicate = CLIENTS
            .with(handle, |core| core.attached_tun_raw_fd().unwrap())
            .unwrap();
        assert_ne!(duplicate, original.as_raw_fd());
        assert_ne!(
            unsafe { libc::fcntl(duplicate, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let (replacement, replacement_peer) = UnixStream::pair().unwrap();
        assert_eq!(
            qeli_client_set_tun_fd(handle, 9, replacement.as_raw_fd()),
            OK
        );
        let replacement_duplicate = CLIENTS
            .with(handle, |core| core.attached_tun_raw_fd().unwrap())
            .unwrap();
        assert_ne!(replacement_duplicate, duplicate);
        assert_eq!(unsafe { libc::fcntl(duplicate, libc::F_GETFD) }, -1);
        drop(original);
        drop(replacement);
        assert!(unsafe { libc::fcntl(replacement_duplicate, libc::F_GETFD) } >= 0);
        drop(peer);
        drop(replacement_peer);
        assert_eq!(
            unsafe { qeli_client_network_plan_result(handle, 9, 0, std::ptr::null(), 0) },
            OK
        );
        assert_eq!(qeli_client_stop(handle), OK);
        assert_eq!(
            unsafe { libc::fcntl(replacement_duplicate, libc::F_GETFD) },
            -1
        );
        assert_eq!(qeli_client_free(handle), OK);
    }
}
