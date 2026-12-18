use portable_atomic::AtomicU64;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{atomic::Ordering, Arc};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

/// A conservative initial budget for a *pending* write with no byte progress.
/// This is not an idle lifetime or a deadline for completing a whole record.
pub(crate) const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Bytes accepted at a particular lower I/O boundary. This is not a peer ACK or
/// application-delivery counter. Buffered adapters share their raw-write counter
/// with their outer guard so a slowly draining TLS/WS record is not timed out.
#[derive(Clone, Debug, Default)]
pub struct WriteProgress(Arc<AtomicU64>);

impl WriteProgress {
    pub(crate) fn snapshot(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
    pub(crate) fn advance(&self, bytes: usize) {
        self.0.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

/// Terminal no-progress guard. Its timer is polled by the blocked I/O future,
/// independently of the session select loop. A timed-out partial record must
/// never be retried on this carrier; all subsequent writes fail as well.
#[derive(Debug)]
pub struct StallGuard<W> {
    inner: W,
    progress: WriteProgress,
    report_writes: bool,
    observed: u64,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    budget: Duration,
    failed: bool,
}

impl<W> StallGuard<W> {
    pub(crate) fn new(inner: W) -> Self {
        Self::observing(inner, None)
    }

    pub(crate) fn observing(inner: W, progress: Option<WriteProgress>) -> Self {
        let report_writes = progress.is_none();
        let progress = progress.unwrap_or_default();
        Self {
            inner,
            observed: progress.snapshot(),
            progress,
            report_writes,
            timer: None,
            budget: WRITE_STALL_TIMEOUT,
            failed: false,
        }
    }

    pub(crate) fn progress(&self) -> WriteProgress {
        self.progress.clone()
    }
    pub(crate) fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    fn timeout_error() -> io::Error {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "carrier write made no progress; carrier is terminal",
        )
    }

    fn pending<T>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        let progress = self.progress.snapshot();
        if self.timer.is_none() || progress != self.observed {
            self.observed = progress;
            self.timer = Some(Box::pin(tokio::time::sleep(self.budget)));
        }
        if self.timer.as_mut().unwrap().as_mut().poll(cx).is_ready() {
            self.failed = true;
            log::warn!(
                "Carrier closed: pending write/flush made no progress for {}s",
                self.budget.as_secs()
            );
            Poll::Ready(Err(Self::timeout_error()))
        } else {
            Poll::Pending
        }
    }
}

impl<W: AsyncRead + Unpin> AsyncRead for StallGuard<W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for StallGuard<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if me.failed {
            return Poll::Ready(Err(Self::timeout_error()));
        }
        match Pin::new(&mut me.inner).poll_write(cx, buf) {
            Poll::Pending => me.pending(cx),
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    if me.report_writes {
                        me.progress.advance(n);
                    }
                    // Acceptance at an outer buffered boundary does not reset the
                    // lower-boundary clock; pending() observes the shared counter.
                    if me.report_writes {
                        me.timer = None;
                    }
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(error)) => {
                me.failed = true;
                Poll::Ready(Err(error))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.failed {
            return Poll::Ready(Err(Self::timeout_error()));
        }
        match Pin::new(&mut me.inner).poll_flush(cx) {
            Poll::Pending => me.pending(cx),
            Poll::Ready(result) => {
                me.timer = None;
                me.failed = result.is_err();
                Poll::Ready(result)
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.failed {
            return Poll::Ready(Err(Self::timeout_error()));
        }
        match Pin::new(&mut me.inner).poll_shutdown(cx) {
            Poll::Pending => me.pending(cx),
            Poll::Ready(result) => {
                me.timer = None;
                me.failed = result.is_err();
                Poll::Ready(result)
            }
        }
    }
}

/// Finish one protocol write before waiting for a peer response or recording delivery.
/// Buffered wire adapters may accept plaintext before their socket is writable.
/// Keep this boundary identical in daemon and native-core session/data pumps.
pub(crate) trait WriteAllFlush: AsyncWrite + Unpin {
    async fn write_all_flush(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.write_all(bytes).await?;
        self.flush().await
    }
}
impl<W: AsyncWrite + Unpin + ?Sized> WriteAllFlush for W {}

/// Batch only records that can be taken from the ready queue immediately.
pub(crate) const LEGACY_SOCKET_BATCH_MAX: usize = 4;

/// Local opt-out; a server setting of 0 also suppresses its authenticated offer.
pub(crate) fn legacy_socket_batch_allowed() -> bool {
    static ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOWED.get_or_init(|| {
        cfg!(target_os = "linux")
            && std::env::var_os("QELI_LEGACY_SOCKET_BATCH").as_deref()
                != Some(std::ffi::OsStr::new("0"))
    })
}

/// OBFS requires explicit server opt-in; the FakeTLS default is independent.
#[cfg(feature = "server")]
pub(crate) fn obfs_socket_batch_requested() -> bool {
    static REQUESTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *REQUESTED.get_or_init(|| {
        std::env::var_os("QELI_OBFS_SOCKET_BATCH").as_deref() == Some(std::ffi::OsStr::new("1"))
    })
}

pub(crate) fn legacy_socket_batch_mode(mode: &str, awg: bool) -> Option<&'static str> {
    match (mode, awg) {
        ("fake-tls", false) => Some("FakeTLS"),
        ("obfs", false) => Some("OBFS"),
        ("obfs", true) => Some("OBFS-AWG"),
        _ => None,
    }
}

pub(crate) fn legacy_socket_bulk(packet: &[u8]) -> bool {
    // Keep short packets (including ordinary TCP ACKs) and non-IP controls
    // outside a burst. This is not a TCP flag parser.
    packet.len() >= 256
        && !crate::protocol::control_v2::is_control_v2(packet)
        && matches!(packet[0] >> 4, 4 | 6)
}

#[derive(Default)]
pub(crate) struct LegacySocketBatch {
    obfs_log_pending: bool,
    obfs_multiple_records: bool,
    wire: Vec<u8>,
    plain_bytes: usize,
    record_ends: [(usize, usize); LEGACY_SOCKET_BATCH_MAX],
    records: usize,
}

impl LegacySocketBatch {
    pub(crate) fn for_mode(mode: Option<&str>) -> Self {
        Self {
            obfs_log_pending: matches!(mode, Some("OBFS" | "OBFS-AWG")),
            ..Self::default()
        }
    }

    fn log_obfs_group(&mut self) {
        if self.obfs_log_pending && self.obfs_multiple_records {
            self.obfs_log_pending = false;
            log::info!("OBFS legacy socket batching wrote multiple ready records");
        }
    }

    pub(crate) fn push(&mut self, record: &[u8], plain_bytes: usize) {
        self.obfs_multiple_records |= self.obfs_log_pending && !self.wire.is_empty();
        self.wire.extend_from_slice(record);
        self.plain_bytes += plain_bytes;
        self.record_ends[self.records] = (self.wire.len(), plain_bytes);
        self.records += 1;
    }

    #[cfg(any(feature = "server", test))]
    pub(crate) async fn flush<W: WriteAllFlush>(&mut self, w: &mut W) -> std::io::Result<usize> {
        if self.wire.is_empty() {
            return Ok(0);
        }
        w.write_all_flush(&self.wire).await?;
        self.log_obfs_group();
        self.wire.clear();
        self.records = 0;
        Ok(std::mem::take(&mut self.plain_bytes))
    }

    #[cfg(any(feature = "client", test))]
    pub(crate) async fn flush_for_carrier<W: WriteAllFlush>(
        &mut self,
        writer: &mut W,
        progress: Option<&WriteProgress>,
        complete: impl FnMut(usize),
    ) -> io::Result<()> {
        write_record_batch(
            writer,
            &self.wire,
            &self.record_ends[..self.records],
            progress,
            complete,
        )
        .await?;
        self.log_obfs_group();
        self.wire.clear();
        self.records = 0;
        self.plain_bytes = 0;
        Ok(())
    }
}

/// Map completed carrier input bytes to whole Qeli records. Without an exact
/// boundary, wait for the full flush and never infer completion from wire bytes.
#[cfg(any(feature = "client", test))]
async fn write_record_batch<W: WriteAllFlush>(
    writer: &mut W,
    wire: &[u8],
    record_ends: &[(usize, usize)],
    progress: Option<&WriteProgress>,
    mut complete: impl FnMut(usize),
) -> io::Result<()> {
    if record_ends.is_empty() {
        return Ok(());
    }
    let start = progress.map_or(0, WriteProgress::snapshot);
    let mut write = std::pin::pin!(writer.write_all_flush(wire));
    let mut accounted = 0;
    std::future::poll_fn(|cx| {
        let poll = write.as_mut().poll(cx);
        let accepted = if matches!(poll, Poll::Ready(Ok(()))) {
            wire.len() as u64
        } else {
            progress.map_or(0, |progress| progress.snapshot().saturating_sub(start))
        };
        while accounted < record_ends.len() && record_ends[accounted].0 as u64 <= accepted {
            complete(record_ends[accounted].1);
            accounted += 1;
        }
        poll
    })
    .await
}

/// A separate opt-in from legacy socket batching. Only the server can offer it.
fn recordizer_socket_batch_preference() -> Option<bool> {
    static VALUE: std::sync::OnceLock<Option<bool>> = std::sync::OnceLock::new();
    *VALUE.get_or_init(
        || match std::env::var_os("QELI_RECORDIZER_SOCKET_BATCH").as_deref() {
            Some(value) if value == "1" => Some(true),
            Some(value) if value == "0" => Some(false),
            _ => None,
        },
    )
}

#[cfg(feature = "server")]
pub(crate) fn recordizer_socket_batch_requested() -> bool {
    cfg!(target_os = "linux") && recordizer_socket_batch_preference() == Some(true)
}

#[cfg(feature = "client")]
pub(crate) fn recordizer_socket_batch_client_allowed() -> bool {
    cfg!(target_os = "linux") && recordizer_socket_batch_preference() != Some(false)
}

pub(crate) fn recordizer_socket_batch_carrier(mode: &str, fronting: &str, awg: bool) -> bool {
    match mode {
        "fake-tls" => !awg,
        "obfs" => fronting == "websocket",
        _ => false,
    }
}

/// Already encrypted mux records from one ready drain. This buffer has no
/// timer and is always emptied before the writer returns to its select loop.
#[derive(Default)]
pub(crate) struct RecordizerSocketBatch {
    wire: Vec<u8>,
    records: usize,
    payload_bytes: usize,
    record_ends: [(usize, usize); RecordizerSocketBatch::MAX_RECORDS],
    logged_group: bool,
}

impl RecordizerSocketBatch {
    pub(crate) const MAX_RECORDS: usize = 4;

    pub(crate) fn has_records(&self) -> bool {
        self.records != 0
    }

    pub(crate) fn push(&mut self, record: &[u8], payload_bytes: usize) -> bool {
        debug_assert!(self.records < Self::MAX_RECORDS);
        self.wire.extend_from_slice(record);
        self.record_ends[self.records] = (self.wire.len(), payload_bytes);
        self.records += 1;
        self.payload_bytes += payload_bytes;
        self.records == Self::MAX_RECORDS
    }

    #[cfg(any(feature = "server", test))]
    pub(crate) async fn flush<W: WriteAllFlush>(&mut self, writer: &mut W) -> io::Result<usize> {
        if !self.has_records() {
            return Ok(0);
        }
        writer.write_all_flush(&self.wire).await?;
        Ok(self.clear())
    }

    #[cfg(any(feature = "client", test))]
    pub(crate) async fn flush_for_carrier<W: WriteAllFlush>(
        &mut self,
        writer: &mut W,
        progress: Option<&WriteProgress>,
        complete: impl FnMut(usize),
    ) -> io::Result<()> {
        write_record_batch(
            writer,
            &self.wire,
            &self.record_ends[..self.records],
            progress,
            complete,
        )
        .await?;
        self.clear();
        Ok(())
    }

    fn clear(&mut self) -> usize {
        if self.records > 1 && !self.logged_group {
            self.logged_group = true;
            log::info!("Recordizer socket batching wrote multiple ready records");
        }
        self.wire.clear();
        self.records = 0;
        std::mem::take(&mut self.payload_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recordizer_socket_batch_flushes_short_tail_in_order() {
        use tokio::io::AsyncReadExt;
        let (mut writer, mut reader) = tokio::io::duplex(16);
        let mut batch = RecordizerSocketBatch::default();
        assert!(!batch.push(b"first", 3));
        assert!(!batch.push(b"last", 7));
        assert_eq!(batch.flush(&mut writer).await.unwrap(), 10);
        let mut got = [0; 9];
        tokio::time::timeout(Duration::from_secs(1), reader.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"firstlast");
        assert_eq!(batch.flush(&mut writer).await.unwrap(), 0);
        for i in 0..RecordizerSocketBatch::MAX_RECORDS {
            assert_eq!(
                batch.push(b"x", 1),
                i + 1 == RecordizerSocketBatch::MAX_RECORDS
            );
        }
        assert_eq!(batch.flush(&mut writer).await.unwrap(), 4);
    }

    #[tokio::test]
    async fn legacy_socket_batch_drains_a_short_final_group() {
        use tokio::io::AsyncReadExt;
        let (mut writer, mut reader) = tokio::io::duplex(16);
        let mut batch = LegacySocketBatch::default();
        batch.push(b"first", 3);
        batch.push(b"last", 7);
        // Less than the four-record cap and no further input to wake the writer.
        assert_eq!(batch.flush(&mut writer).await.unwrap(), 10);
        let mut received = [0; 9];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            reader.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&received, b"firstlast");
        assert_eq!(batch.flush(&mut writer).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn legacy_socket_batch_accounts_for_complete_prefix_when_tail_stalls() {
        use tokio::io::AsyncReadExt;
        let (writer, mut reader) = tokio::io::duplex(7);
        let mut writer = StallGuard::new(writer);
        let progress = writer.progress();
        let mut batch = LegacySocketBatch::default();
        batch.push(b"first", 3);
        batch.push(b"second", 7);
        let mut finished = Vec::new();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            batch.flush_for_carrier(&mut writer, Some(&progress), |bytes| finished.push(bytes)),
        )
        .await;
        assert!(result.is_err());
        assert_eq!(finished, [3]);
        assert_eq!(progress.snapshot(), 7);
        let mut received = [0; 7];
        reader.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"firstse");
    }

    #[tokio::test]
    async fn legacy_socket_batch_without_progress_waits_for_successful_flush() {
        struct BufferedFailure(WriteProgress);
        impl AsyncWrite for BufferedFailure {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                // Raw progress can cross a plaintext record boundary even
                // before the carrier has confirmed the framed write.
                self.0.advance(6);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let progress = WriteProgress::default();
        let make_batch = || {
            let mut batch = LegacySocketBatch::for_mode(Some("OBFS"));
            batch.push(b"first", 3);
            batch.push(b"last", 7);
            batch
        };
        let mut finished = Vec::new();
        let mut writer = BufferedFailure(progress.clone());
        assert!(make_batch()
            .flush_for_carrier(&mut writer, None, |n| finished.push(n))
            .await
            .is_err());
        assert_eq!(progress.snapshot(), 6);
        assert!(finished.is_empty());
        make_batch()
            .flush_for_carrier(&mut tokio::io::sink(), None, |n| finished.push(n))
            .await
            .unwrap();
        assert_eq!(finished, [3, 7]);
    }

    use std::sync::atomic::AtomicUsize;

    struct PartialThenPending {
        calls: Arc<AtomicUsize>,
    }
    impl AsyncWrite for PartialThenPending {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.calls.fetch_add(1, Ordering::Relaxed) == 0 {
                Poll::Ready(Ok(1))
            } else {
                Poll::Pending
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn partial_record_stall_is_terminal_and_never_retried() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut writer = StallGuard::new(PartialThenPending {
            calls: calls.clone(),
        });
        writer.budget = Duration::from_millis(30);
        let error = tokio::time::timeout(Duration::from_secs(2), writer.write_all(b"record"))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let before = calls.load(Ordering::Relaxed);
        assert_eq!(
            writer.write_all(b"next record").await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            calls.load(Ordering::Relaxed),
            before,
            "poisoned carrier reached inner writer"
        );
    }

    #[tokio::test]
    async fn idle_carrier_does_not_arm_a_write_deadline() {
        let mut writer = StallGuard::new(tokio::io::sink());
        writer.budget = Duration::from_millis(20);
        tokio::time::sleep(Duration::from_millis(60)).await;
        writer
            .write_all_flush(b"first record after idle")
            .await
            .unwrap();
        assert!(writer.timer.is_none());
    }

    // Models an adapter that accepts plaintext, then drains a record slowly at
    // its lower I/O boundary while its public flush remains Pending throughout.
    struct BufferedDrain {
        progress: WriteProgress,
        remaining: usize,
        delay: Pin<Box<tokio::time::Sleep>>,
    }
    impl AsyncWrite for BufferedDrain {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let me = self.get_mut();
            if me.remaining == 0 {
                return Poll::Ready(Ok(()));
            }
            if me.delay.as_mut().poll(cx).is_ready() {
                me.progress.advance(1);
                me.remaining -= 1;
                me.delay
                    .as_mut()
                    .reset(tokio::time::Instant::now() + Duration::from_millis(20));
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    #[tokio::test]
    async fn lower_byte_progress_keeps_a_long_buffered_flush_alive() {
        let progress = WriteProgress::default();
        let inner = BufferedDrain {
            progress: progress.clone(),
            remaining: 15,
            delay: Box::pin(tokio::time::sleep(Duration::from_millis(20))),
        };
        let mut writer = StallGuard::observing(inner, Some(progress));
        writer.budget = Duration::from_millis(100);
        let start = tokio::time::Instant::now();
        tokio::time::timeout(
            Duration::from_secs(3),
            writer.write_all_flush(b"buffered record"),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            start.elapsed() > writer.budget,
            "test must exceed a whole-record deadline"
        );
    }

    #[tokio::test]
    async fn buffered_acceptance_does_not_hide_a_stalled_flush() {
        let progress = WriteProgress::default();
        let inner = BufferedDrain {
            progress: progress.clone(),
            remaining: 1,
            delay: Box::pin(tokio::time::sleep(Duration::from_secs(60))),
        };
        let mut writer = StallGuard::observing(inner, Some(progress));
        writer.budget = Duration::from_millis(30);
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            writer.write_all_flush(b"buffered record"),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(writer.failed);
    }
}
