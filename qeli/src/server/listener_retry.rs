//! Backoff for a profile listener that stops receiving successfully.
use std::{io, time::Duration};

#[derive(Default)]
pub(crate) struct ReceiveRetry(u8);

impl ReceiveRetry {
    pub(crate) fn received(&mut self) {
        self.0 = 0;
    }

    pub(crate) async fn failed(&mut self, label: &str, error: io::Error) -> anyhow::Result<()> {
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(());
        }
        self.0 = self.0.saturating_add(1);
        if self.0 >= 30 {
            return Err(anyhow::Error::from(error)
                .context(format!("{label}: repeated socket receives failed")));
        }
        if self.0 == 1 || self.0.is_multiple_of(10) {
            log::warn!(
                "{label}: socket receive failed ({} consecutive): {error}",
                self.0
            );
        }
        let millis = (100 * u64::from(self.0)).min(1_000);
        tokio::time::sleep(Duration::from_millis(millis)).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn consecutive_failures_back_off_and_then_fail_the_listener() {
        let mut retry = ReceiveRetry::default();
        let initially = tokio::time::Instant::now();
        for _ in 0..29 {
            retry
                .failed("test listener", io::Error::other("temporary error"))
                .await
                .unwrap();
        }
        assert!(initially.elapsed() >= Duration::from_secs(20));
        assert!(retry
            .failed("test listener", io::Error::other("permanent failure"))
            .await
            .is_err());
        retry.received();
        let initially = tokio::time::Instant::now();
        retry
            .failed("test listener", io::Error::other("new failure"))
            .await
            .unwrap();
        assert_eq!(initially.elapsed(), Duration::from_millis(100));
    }
}
