// Cheese fork: quic-go's receive window auto-tuning.
use crate::{Duration, Instant};

#[derive(Debug)]
pub(super) struct WindowEpoch {
    start: Instant,
    bytes_read: u64,
}

impl WindowEpoch {
    pub(super) fn new(start: Instant, bytes_read: u64) -> Self {
        Self { start, bytes_read }
    }

    pub(super) fn tune(
        &mut self,
        now: Instant,
        rtt: Option<Duration>,
        bytes_read: u64,
        window: u64,
        limit: u64,
    ) -> u64 {
        let consumed = bytes_read - self.bytes_read;
        let Some(rtt) = rtt.filter(|rtt| !rtt.is_zero()) else {
            return window;
        };
        if consumed <= window / 2 {
            return window;
        }
        let fraction = consumed as f64 / window as f64;
        let target_nanos = (4.0 * fraction * rtt.as_nanos() as f64).trunc();
        let fast = (now.saturating_duration_since(self.start).as_nanos() as f64) < target_nanos;
        *self = Self::new(now, bytes_read);
        if fast {
            window.max((2 * window).min(limit))
        } else {
            window
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_within_rtt_budget_and_clamps_to_limit() {
        let start = Instant::now();
        let rtt = Some(Duration::from_millis(40));
        let mut epoch = WindowEpoch::new(start, 0);
        let now = start + Duration::from_millis(80);
        assert_eq!(epoch.tune(now, rtt, 32, 64, 96), 64);
        assert_eq!(epoch.tune(now, None, 48, 64, 96), 64);
        // Three quarters of a window in two RTTs is fast enough to grow.
        assert_eq!(epoch.tune(now, rtt, 48, 64, 96), 96);
        assert_eq!(epoch.tune(now, rtt, 48, 96, 192), 96);
        let slow = now + Duration::from_millis(120);
        assert_eq!(epoch.tune(slow, rtt, 120, 96, 192), 96);
        assert_eq!(epoch.tune(slow, rtt, 168, 96, 192), 96);
    }
}
