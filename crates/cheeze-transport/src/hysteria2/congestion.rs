use std::{
    any::Any,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;

/// Selects the initial BBR congestion window before rate adaptation.
#[derive(Clone, Copy, Debug, Default)]
pub enum BbrProfile {
    /// Starts at ten times the QUIC path MTU.
    #[default]
    Standard,
    /// Starts at eight times the QUIC path MTU.
    Conservative,
    /// Starts at sixteen times the QUIC path MTU.
    Aggressive,
}

pub(super) struct Factory(pub BbrProfile, pub bool);

struct Negotiated {
    adaptive: Box<dyn Controller>,
    rate: Arc<AtomicU64>,
    mtu: u16,
    rtt: Duration,
    received: u64,
    lost: u64,
    sample: Instant,
    delivery: f64,
    debug: bool,
}

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        let mut adaptive = BbrConfig::default();
        let packets = match self.0 {
            BbrProfile::Standard => 10,
            BbrProfile::Conservative => 8,
            BbrProfile::Aggressive => 16,
        };
        adaptive.initial_window(u64::from(mtu) * packets);
        Box::new(Negotiated {
            adaptive: Arc::new(adaptive).build(now, mtu),
            rate: Arc::new(AtomicU64::new(0)),
            mtu,
            rtt: Duration::from_millis(100),
            received: 0,
            lost: 0,
            sample: now,
            delivery: 1.0,
            debug: self.1,
        })
    }
}

pub(super) fn set_rate(conn: &quinn::Connection, rate: u64) {
    if let Ok(controller) = conn.congestion_state().into_any().downcast::<Negotiated>() {
        controller.rate.store(rate, Ordering::Relaxed);
        tracing::debug!(peer = %conn.remote_address(), bytes_per_second = rate, "Hysteria 2 send rate negotiated");
    }
}

impl Controller for Negotiated {
    fn on_sent(&mut self, now: Instant, bytes: u64, packet: u64) {
        self.adaptive.on_sent(now, bytes, packet);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt = rtt.get();
        self.received = self.received.saturating_add(bytes);
        self.adaptive.on_ack(now, sent, bytes, limited, rtt);
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, limited: bool, packet: Option<u64>) {
        let elapsed = now.saturating_duration_since(self.sample);
        let total = self.received.saturating_add(self.lost);
        let enough = total >= 50 * u64::from(self.mtu);
        if elapsed >= Duration::from_secs(1) && (enough || elapsed >= Duration::from_secs(5)) {
            self.delivery = if enough {
                (self.received as f64 / total as f64).clamp(0.8, 1.0)
            } else {
                1.0
            };
            let rate = self.rate.load(Ordering::Relaxed);
            if self.debug && rate != 0 {
                tracing::debug!(
                    bytes_per_second = rate,
                    delivery = self.delivery,
                    window = self.window(),
                    "Hysteria 2 rate controller"
                );
            }
            self.sample = now;
            self.received = 0;
            self.lost = 0;
        }
        self.adaptive.on_end_acks(now, in_flight, limited, packet);
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, bytes: u64) {
        self.lost = self.lost.saturating_add(bytes);
        self.adaptive
            .on_congestion_event(now, sent, persistent, bytes);
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu;
        self.adaptive.on_mtu_update(mtu);
    }

    fn window(&self) -> u64 {
        let rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 {
            return self.adaptive.window();
        }
        // Quinn derives its pacing budget from the window and uses a 1.25 gain.
        let window = rate as f64 * self.rtt.as_secs_f64() / (self.delivery * 1.25);
        (window as u64).clamp(2 * u64::from(self.mtu), 64 * 1024 * 1024)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            adaptive: self.adaptive.clone_box(),
            rate: self.rate.clone(),
            mtu: self.mtu,
            rtt: self.rtt,
            received: self.received,
            lost: self.lost,
            sample: self.sample,
            delivery: self.delivery,
            debug: self.debug,
        })
    }

    fn initial_window(&self) -> u64 {
        self.adaptive.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
