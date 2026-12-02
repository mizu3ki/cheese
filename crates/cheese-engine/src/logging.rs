//! Optional text logging for hosts using the engine.

use std::{fmt::Write, fs::OpenOptions, io, sync::Mutex};

use cheese_control::clash::Log;
use tokio::sync::broadcast;

use tracing::{
    Dispatch, Event, Subscriber,
    field::{Field, Visit},
    level_filters::LevelFilter,
    subscriber::NoSubscriber,
};
use tracing_subscriber::{
    Layer,
    fmt::{self, writer::BoxMakeWriter},
    layer::SubscriberExt,
};

use crate::config::{LogConfig, LogLevel, LogOutput};

/// Creates a dispatcher that the host can install or use for a scoped operation.
///
/// Relative log files are resolved against the process working directory and
/// opened in append mode. The dispatcher uses plain text without ANSI colors.
///
/// ```
/// use cheese_engine::{config::Config, logging};
///
/// let config = Config::parse(r#"{"log":{"level":"info","output":"stderr"}}"#)?;
/// let dispatch = logging::dispatch(&config.log_config()?)?;
/// tracing::dispatcher::with_default(&dispatch, || tracing::info!("ready"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn dispatch(config: &LogConfig) -> io::Result<Dispatch> {
    make_dispatch(config, None)
}

/// Log stream associated with one dispatcher and proxy service.
pub struct LogEvents {
    pub(crate) sender: Option<broadcast::Sender<Log>>,
}

/// Creates a text dispatcher and a stream of diagnostic events for API clients.
pub fn dispatch_with_events(config: &LogConfig) -> io::Result<(Dispatch, LogEvents)> {
    let sender = (!config.disabled && !matches!(config.level, LogLevel::Fatal | LogLevel::Panic))
        .then(|| broadcast::channel(256).0);
    Ok((make_dispatch(config, sender.clone())?, LogEvents { sender }))
}

fn make_dispatch(
    config: &LogConfig,
    events: Option<broadcast::Sender<Log>>,
) -> io::Result<Dispatch> {
    let level = match config.level {
        LogLevel::Trace => LevelFilter::TRACE,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Error => LevelFilter::ERROR,
        // Tracing events have no level more severe than ERROR.
        LogLevel::Fatal | LogLevel::Panic => LevelFilter::OFF,
    };
    if config.disabled || level == LevelFilter::OFF {
        return Ok(Dispatch::new(NoSubscriber::default()));
    }
    let writer = match &config.output {
        LogOutput::Stderr => BoxMakeWriter::new(io::stderr),
        LogOutput::Stdout => BoxMakeWriter::new(io::stdout),
        LogOutput::File(path) => {
            let file = OpenOptions::new().create(true).append(true).open(path)?;
            BoxMakeWriter::new(Mutex::new(file))
        }
    };
    let subscriber = fmt::Subscriber::builder()
        .with_max_level(level)
        .with_ansi(false)
        .with_writer(writer);
    let events = events.map(EventLayer);
    Ok(if config.timestamp {
        Dispatch::new(subscriber.finish().with(events))
    } else {
        Dispatch::new(subscriber.without_time().finish().with(events))
    })
}

struct EventLayer(broadcast::Sender<Log>);

impl<S: Subscriber> Layer<S> for EventLayer {
    fn on_event(&self, event: &Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if self.0.receiver_count() == 0 {
            return;
        }
        let mut payload = Payload::default();
        event.record(&mut payload);
        let level = match *event.metadata().level() {
            tracing::Level::TRACE => "trace",
            tracing::Level::DEBUG => "debug",
            tracing::Level::INFO => "info",
            tracing::Level::WARN => "warn",
            tracing::Level::ERROR => "error",
        };
        payload.message.push_str(&payload.fields);
        let _ = self.0.send(Log {
            level,
            payload: payload.message,
        });
    }
}

#[derive(Default)]
struct Payload {
    message: String,
    fields: String,
}

impl Visit for Payload {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let name = field.name();
        if name == "message" {
            let _ = write!(self.message, "{value:?}");
        } else if !matches!(name, "token" | "secret" | "password" | "authorization") {
            let _ = write!(self.fields, " {name}={value:?}");
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            self.record_debug(field, &value);
        }
    }
}
