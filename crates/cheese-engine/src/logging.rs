//! Optional text logging for hosts using the engine.

use std::{fs::OpenOptions, io, sync::Mutex};

use tracing::{Dispatch, level_filters::LevelFilter, subscriber::NoSubscriber};
use tracing_subscriber::fmt::{self, writer::BoxMakeWriter};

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
    Ok(if config.timestamp {
        Dispatch::new(subscriber.finish())
    } else {
        Dispatch::new(subscriber.without_time().finish())
    })
}
