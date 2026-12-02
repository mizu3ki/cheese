use std::io;

use cheese_engine::{config::Config, logging, service::Service};

pub(super) fn check(config: &Config) -> Result<(), String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .and_then(|runtime| runtime.block_on(Service::check(config)))
        .map_err(|error| error.to_string())
}

pub(super) fn run(config: Config) -> Result<(), String> {
    let log = config.log_config().map_err(|error| error.to_string())?;
    let (dispatch, events) = logging::dispatch_with_events(&log)
        .map_err(|error| format!("initialize logging: {error}"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("initialize runtime: {error}"))?;
    tracing::dispatcher::with_default(&dispatch, || {
        runtime.block_on(async {
            let shutdown = shutdown_signal()?;
            let service = Service::bind(&config).await?;
            service.set_log_events(events);
            service.run_until(shutdown).await
        })
    })
    .map_err(|error| error.to_string())
}

#[cfg(unix)]
fn shutdown_signal() -> io::Result<impl Future<Output = io::Result<()>>> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
        Ok(())
    })
}

#[cfg(windows)]
fn shutdown_signal() -> io::Result<impl Future<Output = io::Result<()>>> {
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    let mut terminate = tokio::signal::windows::ctrl_break()?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
        Ok(())
    })
}
