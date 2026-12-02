//! Configuration and runtime for the cheese-box proxy service.
//!
//! Start with [`config::Config`] to load settings, then bind a [`service::Service`]
//! or construct a [`service::FetchClient`] for routed HTTP requests.

pub mod config;
#[cfg(feature = "logging")]
pub mod logging;
pub mod service;
