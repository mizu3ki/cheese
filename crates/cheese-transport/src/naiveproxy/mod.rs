//! NaiveProxy HTTP/2 and HTTP/3 CONNECT client and server.

mod client;
mod padding;
mod quic;
mod server;

pub use cheese_cronet::QuicOptions;
pub use client::{Carrier, Client};
pub use quic::QuicServer;
pub use server::serve;

use hyper::header::HeaderName;

const PADDING: HeaderName = HeaderName::from_static("padding");
